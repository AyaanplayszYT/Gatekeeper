package com.gatekeep.core.engine;

import com.gatekeep.core.cache.InMemoryIpCache;
import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.config.GatekeepConfig.DetectionStrategy;
import com.gatekeep.core.config.GatekeepConfig.FailMode;
import com.gatekeep.core.config.GatekeepConfig.SurgeAction;
import com.gatekeep.core.model.BlockedConnectionLog;
import com.gatekeep.core.model.CheckAction;
import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.CheckRequest;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.model.ProviderResult;
import com.gatekeep.core.provider.DetectionProvider;
import com.gatekeep.core.provider.TorExitListProvider;
import com.gatekeep.core.storage.GatekeepStorage;
import com.gatekeep.core.util.IpAddressUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;

/**
 * Asynchronous network detection engine coordinating whitelists, two-tier caching,
 * single-flight request deduplication, Tor exit list matching, multi-provider lookups,
 * and fail-open/fail-closed policy enforcement.
 */
public final class DetectionEngine {

    private static final Logger LOGGER = LoggerFactory.getLogger(DetectionEngine.class);

    private volatile GatekeepConfig config;
    private volatile List<DetectionProvider> providers;
    private final TorExitListProvider torExitListProvider;
    private final InMemoryIpCache memoryCache;
    private final GatekeepStorage storage;
    private final WhitelistManager whitelistManager;
    private final IpBlocklistManager ipBlocklistManager;
    private final AntiBotGuard antiBotGuard;
    private final StatsTracker statsTracker;
    private final Clock clock;
    private final Executor asyncExecutor;

    private final ConcurrentHashMap<String, CompletableFuture<Optional<NetworkClassification>>> inFlightLookups =
            new ConcurrentHashMap<>();

    public DetectionEngine(
            GatekeepConfig config,
            List<DetectionProvider> providers,
            TorExitListProvider torExitListProvider,
            InMemoryIpCache memoryCache,
            GatekeepStorage storage,
            WhitelistManager whitelistManager,
            StatsTracker statsTracker,
            Clock clock,
            Executor asyncExecutor
    ) {
        this.config = Objects.requireNonNull(config, "config");
        this.providers = sortProviders(providers);
        this.torExitListProvider = Objects.requireNonNull(torExitListProvider, "torExitListProvider");
        this.memoryCache = Objects.requireNonNull(memoryCache, "memoryCache");
        this.storage = Objects.requireNonNull(storage, "storage");
        this.whitelistManager = Objects.requireNonNull(whitelistManager, "whitelistManager");
        this.ipBlocklistManager = new IpBlocklistManager(config.blockedIps());
        this.antiBotGuard = new AntiBotGuard(clock);
        this.statsTracker = Objects.requireNonNull(statsTracker, "statsTracker");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.asyncExecutor = Objects.requireNonNull(asyncExecutor, "asyncExecutor");
    }

    public void reload(GatekeepConfig newConfig, List<DetectionProvider> newProviders) {
        this.config = Objects.requireNonNull(newConfig, "newConfig");
        this.providers = sortProviders(newProviders);
        this.memoryCache.reconfigure(newConfig.cacheMaxEntries(), newConfig.cacheDuration());
        this.torExitListProvider.updateSettings(newConfig.torListEnabled(), newConfig.torListUrl());
        this.whitelistManager.reload(newConfig);
        this.ipBlocklistManager.reload(newConfig.blockedIps());
    }

    public void clearCaches() {
        memoryCache.clear();
        storage.clearIpCache();
    }

    public AntiBotGuard antiBotGuard() {
        return antiBotGuard;
    }

    public IpBlocklistManager ipBlocklistManager() {
        return ipBlocklistManager;
    }

    public List<DetectionProvider> providers() {
        return providers;
    }

    /**
     * Evaluates an incoming connection or lookup request asynchronously without blocking the caller's thread.
     *
     * @param request       player/IP check request
     * @param recordMetrics whether to count this evaluation in stats and audit logs (false for admin `/check` probes if desired)
     */
    public CompletableFuture<CheckDecision> evaluate(CheckRequest request, boolean recordMetrics) {
        long startNanos = System.nanoTime();
        GatekeepConfig cfg = this.config;

        Optional<InetAddress> parsedAddr = IpAddressUtil.parseIp(request.ipAddress());
        if (parsedAddr.isEmpty()) {
            CheckDecision invalidDecision = handleOutageFallback(cfg, "Invalid IP address", elapsedMs(startNanos));
            if (recordMetrics) {
                statsTracker.recordDecision(invalidDecision.action(), false, false);
                recordAuditLog(request, request.ipAddress(), invalidDecision);
            }
            return CompletableFuture.completedFuture(invalidDecision);
        }

        String normalizedIp = IpAddressUtil.normalize(parsedAddr.get());

        // 1. Local/private addresses never hit external providers
        if (IpAddressUtil.isLocalOrPrivate(parsedAddr.get())) {
            CheckDecision d = new CheckDecision(true, CheckAction.ALLOW_LOCAL,
                    "Local/private address", localClassification(normalizedIp), false, elapsedMs(startNanos));
            if (recordMetrics) {
                statsTracker.recordDecision(d.action(), false, false);
                recordAuditLog(request, normalizedIp, d);
            }
            return CompletableFuture.completedFuture(d);
        }

        // 2. Player, UUID, and IP/CIDR whitelists (works identically in offline & online mode)
        if (whitelistManager.isPlayerWhitelisted(request.playerName())) {
            CheckDecision d = new CheckDecision(true, CheckAction.ALLOW_WHITELIST_PLAYER,
                    "Trusted player whitelist", null, false, elapsedMs(startNanos));
            if (recordMetrics) {
                statsTracker.recordDecision(d.action(), false, false);
                recordAuditLog(request, normalizedIp, d);
            }
            return CompletableFuture.completedFuture(d);
        }
        if (whitelistManager.isUuidWhitelisted(request.playerUuid())) {
            CheckDecision d = new CheckDecision(true, CheckAction.ALLOW_WHITELIST_UUID,
                    "Trusted UUID whitelist", null, false, elapsedMs(startNanos));
            if (recordMetrics) {
                statsTracker.recordDecision(d.action(), false, false);
                recordAuditLog(request, normalizedIp, d);
            }
            return CompletableFuture.completedFuture(d);
        }
        if (whitelistManager.isIpWhitelisted(normalizedIp)) {
            CheckDecision d = new CheckDecision(true, CheckAction.ALLOW_WHITELIST_IP,
                    "Trusted IP/CIDR whitelist", null, false, elapsedMs(startNanos));
            if (recordMetrics) {
                statsTracker.recordDecision(d.action(), false, false);
                recordAuditLog(request, normalizedIp, d);
            }
            return CompletableFuture.completedFuture(d);
        }

        // 3. Global toggle
        if (!cfg.enabled()) {
            CheckDecision d = new CheckDecision(true, CheckAction.ALLOW_CLEAN,
                    "Gatekeep protection disabled", null, false, elapsedMs(startNanos));
            return CompletableFuture.completedFuture(d);
        }

        // 4. Local IP/CIDR blocklist
        if (ipBlocklistManager.isBlocked(normalizedIp)) {
            CheckDecision d = new CheckDecision(false, CheckAction.BLOCK_IP_BLOCKLIST,
                    "IP matched local blocklist", null, false, elapsedMs(startNanos));
            if (recordMetrics) {
                statsTracker.recordDecision(d.action(), false, false);
                recordAuditLog(request, normalizedIp, d);
            }
            return CompletableFuture.completedFuture(d);
        }

        // 5. Anti-bot velocity & multi-account checks (only for actual login attempts)
        boolean surgeActive = false;
        if (recordMetrics) {
            surgeActive = antiBotGuard.recordConnectionAndCheckSurge(cfg.antiBot());
            if (!antiBotGuard.checkAndRecordMultiAccount(normalizedIp, request.playerName(), cfg.antiBot())) {
                CheckDecision d = new CheckDecision(false, CheckAction.BLOCK_MULTI_ACCOUNT,
                        "Exceeded max accounts per IP (" + cfg.antiBot().maxAccountsPerIp() + ")",
                        null, false, elapsedMs(startNanos));
                statsTracker.recordDecision(d.action(), false, false);
                recordAuditLog(request, normalizedIp, d);
                return CompletableFuture.completedFuture(d);
            }
        }
        final boolean surgeTightened = surgeActive && cfg.antiBot().surgeAction() == SurgeAction.TIGHTEN_STRICT;
        final boolean surgeBlockUncached = surgeActive && cfg.antiBot().surgeAction() == SurgeAction.BLOCK_UNCACHED;

        // 6. Local Tor exit-node feed (O(1) memory check, avoids unnecessary API calls)
        if (cfg.detectTor() && torExitListProvider.isTorExitNode(normalizedIp)) {
            NetworkClassification torClass = NetworkClassification.builder(normalizedIp, "tor-exit-list")
                    .tor(true)
                    .confidence(0.98)
                    .classifiedAt(clock.instant())
                    .build();
            CheckDecision d = PolicyEvaluator.evaluateClassification(
                    torClass, cfg, whitelistManager, true, elapsedMs(startNanos), surgeTightened);
            if (recordMetrics) {
                statsTracker.recordDecision(d.action(), true, false);
                recordAuditLog(request, normalizedIp, d);
            }
            return CompletableFuture.completedFuture(d);
        }

        // 7. L1 in-memory cache check
        Optional<NetworkClassification> l1Hit = memoryCache.get(normalizedIp);
        if (l1Hit.isPresent()) {
            CheckDecision d = PolicyEvaluator.evaluateClassification(
                    l1Hit.get(), cfg, whitelistManager, true, elapsedMs(startNanos), surgeTightened);
            if (recordMetrics) {
                statsTracker.recordDecision(d.action(), true, false);
                recordAuditLog(request, normalizedIp, d);
            }
            return CompletableFuture.completedFuture(d);
        }

        // 8. L2 SQLite cache + single-flight async external lookup
        return CompletableFuture.supplyAsync(() -> checkL2Cache(normalizedIp, cfg), asyncExecutor)
                .thenCompose(l2Hit -> {
                    if (l2Hit.isPresent()) {
                        memoryCache.put(l2Hit.get());
                        CheckDecision d = PolicyEvaluator.evaluateClassification(
                                l2Hit.get(), cfg, whitelistManager, true, elapsedMs(startNanos), surgeTightened);
                        if (recordMetrics) {
                            statsTracker.recordDecision(d.action(), true, false);
                            recordAuditLog(request, normalizedIp, d);
                        }
                        return CompletableFuture.completedFuture(d);
                    }

                    if (surgeBlockUncached) {
                        CheckDecision surgeDecision = new CheckDecision(false, CheckAction.BLOCK_BOT_SURGE,
                                "Uncached connection rejected during active bot surge",
                                null, false, elapsedMs(startNanos));
                        if (recordMetrics) {
                            statsTracker.recordDecision(surgeDecision.action(), false, true);
                            recordAuditLog(request, normalizedIp, surgeDecision);
                        }
                        return CompletableFuture.completedFuture(surgeDecision);
                    }

                    return lookupWithCoalescing(normalizedIp, cfg)
                            .thenApply(optClass -> {
                                CheckDecision decision;
                                if (optClass.isPresent()) {
                                    NetworkClassification classified = optClass.get();
                                    cacheClassification(classified, cfg);
                                    decision = PolicyEvaluator.evaluateClassification(
                                            classified, cfg, whitelistManager, false, elapsedMs(startNanos), surgeTightened);
                                } else if (surgeTightened) {
                                    decision = new CheckDecision(false, CheckAction.BLOCK_BOT_SURGE,
                                            "Provider outage during active bot surge",
                                            null, false, elapsedMs(startNanos));
                                } else {
                                    decision = handleOutageFallback(cfg,
                                            "All detection providers unavailable or failed", elapsedMs(startNanos));
                                }
                                if (recordMetrics) {
                                    statsTracker.recordDecision(decision.action(), false, true);
                                    recordAuditLog(request, normalizedIp, decision);
                                }
                                return decision;
                            });
                });
    }

    private Optional<NetworkClassification> checkL2Cache(String normalizedIp, GatekeepConfig cfg) {
        if (!cfg.persistCacheToSqlite() || cfg.cacheDurationMinutes() <= 0) {
            return Optional.empty();
        }
        try {
            return storage.getCachedIp(normalizedIp, clock.instant());
        } catch (Exception e) {
            LOGGER.warn("SQLite L2 cache read failed for {}: {}", normalizedIp, e.getMessage());
            return Optional.empty();
        }
    }

    private void cacheClassification(NetworkClassification classification, GatekeepConfig cfg) {
        if (cfg.cacheDurationMinutes() <= 0) {
            return;
        }
        memoryCache.put(classification);
        if (cfg.persistCacheToSqlite()) {
            Instant expiresAt = clock.instant().plus(cfg.cacheDuration());
            asyncExecutor.execute(() -> {
                try {
                    storage.putCachedIp(classification, expiresAt);
                } catch (Exception e) {
                    LOGGER.warn("Failed to persist IP cache entry to SQLite: {}", e.getMessage());
                }
            });
        }
    }

    private CompletableFuture<Optional<NetworkClassification>> lookupWithCoalescing(
            String normalizedIp,
            GatekeepConfig cfg
    ) {
        CompletableFuture<Optional<NetworkClassification>> existing = inFlightLookups.get(normalizedIp);
        if (existing != null) {
            return existing;
        }

        CompletableFuture<Optional<NetworkClassification>> created = new CompletableFuture<>();
        CompletableFuture<Optional<NetworkClassification>> raced = inFlightLookups.putIfAbsent(normalizedIp, created);
        if (raced != null) {
            return raced;
        }

        executeProviderLookup(normalizedIp, cfg)
                .whenComplete((result, err) -> {
                    inFlightLookups.remove(normalizedIp, created);
                    if (err != null) {
                        created.complete(Optional.empty());
                    } else {
                        created.complete(result);
                    }
                });
        return created;
    }

    private CompletableFuture<Optional<NetworkClassification>> executeProviderLookup(
            String normalizedIp,
            GatekeepConfig cfg
    ) {
        List<DetectionProvider> active = this.providers.stream()
                .filter(p -> p.isAvailable() && !p.isOnCooldown())
                .toList();

        if (active.isEmpty()) {
            return CompletableFuture.completedFuture(Optional.empty());
        }

        if (cfg.strategy() == DetectionStrategy.AGGREGATE) {
            return queryAggregate(normalizedIp, active);
        }
        return queryFirstAvailable(normalizedIp, active, 0);
    }

    private CompletableFuture<Optional<NetworkClassification>> queryFirstAvailable(
            String normalizedIp,
            List<DetectionProvider> active,
            int index
    ) {
        if (index >= active.size()) {
            return CompletableFuture.completedFuture(Optional.empty());
        }
        DetectionProvider provider = active.get(index);
        return provider.checkIp(normalizedIp).thenCompose(result -> {
            if (result instanceof ProviderResult.Success success) {
                return CompletableFuture.completedFuture(Optional.of(success.classification()));
            }
            if (result instanceof ProviderResult.Failure || result instanceof ProviderResult.RateLimited) {
                statsTracker.recordApiError();
            }
            return queryFirstAvailable(normalizedIp, active, index + 1);
        });
    }

    private CompletableFuture<Optional<NetworkClassification>> queryAggregate(
            String normalizedIp,
            List<DetectionProvider> active
    ) {
        List<CompletableFuture<ProviderResult>> futures = active.stream()
                .map(p -> p.checkIp(normalizedIp))
                .toList();

        return CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new))
                .thenApply(ignored -> {
                    List<NetworkClassification> successes = new ArrayList<>();
                    for (CompletableFuture<ProviderResult> f : futures) {
                        ProviderResult res = f.join();
                        if (res instanceof ProviderResult.Success success) {
                            successes.add(success.classification());
                        } else if (res instanceof ProviderResult.Failure || res instanceof ProviderResult.RateLimited) {
                            statsTracker.recordApiError();
                        }
                    }
                    if (successes.isEmpty()) {
                        return Optional.empty();
                    }
                    return Optional.of(mergeClassifications(normalizedIp, successes));
                });
    }

    private NetworkClassification mergeClassifications(String ip, List<NetworkClassification> list) {
        if (list.size() == 1) {
            return list.getFirst();
        }
        boolean vpn = false;
        boolean proxy = false;
        boolean tor = false;
        boolean datacenter = false;
        boolean mobile = false;
        boolean mixed = false;
        boolean allUncertain = true;
        String asn = null;
        String isp = null;
        String org = null;
        String country = null;
        int maxRisk = -1;
        double confidenceSum = 0.0;
        StringBuilder providersUsed = new StringBuilder();

        for (NetworkClassification c : list) {
            vpn |= c.vpn();
            proxy |= c.proxy();
            tor |= c.tor();
            datacenter |= c.datacenter();
            mobile |= c.mobile();
            mixed |= c.mixedNetwork();
            allUncertain &= c.uncertain();
            if (asn == null && c.asn() != null) asn = c.asn();
            if (isp == null && c.isp() != null) isp = c.isp();
            if (org == null && c.organization() != null) org = c.organization();
            if (country == null && c.countryCode() != null) country = c.countryCode();
            if (c.riskScore() > maxRisk) maxRisk = c.riskScore();
            confidenceSum += c.confidence();
            if (!providersUsed.isEmpty()) providersUsed.append("+");
            providersUsed.append(c.provider());
        }

        // In BALANCED/LENIENT mode, if multiple providers responded and disagree on whether it's uncertain,
        // non-uncertain signal takes precedence only when threat is corroborated or high-confidence.
        return new NetworkClassification(
                ip, vpn, proxy, tor, datacenter, mobile, mixed, allUncertain,
                asn, isp, org, country, maxRisk, confidenceSum / list.size(),
                providersUsed.toString(), clock.instant()
        );
    }

    private CheckDecision handleOutageFallback(GatekeepConfig cfg, String detail, long latencyMs) {
        if (cfg.failMode() == FailMode.FAIL_CLOSED) {
            return new CheckDecision(false, CheckAction.BLOCK_FAIL_CLOSED, detail, null, false, latencyMs);
        }
        return new CheckDecision(true, CheckAction.ALLOW_FAIL_OPEN, detail, null, false, latencyMs);
    }

    private void recordAuditLog(CheckRequest request, String normalizedIp, CheckDecision decision) {
        GatekeepConfig cfg = this.config;
        boolean shouldLog = decision.allowed() ? cfg.logAllowed() : cfg.logBlocked();
        if (!shouldLog) {
            return;
        }
        String loggedIp = cfg.anonymizeIps() ? IpAddressUtil.anonymize(normalizedIp) : normalizedIp;
        String summary = decision.classification() != null
                ? decision.classification().summary()
                : decision.action().defaultDescription();
        BlockedConnectionLog entry = new BlockedConnectionLog(
                0L,
                request.playerName(),
                request.playerUuid() != null ? request.playerUuid().toString() : null,
                loggedIp,
                decision.action(),
                decision.allowed(),
                decision.reason(),
                decision.providerName(),
                summary,
                clock.instant()
        );
        asyncExecutor.execute(() -> {
            try {
                storage.recordCheckLog(entry);
            } catch (Exception e) {
                LOGGER.warn("Failed to record check log to SQLite: {}", e.getMessage());
            }
        });
    }

    private NetworkClassification localClassification(String normalizedIp) {
        return NetworkClassification.builder(normalizedIp, "local")
                .confidence(1.0)
                .classifiedAt(clock.instant())
                .build();
    }

    private static List<DetectionProvider> sortProviders(List<DetectionProvider> providers) {
        return providers.stream()
                .sorted(Comparator.comparingInt(DetectionProvider::priority))
                .toList();
    }

    private static long elapsedMs(long startNanos) {
        return Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
    }
}
