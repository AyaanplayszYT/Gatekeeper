package com.gatekeep.core.engine;

import com.gatekeep.core.cache.InMemoryIpCache;
import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.config.GatekeepConfig.DetectionStrategy;
import com.gatekeep.core.config.GatekeepConfig.FailMode;
import com.gatekeep.core.config.GatekeepConfig.Strictness;
import com.gatekeep.core.model.CheckAction;
import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.CheckRequest;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.model.ProviderResult;
import com.gatekeep.core.provider.DetectionProvider;
import com.gatekeep.core.provider.TorExitListProvider;
import com.gatekeep.core.storage.SqliteStorage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;

class DetectionEngineTest {

    private SqliteStorage storage;
    private ExecutorService executor;
    private Clock clock;

    @BeforeEach
    void setUp() {
        storage = SqliteStorage.inMemory();
        storage.initialize();
        executor = Executors.newVirtualThreadPerTaskExecutor();
        clock = Clock.systemUTC();
    }

    @AfterEach
    void tearDown() {
        storage.close();
        executor.shutdownNow();
    }

    private static final class StubProvider implements DetectionProvider {
        private final String name;
        private final int priority;
        private final Function<String, CompletableFuture<ProviderResult>> handler;
        final AtomicInteger calls = new AtomicInteger();

        StubProvider(String name, int priority, Function<String, CompletableFuture<ProviderResult>> handler) {
            this.name = name;
            this.priority = priority;
            this.handler = handler;
        }

        @Override public String name() { return name; }
        @Override public int priority() { return priority; }
        @Override public boolean isAvailable() { return true; }
        @Override public boolean isOnCooldown() { return false; }
        @Override public long cooldownRemainingSeconds() { return 0; }
        @Override public void resetCooldown() { }
        @Override
        public CompletableFuture<ProviderResult> checkIp(String normalizedIp) {
            calls.incrementAndGet();
            return handler.apply(normalizedIp);
        }
    }

    private DetectionEngine createEngine(GatekeepConfig cfg, List<DetectionProvider> providers, TorExitListProvider tor) {
        InMemoryIpCache cache = new InMemoryIpCache(cfg.cacheMaxEntries(), cfg.cacheDuration(), clock);
        WhitelistManager wl = new WhitelistManager(storage, cfg);
        StatsTracker stats = new StatsTracker();
        stats.loadFrom(storage);
        return new DetectionEngine(cfg, providers, tor, cache, storage, wl, stats, clock, executor);
    }

    private TorExitListProvider emptyTor() {
        return new TorExitListProvider(HttpClient.newHttpClient(), true, "", 1000);
    }

    @Test
    void allowsLocalAndWhitelistedWithoutCallingProviders() {
        StubProvider stub = new StubProvider("stub", 1, ip -> {
            fail("Provider should not be called for local or whitelisted connections");
            return null;
        });

        GatekeepConfig cfg = GatekeepConfig.builder()
                .whitelistedPlayers(Set.of("OfflineFriend"))
                .whitelistedIps(Set.of("203.0.113.0/24"))
                .build();
        DetectionEngine engine = createEngine(cfg, List.of(stub), emptyTor());

        CheckDecision local = engine.evaluate(new CheckRequest("Steve", null, "127.0.0.1"), true).join();
        assertTrue(local.allowed());
        assertEquals(CheckAction.ALLOW_LOCAL, local.action());

        CheckDecision playerWl = engine.evaluate(new CheckRequest("offlinefriend", UUID.randomUUID(), "198.51.100.4"), true).join();
        assertTrue(playerWl.allowed());
        assertEquals(CheckAction.ALLOW_WHITELIST_PLAYER, playerWl.action());

        CheckDecision cidrWl = engine.evaluate(new CheckRequest("Alex", null, "203.0.113.44"), true).join();
        assertTrue(cidrWl.allowed());
        assertEquals(CheckAction.ALLOW_WHITELIST_IP, cidrWl.action());

        assertEquals(0, stub.calls.get());
    }

    @Test
    void blocksTorViaLocalFeedWithoutApiCalls() {
        StubProvider stub = new StubProvider("stub", 1, ip -> {
            fail("Provider should not be called when Tor exit list matches");
            return null;
        });
        TorExitListProvider tor = emptyTor();
        tor.seedExitNodes(Set.of("198.51.100.99"));

        DetectionEngine engine = createEngine(GatekeepConfig.builder().build(), List.of(stub), tor);
        CheckDecision d = engine.evaluate(new CheckRequest("Anon", null, "198.51.100.99"), true).join();
        assertFalse(d.allowed());
        assertEquals(CheckAction.BLOCK_TOR, d.action());
        assertEquals(0, stub.calls.get());
    }

    @Test
    void coalescesConcurrentLookupsAndCachesResult() {
        StubProvider stub = new StubProvider("stub", 1, ip -> CompletableFuture.supplyAsync(() -> {
            try {
                Thread.sleep(60);
            } catch (InterruptedException ignored) { }
            return new ProviderResult.Success("stub", NetworkClassification.builder(ip, "stub").vpn(true).build());
        }));

        DetectionEngine engine = createEngine(GatekeepConfig.builder().build(), List.of(stub), emptyTor());

        List<CompletableFuture<CheckDecision>> concurrent = new ArrayList<>();
        for (int i = 0; i < 15; i++) {
            concurrent.add(engine.evaluate(new CheckRequest("Bot" + i, null, "198.51.100.12"), true));
        }
        CompletableFuture.allOf(concurrent.toArray(CompletableFuture[]::new)).join();

        assertEquals(1, stub.calls.get(), "Concurrent identical IP lookups must coalesce to 1 provider call");
        for (CompletableFuture<CheckDecision> f : concurrent) {
            assertFalse(f.join().allowed());
            assertEquals(CheckAction.BLOCK_VPN, f.join().action());
        }

        // Subsequent lookup hits L1 cache
        CheckDecision cached = engine.evaluate(new CheckRequest("Bot99", null, "198.51.100.12"), true).join();
        assertTrue(cached.fromCache());
        assertEquals(1, stub.calls.get());
    }

    @Test
    void failsOverWhenPrimaryErrorsAndRespectsFailOpenOrClosed() {
        StubProvider failing = new StubProvider("primary", 1, ip ->
                CompletableFuture.completedFuture(new ProviderResult.Failure("primary", "timeout")));
        StubProvider backup = new StubProvider("backup", 2, ip ->
                CompletableFuture.completedFuture(new ProviderResult.Success("backup",
                        NetworkClassification.builder(ip, "backup").proxy(true).build())));

        DetectionEngine failoverEngine = createEngine(
                GatekeepConfig.builder().strategy(DetectionStrategy.FIRST_AVAILABLE).build(),
                List.of(failing, backup), emptyTor());

        CheckDecision d = failoverEngine.evaluate(new CheckRequest("Player1", null, "198.51.100.20"), true).join();
        assertFalse(d.allowed());
        assertEquals(CheckAction.BLOCK_PROXY, d.action());
        assertEquals("backup", d.providerName());

        // Total outage: FAIL_OPEN vs FAIL_CLOSED
        DetectionEngine openEngine = createEngine(
                GatekeepConfig.builder().failMode(FailMode.FAIL_OPEN).build(),
                List.of(failing), emptyTor());
        CheckDecision openDecision = openEngine.evaluate(new CheckRequest("P1", null, "198.51.100.21"), true).join();
        assertTrue(openDecision.allowed());
        assertEquals(CheckAction.ALLOW_FAIL_OPEN, openDecision.action());

        DetectionEngine closedEngine = createEngine(
                GatekeepConfig.builder().failMode(FailMode.FAIL_CLOSED).build(),
                List.of(failing), emptyTor());
        CheckDecision closedDecision = closedEngine.evaluate(new CheckRequest("P2", null, "198.51.100.22"), true).join();
        assertFalse(closedDecision.allowed());
        assertEquals(CheckAction.BLOCK_FAIL_CLOSED, closedDecision.action());
    }

    @Test
    void respectsMobileMixedUncertainAndIspOverrides() {
        StubProvider mobileCarrier = new StubProvider("p", 1, ip ->
                CompletableFuture.completedFuture(new ProviderResult.Success("p",
                        NetworkClassification.builder(ip, "p")
                                .datacenter(true)
                                .mobile(true)
                                .asn("AS21928")
                                .isp("T-Mobile USA")
                                .build())));

        GatekeepConfig balancedDatacenter = GatekeepConfig.builder()
                .detectDatacenter(true)
                .allowMobileNetworks(true)
                .strictness(Strictness.BALANCED)
                .anonymizeIps(true)
                .build();

        DetectionEngine engine = createEngine(balancedDatacenter, List.of(mobileCarrier), emptyTor());
        CheckDecision mobileDecision = engine.evaluate(new CheckRequest("MobileUser", null, "198.51.100.30"), true).join();
        assertTrue(mobileDecision.allowed());
        assertEquals(CheckAction.ALLOW_MOBILE_OVERRIDE, mobileDecision.action());

        // Mixed network allowed under BALANCED, blocked under STRICT
        StubProvider mixedProvider = new StubProvider("mixed", 1, ip ->
                CompletableFuture.completedFuture(new ProviderResult.Success("mixed",
                        NetworkClassification.builder(ip, "mixed")
                                .datacenter(true)
                                .mixedNetwork(true)
                                .uncertain(false)
                                .build())));
        DetectionEngine balancedEngine = createEngine(balancedDatacenter, List.of(mixedProvider), emptyTor());
        assertTrue(balancedEngine.evaluate(CheckRequest.forIpOnly("198.51.100.31"), false).join().allowed());

        GatekeepConfig strictCfg = GatekeepConfig.builder()
                .detectDatacenter(true)
                .strictness(Strictness.STRICT)
                .ignoreUncertain(false)
                .build();
        DetectionEngine strictEngine = createEngine(strictCfg, List.of(mixedProvider), emptyTor());
        assertFalse(strictEngine.evaluate(CheckRequest.forIpOnly("198.51.100.31"), false).join().allowed());
    }

    @Test
    void anonymizesIpsInAuditLogsWhenConfigured() throws Exception {
        StubProvider vpnProvider = new StubProvider("p", 1, ip ->
                CompletableFuture.completedFuture(new ProviderResult.Success("p",
                        NetworkClassification.builder(ip, "p").vpn(true).build())));

        GatekeepConfig cfg = GatekeepConfig.builder().anonymizeIps(true).logBlocked(true).build();
        DetectionEngine engine = createEngine(cfg, List.of(vpnProvider), emptyTor());
        engine.evaluate(new CheckRequest("VpnUser", null, "198.51.100.88"), true).join();

        // Virtual-thread audit log write finishes asynchronously; wait briefly for flush
        Thread.sleep(100);
        var logs = storage.getRecentLogs(5);
        assertEquals(1, logs.size());
        assertEquals("198.51.100.0", logs.getFirst().ipAddress());
    }
}
