package com.gatekeep.core.config;

import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Immutable configuration model for the Gatekeep core detection engine.
 */
public record GatekeepConfig(
        boolean enabled,
        boolean detectVpn,
        boolean detectProxy,
        boolean detectTor,
        boolean detectDatacenter,
        Strictness strictness,
        FailMode failMode,
        DetectionStrategy strategy,
        int connectionTimeoutMs,
        int maxRiskScore,
        GeoMode geoMode,
        Set<String> geoCountries,
        int cacheDurationMinutes,
        int cacheMaxEntries,
        boolean persistCacheToSqlite,
        boolean torListEnabled,
        String torListUrl,
        int torListRefreshMinutes,
        ProviderSettings proxyCheck,
        ProviderSettings ipApi,
        ProviderSettings ipHub,
        ProviderSettings vpnApiIo,
        boolean allowMobileNetworks,
        boolean allowMixedResidential,
        boolean ignoreUncertain,
        Set<String> trustedAsns,
        List<String> trustedIspKeywords,
        Set<String> blockedAsns,
        Set<String> blockedIps,
        AntiBotSettings antiBot,
        Set<String> whitelistedPlayers,
        Set<String> whitelistedUuids,
        Set<String> whitelistedIps,
        boolean logBlocked,
        boolean logAllowed,
        boolean anonymizeIps,
        int logRetentionDays
) {
    public GatekeepConfig {
        Objects.requireNonNull(strictness, "strictness");
        Objects.requireNonNull(failMode, "failMode");
        Objects.requireNonNull(strategy, "strategy");
        Objects.requireNonNull(geoMode, "geoMode");
        Objects.requireNonNull(torListUrl, "torListUrl");
        Objects.requireNonNull(proxyCheck, "proxyCheck");
        Objects.requireNonNull(ipApi, "ipApi");
        Objects.requireNonNull(ipHub, "ipHub");
        Objects.requireNonNull(vpnApiIo, "vpnApiIo");
        Objects.requireNonNull(antiBot, "antiBot");
        geoCountries = geoCountries.stream()
                .filter(Objects::nonNull)
                .map(s -> s.trim().toUpperCase(Locale.ROOT))
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
        trustedAsns = Set.copyOf(trustedAsns);
        trustedIspKeywords = List.copyOf(trustedIspKeywords);
        blockedAsns = Set.copyOf(blockedAsns);
        blockedIps = Set.copyOf(blockedIps);
        whitelistedPlayers = Set.copyOf(whitelistedPlayers);
        whitelistedUuids = Set.copyOf(whitelistedUuids);
        whitelistedIps = Set.copyOf(whitelistedIps);
        connectionTimeoutMs = Math.max(250, connectionTimeoutMs);
        maxRiskScore = maxRiskScore < 0 ? -1 : Math.min(100, maxRiskScore);
        cacheDurationMinutes = Math.max(0, cacheDurationMinutes);
        cacheMaxEntries = Math.max(100, cacheMaxEntries);
        torListRefreshMinutes = Math.max(5, torListRefreshMinutes);
        logRetentionDays = Math.max(1, logRetentionDays);
    }

    public Duration cacheDuration() {
        return Duration.ofMinutes(cacheDurationMinutes);
    }

    public Duration connectionTimeout() {
        return Duration.ofMillis(connectionTimeoutMs);
    }

    public enum Strictness {
        LENIENT,
        BALANCED,
        STRICT
    }

    public enum FailMode {
        FAIL_OPEN,
        FAIL_CLOSED
    }

    public enum DetectionStrategy {
        FIRST_AVAILABLE,
        AGGREGATE
    }

    public enum GeoMode {
        DISABLED,
        ALLOW_LIST,
        BLOCK_LIST
    }

    public enum SurgeAction {
        TIGHTEN_STRICT,
        BLOCK_UNCACHED
    }

    public record AntiBotSettings(
            boolean multiAccountEnabled,
            int maxAccountsPerIp,
            int accountWindowMinutes,
            boolean surgeProtectionEnabled,
            int surgeMaxConnectionsPerSecond,
            int surgeDurationSeconds,
            SurgeAction surgeAction
    ) {
        public AntiBotSettings {
            Objects.requireNonNull(surgeAction, "surgeAction");
            maxAccountsPerIp = Math.max(1, maxAccountsPerIp);
            accountWindowMinutes = Math.max(1, accountWindowMinutes);
            surgeMaxConnectionsPerSecond = Math.max(2, surgeMaxConnectionsPerSecond);
            surgeDurationSeconds = Math.max(5, surgeDurationSeconds);
        }

        public static AntiBotSettings disabled() {
            return new AntiBotSettings(false, 3, 15, false, 15, 60, SurgeAction.TIGHTEN_STRICT);
        }
    }

    public record ProviderSettings(
            boolean enabled,
            String apiKey,
            int priority,
            int cooldownSeconds,
            String endpointUrl
    ) {
        public ProviderSettings {
            apiKey = apiKey == null ? "" : apiKey.trim();
            cooldownSeconds = Math.max(5, cooldownSeconds);
            endpointUrl = endpointUrl == null ? "" : endpointUrl.trim();
        }

        public boolean hasApiKey() {
            return !apiKey.isBlank();
        }
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private boolean enabled = true;
        private boolean detectVpn = true;
        private boolean detectProxy = true;
        private boolean detectTor = true;
        private boolean detectDatacenter = false;
        private Strictness strictness = Strictness.BALANCED;
        private FailMode failMode = FailMode.FAIL_OPEN;
        private DetectionStrategy strategy = DetectionStrategy.FIRST_AVAILABLE;
        private int connectionTimeoutMs = 3000;
        private int maxRiskScore = -1;
        private GeoMode geoMode = GeoMode.DISABLED;
        private Set<String> geoCountries = Set.of();
        private int cacheDurationMinutes = 360;
        private int cacheMaxEntries = 10_000;
        private boolean persistCacheToSqlite = true;
        private boolean torListEnabled = true;
        private String torListUrl = "https://check.torproject.org/torbulkexitlist";
        private int torListRefreshMinutes = 60;
        private ProviderSettings proxyCheck = new ProviderSettings(true, "", 1, 60, "https://proxycheck.io/v2");
        private ProviderSettings ipApi = new ProviderSettings(true, "", 2, 60, "http://ip-api.com/json");
        private ProviderSettings ipHub = new ProviderSettings(false, "", 3, 60, "https://v2.api.iphub.info/ip");
        private ProviderSettings vpnApiIo = new ProviderSettings(false, "", 4, 60, "https://vpnapi.io/api");
        private boolean allowMobileNetworks = true;
        private boolean allowMixedResidential = true;
        private boolean ignoreUncertain = true;
        private Set<String> trustedAsns = Set.of();
        private List<String> trustedIspKeywords = List.of();
        private Set<String> blockedAsns = Set.of();
        private Set<String> blockedIps = Set.of();
        private AntiBotSettings antiBot = AntiBotSettings.disabled();
        private Set<String> whitelistedPlayers = Set.of();
        private Set<String> whitelistedUuids = Set.of();
        private Set<String> whitelistedIps = Set.of();
        private boolean logBlocked = true;
        private boolean logAllowed = false;
        private boolean anonymizeIps = false;
        private int logRetentionDays = 30;

        public Builder enabled(boolean enabled) { this.enabled = enabled; return this; }
        public Builder detectVpn(boolean detectVpn) { this.detectVpn = detectVpn; return this; }
        public Builder detectProxy(boolean detectProxy) { this.detectProxy = detectProxy; return this; }
        public Builder detectTor(boolean detectTor) { this.detectTor = detectTor; return this; }
        public Builder detectDatacenter(boolean detectDatacenter) { this.detectDatacenter = detectDatacenter; return this; }
        public Builder strictness(Strictness strictness) { this.strictness = strictness; return this; }
        public Builder failMode(FailMode failMode) { this.failMode = failMode; return this; }
        public Builder strategy(DetectionStrategy strategy) { this.strategy = strategy; return this; }
        public Builder connectionTimeoutMs(int connectionTimeoutMs) { this.connectionTimeoutMs = connectionTimeoutMs; return this; }
        public Builder maxRiskScore(int maxRiskScore) { this.maxRiskScore = maxRiskScore; return this; }
        public Builder geoMode(GeoMode geoMode) { this.geoMode = geoMode; return this; }
        public Builder geoCountries(Set<String> geoCountries) { this.geoCountries = geoCountries; return this; }
        public Builder cacheDurationMinutes(int cacheDurationMinutes) { this.cacheDurationMinutes = cacheDurationMinutes; return this; }
        public Builder cacheMaxEntries(int cacheMaxEntries) { this.cacheMaxEntries = cacheMaxEntries; return this; }
        public Builder persistCacheToSqlite(boolean persistCacheToSqlite) { this.persistCacheToSqlite = persistCacheToSqlite; return this; }
        public Builder torListEnabled(boolean torListEnabled) { this.torListEnabled = torListEnabled; return this; }
        public Builder torListUrl(String torListUrl) { this.torListUrl = torListUrl; return this; }
        public Builder torListRefreshMinutes(int torListRefreshMinutes) { this.torListRefreshMinutes = torListRefreshMinutes; return this; }
        public Builder proxyCheck(ProviderSettings proxyCheck) { this.proxyCheck = proxyCheck; return this; }
        public Builder ipApi(ProviderSettings ipApi) { this.ipApi = ipApi; return this; }
        public Builder ipHub(ProviderSettings ipHub) { this.ipHub = ipHub; return this; }
        public Builder vpnApiIo(ProviderSettings vpnApiIo) { this.vpnApiIo = vpnApiIo; return this; }
        public Builder allowMobileNetworks(boolean allowMobileNetworks) { this.allowMobileNetworks = allowMobileNetworks; return this; }
        public Builder allowMixedResidential(boolean allowMixedResidential) { this.allowMixedResidential = allowMixedResidential; return this; }
        public Builder ignoreUncertain(boolean ignoreUncertain) { this.ignoreUncertain = ignoreUncertain; return this; }
        public Builder trustedAsns(Set<String> trustedAsns) { this.trustedAsns = trustedAsns; return this; }
        public Builder trustedIspKeywords(List<String> trustedIspKeywords) { this.trustedIspKeywords = trustedIspKeywords; return this; }
        public Builder blockedAsns(Set<String> blockedAsns) { this.blockedAsns = blockedAsns; return this; }
        public Builder blockedIps(Set<String> blockedIps) { this.blockedIps = blockedIps; return this; }
        public Builder antiBot(AntiBotSettings antiBot) { this.antiBot = antiBot; return this; }
        public Builder whitelistedPlayers(Set<String> whitelistedPlayers) { this.whitelistedPlayers = whitelistedPlayers; return this; }
        public Builder whitelistedUuids(Set<String> whitelistedUuids) { this.whitelistedUuids = whitelistedUuids; return this; }
        public Builder whitelistedIps(Set<String> whitelistedIps) { this.whitelistedIps = whitelistedIps; return this; }
        public Builder logBlocked(boolean logBlocked) { this.logBlocked = logBlocked; return this; }
        public Builder logAllowed(boolean logAllowed) { this.logAllowed = logAllowed; return this; }
        public Builder anonymizeIps(boolean anonymizeIps) { this.anonymizeIps = anonymizeIps; return this; }
        public Builder logRetentionDays(int logRetentionDays) { this.logRetentionDays = logRetentionDays; return this; }

        public GatekeepConfig build() {
            return new GatekeepConfig(
                    enabled, detectVpn, detectProxy, detectTor, detectDatacenter,
                    strictness, failMode, strategy, connectionTimeoutMs, maxRiskScore,
                    geoMode, geoCountries, cacheDurationMinutes,
                    cacheMaxEntries, persistCacheToSqlite, torListEnabled, torListUrl,
                    torListRefreshMinutes, proxyCheck, ipApi, ipHub, vpnApiIo,
                    allowMobileNetworks, allowMixedResidential, ignoreUncertain,
                    trustedAsns, trustedIspKeywords, blockedAsns, blockedIps, antiBot,
                    whitelistedPlayers, whitelistedUuids, whitelistedIps,
                    logBlocked, logAllowed, anonymizeIps, logRetentionDays
            );
        }
    }
}
