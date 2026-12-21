package com.gatekeep.paper.config;

import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.config.GatekeepConfig.DetectionStrategy;
import com.gatekeep.core.config.GatekeepConfig.FailMode;
import com.gatekeep.core.config.GatekeepConfig.ProviderSettings;
import com.gatekeep.core.config.GatekeepConfig.Strictness;
import com.gatekeep.core.model.CheckAction;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.FileConfiguration;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Translates Paper/Bukkit {@link FileConfiguration} into immutable core configuration objects.
 */
public final class PaperConfigLoader {

    public record LoadedConfig(
            GatekeepConfig coreConfig,
            MessageConfig messages,
            boolean startupBanner,
            boolean consoleAlerts,
            boolean notifyStaff
    ) {
    }

    public record MessageConfig(
            String prefix,
            String kickDefault,
            String kickVpn,
            String kickProxy,
            String kickTor,
            String kickDatacenter,
            String kickAsn,
            String kickFailClosed
    ) {
        public String templateFor(CheckAction action) {
            return switch (action) {
                case BLOCK_VPN -> kickVpn;
                case BLOCK_PROXY -> kickProxy;
                case BLOCK_TOR -> kickTor;
                case BLOCK_DATACENTER -> kickDatacenter;
                case BLOCK_ASN -> kickAsn;
                case BLOCK_FAIL_CLOSED -> kickFailClosed;
                default -> kickDefault;
            };
        }
    }

    private PaperConfigLoader() {
    }

    public static LoadedConfig load(FileConfiguration cfg) {
        GatekeepConfig core = GatekeepConfig.builder()
                .enabled(cfg.getBoolean("enabled", true))
                .detectVpn(cfg.getBoolean("detection.vpn", true))
                .detectProxy(cfg.getBoolean("detection.proxy", true))
                .detectTor(cfg.getBoolean("detection.tor", true))
                .detectDatacenter(cfg.getBoolean("detection.datacenter", false))
                .strictness(parseEnum(cfg.getString("detection.strictness"), Strictness.class, Strictness.BALANCED))
                .strategy(parseEnum(cfg.getString("detection.strategy"), DetectionStrategy.class, DetectionStrategy.FIRST_AVAILABLE))
                .failMode(parseEnum(cfg.getString("detection.fail-mode"), FailMode.class, FailMode.FAIL_OPEN))
                .connectionTimeoutMs(cfg.getInt("detection.connection-timeout-ms", 3000))
                .cacheDurationMinutes(cfg.getInt("cache.duration-minutes", 360))
                .cacheMaxEntries(cfg.getInt("cache.max-entries", 10_000))
                .persistCacheToSqlite(cfg.getBoolean("cache.persist-to-sqlite", true))
                .torListEnabled(cfg.getBoolean("tor-exit-list.enabled", true))
                .torListUrl(cfg.getString("tor-exit-list.url", "https://check.torproject.org/torbulkexitlist"))
                .torListRefreshMinutes(cfg.getInt("tor-exit-list.refresh-minutes", 60))
                .proxyCheck(loadProvider(cfg.getConfigurationSection("providers.proxycheck"),
                        true, 1, "https://proxycheck.io/v2"))
                .ipApi(loadProvider(cfg.getConfigurationSection("providers.ip-api"),
                        true, 2, ""))
                .ipHub(loadProvider(cfg.getConfigurationSection("providers.iphub"),
                        false, 3, "https://v2.api.iphub.info/ip"))
                .vpnApiIo(loadProvider(cfg.getConfigurationSection("providers.vpnapi-io"),
                        false, 4, "https://vpnapi.io/api"))
                .vpnDetection(loadProvider(cfg.getConfigurationSection("providers.vpndetection"),
                        false, 5, "https://api.vpndetection.io"))
                .allowMobileNetworks(cfg.getBoolean("overrides.allow-mobile-networks", true))
                .allowMixedResidential(cfg.getBoolean("overrides.allow-mixed-residential", true))
                .ignoreUncertain(cfg.getBoolean("overrides.ignore-uncertain", true))
                .trustedAsns(Set.copyOf(cfg.getStringList("overrides.trusted-asns")))
                .trustedIspKeywords(List.copyOf(cfg.getStringList("overrides.trusted-isp-keywords")))
                .blockedAsns(Set.copyOf(cfg.getStringList("overrides.blocked-asns")))
                .whitelistedPlayers(Set.copyOf(cfg.getStringList("whitelist.players")))
                .whitelistedUuids(Set.copyOf(cfg.getStringList("whitelist.uuids")))
                .whitelistedIps(Set.copyOf(cfg.getStringList("whitelist.ips")))
                .logBlocked(cfg.getBoolean("logging.log-blocked", true))
                .logAllowed(cfg.getBoolean("logging.log-allowed", false))
                .anonymizeIps(cfg.getBoolean("logging.anonymize-ips", false))
                .logRetentionDays(cfg.getInt("logging.retention-days", 30))
                .build();

        MessageConfig messages = new MessageConfig(
                cfg.getString("messages.prefix", "<dark_gray>[<aqua>Gatekeep<dark_gray>] "),
                cfg.getString("messages.kick.default", "<red>Connection blocked by Gatekeep: <white>{reason}"),
                cfg.getString("messages.kick.vpn", "<red>VPN connections are not permitted on this server."),
                cfg.getString("messages.kick.proxy", "<red>Proxy connections are not permitted on this server."),
                cfg.getString("messages.kick.tor", "<red>Tor connections are not permitted on this server."),
                cfg.getString("messages.kick.datacenter", "<red>Datacenter/hosting connections are not permitted on this server."),
                cfg.getString("messages.kick.asn", "<red>Your network ({asn}) is restricted on this server."),
                cfg.getString("messages.kick.fail-closed", "<red>Unable to verify your network right now. Please try again shortly.")
        );

        boolean startupBanner = cfg.getBoolean("startup-banner", true);
        boolean consoleAlerts = cfg.getBoolean("logging.console-alerts", true);
        boolean notifyStaff = cfg.getBoolean("logging.notify-staff", true);

        return new LoadedConfig(core, messages, startupBanner, consoleAlerts, notifyStaff);
    }

    private static ProviderSettings loadProvider(
            ConfigurationSection section,
            boolean defaultEnabled,
            int defaultPriority,
            String defaultUrl
    ) {
        if (section == null) {
            return new ProviderSettings(defaultEnabled, "", defaultPriority, 60, defaultUrl);
        }
        return new ProviderSettings(
                section.getBoolean("enabled", defaultEnabled),
                section.getString("api-key", ""),
                section.getInt("priority", defaultPriority),
                section.getInt("cooldown-seconds", 60),
                section.getString("endpoint-url", defaultUrl)
        );
    }

    private static <E extends Enum<E>> E parseEnum(String raw, Class<E> enumType, E fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        String normalized = raw.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        try {
            return Enum.valueOf(enumType, normalized);
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }
}
