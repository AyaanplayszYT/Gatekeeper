package com.gatekeep.paper.config;

import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.config.GatekeepConfig.AntiBotSettings;
import com.gatekeep.core.config.GatekeepConfig.DetectionStrategy;
import com.gatekeep.core.config.GatekeepConfig.FailMode;
import com.gatekeep.core.config.GatekeepConfig.GeoMode;
import com.gatekeep.core.config.GatekeepConfig.ProviderSettings;
import com.gatekeep.core.config.GatekeepConfig.Strictness;
import com.gatekeep.core.config.GatekeepConfig.SurgeAction;
import com.gatekeep.core.discord.DiscordAlertConfig;
import com.gatekeep.core.discord.DiscordAlertConfig.DeliveryMode;
import com.gatekeep.core.model.CheckAction;
import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.FileConfiguration;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Translates Paper/Bukkit {@link FileConfiguration} (and optional {@code secrets.yml} overrides)
 * into immutable core configuration objects.
 */
public final class PaperConfigLoader {

    public record LoadedConfig(
            GatekeepConfig coreConfig,
            DiscordAlertConfig discordConfig,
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
            String kickGeo,
            String kickRiskScore,
            String kickMultiAccount,
            String kickBotSurge,
            String kickBlocklist,
            String kickFailClosed
    ) {
        public String templateFor(CheckAction action) {
            return switch (action) {
                case BLOCK_VPN -> kickVpn;
                case BLOCK_PROXY -> kickProxy;
                case BLOCK_TOR -> kickTor;
                case BLOCK_DATACENTER -> kickDatacenter;
                case BLOCK_ASN -> kickAsn;
                case BLOCK_GEO -> kickGeo;
                case BLOCK_RISK_SCORE -> kickRiskScore;
                case BLOCK_MULTI_ACCOUNT -> kickMultiAccount;
                case BLOCK_BOT_SURGE -> kickBotSurge;
                case BLOCK_IP_BLOCKLIST -> kickBlocklist;
                case BLOCK_FAIL_CLOSED -> kickFailClosed;
                default -> kickDefault;
            };
        }
    }

    private PaperConfigLoader() {
    }

    public static LoadedConfig load(FileConfiguration cfg) {
        return load(cfg, null);
    }

    public static LoadedConfig load(FileConfiguration cfg, FileConfiguration secrets) {
        AntiBotSettings antiBot = new AntiBotSettings(
                cfg.getBoolean("anti-bot.multi-account-enabled", false),
                cfg.getInt("anti-bot.max-accounts-per-ip", 3),
                cfg.getInt("anti-bot.account-window-minutes", 15),
                cfg.getBoolean("anti-bot.surge-protection-enabled", false),
                cfg.getInt("anti-bot.surge-max-connections-per-second", 15),
                cfg.getInt("anti-bot.surge-duration-seconds", 60),
                parseEnum(cfg.getString("anti-bot.surge-action"), SurgeAction.class, SurgeAction.TIGHTEN_STRICT)
        );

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
                .maxRiskScore(cfg.getInt("detection.max-risk-score", -1))
                .geoMode(parseEnum(cfg.getString("geo.mode"), GeoMode.class, GeoMode.DISABLED))
                .geoCountries(Set.copyOf(cfg.getStringList("geo.countries")))
                .cacheDurationMinutes(cfg.getInt("cache.duration-minutes", 360))
                .cacheMaxEntries(cfg.getInt("cache.max-entries", 10_000))
                .persistCacheToSqlite(cfg.getBoolean("cache.persist-to-sqlite", true))
                .torListEnabled(cfg.getBoolean("tor-exit-list.enabled", true))
                .torListUrl(cfg.getString("tor-exit-list.url", "https://check.torproject.org/torbulkexitlist"))
                .torListRefreshMinutes(cfg.getInt("tor-exit-list.refresh-minutes", 60))
                .proxyCheck(loadProvider(cfg.getConfigurationSection("providers.proxycheck"),
                        secretString(secrets, "providers.proxycheck-api-key"),
                        true, 1, "https://proxycheck.io/v2"))
                .ipApi(loadProvider(cfg.getConfigurationSection("providers.ip-api"),
                        secretString(secrets, "providers.ip-api-key"),
                        true, 2, ""))
                .ipHub(loadProvider(cfg.getConfigurationSection("providers.iphub"),
                        secretString(secrets, "providers.iphub-api-key"),
                        false, 3, "https://v2.api.iphub.info/ip"))
                .vpnApiIo(loadProvider(cfg.getConfigurationSection("providers.vpnapi-io"),
                        secretString(secrets, "providers.vpnapi-io-api-key"),
                        false, 4, "https://vpnapi.io/api"))
                .allowMobileNetworks(cfg.getBoolean("overrides.allow-mobile-networks", true))
                .allowMixedResidential(cfg.getBoolean("overrides.allow-mixed-residential", true))
                .ignoreUncertain(cfg.getBoolean("overrides.ignore-uncertain", true))
                .trustedAsns(Set.copyOf(cfg.getStringList("overrides.trusted-asns")))
                .trustedIspKeywords(List.copyOf(cfg.getStringList("overrides.trusted-isp-keywords")))
                .blockedAsns(Set.copyOf(cfg.getStringList("overrides.blocked-asns")))
                .blockedIps(Set.copyOf(cfg.getStringList("blocklist.ips")))
                .antiBot(antiBot)
                .whitelistedPlayers(Set.copyOf(cfg.getStringList("whitelist.players")))
                .whitelistedUuids(Set.copyOf(cfg.getStringList("whitelist.uuids")))
                .whitelistedIps(Set.copyOf(cfg.getStringList("whitelist.ips")))
                .logBlocked(cfg.getBoolean("logging.log-blocked", true))
                .logAllowed(cfg.getBoolean("logging.log-allowed", false))
                .anonymizeIps(cfg.getBoolean("logging.anonymize-ips", false))
                .logRetentionDays(cfg.getInt("logging.retention-days", 30))
                .build();

        List<String> secretRoles = secrets != null ? secrets.getStringList("discord.allowed-role-ids") : List.of();
        List<String> cfgRoles = cfg.getStringList("discord.allowed-role-ids");
        List<String> effectiveRoles = !secretRoles.isEmpty() ? secretRoles : cfgRoles;

        boolean discordEnabled = (secrets != null && secrets.isSet("discord.enabled"))
                ? secrets.getBoolean("discord.enabled")
                : cfg.getBoolean("discord.enabled", false);

        DiscordAlertConfig discord = new DiscordAlertConfig(
                discordEnabled,
                parseEnum(cfg.getString("discord.mode"), DeliveryMode.class, DeliveryMode.BOT_TOKEN),
                firstNonBlank(secretString(secrets, "discord.webhook-url"), cfg.getString("discord.webhook-url", "")),
                firstNonBlank(secretString(secrets, "discord.bot-token"), cfg.getString("discord.bot-token", "")),
                firstNonBlank(secretString(secrets, "discord.channel-id"), cfg.getString("discord.channel-id", "")),
                firstNonBlank(secretString(secrets, "discord.category-id"), cfg.getString("discord.category-id", "")),
                cfg.getString("discord.private-channel-name", "gatekeep-alerts"),
                cfg.getBoolean("discord.auto-create-private-channel", true),
                effectiveRoles,
                "https://discord.com/api/v10",
                cfg.getInt("discord.min-interval-seconds", 2),
                cfg.getString("discord.server-name", "Minecraft Server")
        );

        MessageConfig messages = new MessageConfig(
                cfg.getString("messages.prefix", "<dark_gray>[<aqua>Gatekeep<dark_gray>] "),
                cfg.getString("messages.kick.default", "<red>Connection blocked by Gatekeep: <white>{reason}"),
                cfg.getString("messages.kick.vpn", "<red>VPN connections are not permitted on this server."),
                cfg.getString("messages.kick.proxy", "<red>Proxy connections are not permitted on this server."),
                cfg.getString("messages.kick.tor", "<red>Tor connections are not permitted on this server."),
                cfg.getString("messages.kick.datacenter", "<red>Datacenter/hosting connections are not permitted on this server."),
                cfg.getString("messages.kick.asn", "<red>Your network ({asn}) is restricted on this server."),
                cfg.getString("messages.kick.geo", "<red>Connections from your region are not permitted on this server."),
                cfg.getString("messages.kick.risk-score", "<red>Your network triggered Gatekeep's risk threshold."),
                cfg.getString("messages.kick.multi-account", "<red>Too many accounts have connected from your IP recently."),
                cfg.getString("messages.kick.bot-surge", "<red>Anti-bot protection is active. Please try again shortly."),
                cfg.getString("messages.kick.blocklist", "<red>Your IP address is restricted on this server."),
                cfg.getString("messages.kick.fail-closed", "<red>Unable to verify your network right now. Please try again shortly.")
        );

        boolean startupBanner = cfg.getBoolean("startup-banner", true);
        boolean consoleAlerts = cfg.getBoolean("logging.console-alerts", true);
        boolean notifyStaff = cfg.getBoolean("logging.notify-staff", true);

        return new LoadedConfig(core, discord, messages, startupBanner, consoleAlerts, notifyStaff);
    }

    private static ProviderSettings loadProvider(
            ConfigurationSection section,
            String secretApiKey,
            boolean defaultEnabled,
            int defaultPriority,
            String defaultUrl
    ) {
        if (section == null) {
            return new ProviderSettings(defaultEnabled, firstNonBlank(secretApiKey, ""), defaultPriority, 60, defaultUrl);
        }
        String key = firstNonBlank(secretApiKey, section.getString("api-key", ""));
        return new ProviderSettings(
                section.getBoolean("enabled", defaultEnabled),
                key,
                section.getInt("priority", defaultPriority),
                section.getInt("cooldown-seconds", 60),
                section.getString("endpoint-url", defaultUrl)
        );
    }

    private static String secretString(FileConfiguration secrets, String path) {
        if (secrets == null) {
            return "";
        }
        String val = secrets.getString(path, "");
        return val == null ? "" : val.trim();
    }

    private static String firstNonBlank(String primary, String fallback) {
        if (primary != null && !primary.isBlank()) {
            return primary.trim();
        }
        return fallback == null ? "" : fallback.trim();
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
