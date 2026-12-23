package com.gatekeep.paper;

import com.gatekeep.core.cache.InMemoryIpCache;
import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.discord.DiscordAlertService;
import com.gatekeep.core.engine.DetectionEngine;
import com.gatekeep.core.engine.StatsTracker;
import com.gatekeep.core.engine.WhitelistManager;
import com.gatekeep.core.provider.DetectionProvider;
import com.gatekeep.core.provider.IpApiProvider;
import com.gatekeep.core.provider.IpHubProvider;
import com.gatekeep.core.provider.ProxyCheckProvider;
import com.gatekeep.core.provider.TorExitListProvider;
import com.gatekeep.core.provider.VpnApiIoProvider;
import com.gatekeep.core.storage.SqliteStorage;
import com.gatekeep.paper.boot.GatekeepBootloader;
import com.gatekeep.paper.command.GatekeepCommandHandler;
import com.gatekeep.paper.config.PaperConfigLoader;
import com.gatekeep.paper.config.PaperConfigLoader.LoadedConfig;
import com.gatekeep.paper.listener.PreLoginListener;
import com.gatekeep.paper.platform.PlatformAdapter;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.plugin.java.JavaPlugin;

import java.io.File;
import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Gatekeep plugin entrypoint bootstrapped by {@link GatekeepBootloader} to run
 * cleanly across Paper, Purpur, Folia, Spigot, and CraftBukkit.
 */
public final class GatekeepPlugin extends JavaPlugin {

    private final AtomicReference<LoadedConfig> currentConfig = new AtomicReference<>();

    private PlatformAdapter platform;
    private ExecutorService asyncExecutor;
    private ScheduledExecutorService maintenanceScheduler;
    private HttpClient httpClient;
    private SqliteStorage storage;
    private InMemoryIpCache memoryCache;
    private WhitelistManager whitelistManager;
    private StatsTracker statsTracker;
    private TorExitListProvider torExitListProvider;
    private DiscordAlertService discordAlertService;
    private DetectionEngine detectionEngine;
    private ScheduledFuture<?> torRefreshTask;

    @Override
    public void onEnable() {
        long bootStartNanos = System.nanoTime();

        saveDefaultConfig();
        mergeMissingConfigDefaults();
        saveDefaultSecretsFile();
        LoadedConfig initialConfig = PaperConfigLoader.load(getConfig(), loadSecretsConfig());
        currentConfig.set(initialConfig);
        GatekeepConfig coreCfg = initialConfig.coreConfig();

        this.platform = GatekeepBootloader.detectAndCreateAdapter();

        Clock clock = Clock.systemUTC();
        this.asyncExecutor = Executors.newVirtualThreadPerTaskExecutor();
        this.maintenanceScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "gatekeep-maintenance");
            t.setDaemon(true);
            return t;
        });

        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(coreCfg.connectionTimeout())
                .executor(asyncExecutor)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();

        Path dbPath = getDataFolder().toPath().resolve("gatekeep.db");
        this.storage = new SqliteStorage(dbPath);
        this.storage.initialize();

        this.memoryCache = new InMemoryIpCache(coreCfg.cacheMaxEntries(), coreCfg.cacheDuration(), clock);
        this.whitelistManager = new WhitelistManager(storage, coreCfg);
        this.statsTracker = new StatsTracker();
        this.statsTracker.loadFrom(storage);

        this.torExitListProvider = new TorExitListProvider(
                httpClient,
                coreCfg.torListEnabled(),
                coreCfg.torListUrl(),
                Math.max(5000, coreCfg.connectionTimeoutMs())
        );

        this.discordAlertService = new DiscordAlertService(httpClient, this::persistResolvedDiscordChannelId);
        initializeDiscordWithDiagnostics(initialConfig);

        List<DetectionProvider> providers = buildProviders(coreCfg, clock);
        this.detectionEngine = new DetectionEngine(
                coreCfg,
                providers,
                torExitListProvider,
                memoryCache,
                storage,
                whitelistManager,
                statsTracker,
                clock,
                asyncExecutor
        );

        getServer().getPluginManager().registerEvents(
                new PreLoginListener(this, detectionEngine, platform, discordAlertService, currentConfig::get),
                this
        );

        GatekeepCommandHandler commandHandler = new GatekeepCommandHandler(
                this, detectionEngine, whitelistManager, statsTracker, torExitListProvider, storage, discordAlertService);
        platform.registerCommand(this, commandHandler);

        scheduleMaintenance(coreCfg);

        long bootMs = Math.max(1L, (System.nanoTime() - bootStartNanos) / 1_000_000L);
        if (initialConfig.startupBanner()) {
            GatekeepBootloader.printStartupBanner(this, platform, coreCfg, providers, bootMs);
        } else {
            getLogger().info("Gatekeep v" + platform.pluginVersion(this)
                    + " enabled on " + platform.platformType().displayName()
                    + " in " + bootMs + "ms.");
        }
    }

    @Override
    public void onDisable() {
        if (torRefreshTask != null) {
            torRefreshTask.cancel(false);
        }
        if (maintenanceScheduler != null) {
            maintenanceScheduler.shutdownNow();
        }
        if (discordAlertService != null) {
            discordAlertService.close();
        }
        if (statsTracker != null && storage != null) {
            try {
                statsTracker.flushTo(storage);
            } catch (Exception e) {
                getLogger().warning("Failed to flush stats during shutdown: " + e.getMessage());
            }
        }
        if (storage != null) {
            storage.close();
        }
        if (httpClient != null) {
            httpClient.shutdownNow();
        }
        if (asyncExecutor != null) {
            asyncExecutor.shutdown();
        }
        getLogger().info("Gatekeep disabled cleanly.");
    }

    public synchronized void reloadGatekeep() {
        reloadConfig();
        mergeMissingConfigDefaults();
        saveDefaultSecretsFile();
        LoadedConfig reloaded = PaperConfigLoader.load(getConfig(), loadSecretsConfig());
        currentConfig.set(reloaded);
        GatekeepConfig coreCfg = reloaded.coreConfig();

        List<DetectionProvider> providers = buildProviders(coreCfg, Clock.systemUTC());
        detectionEngine.reload(coreCfg, providers);
        initializeDiscordWithDiagnostics(reloaded);
        rescheduleTorTask(coreCfg);

        if (coreCfg.torListEnabled()) {
            torExitListProvider.refreshAsync();
        }
    }

    public LoadedConfig currentConfig() {
        return currentConfig.get();
    }

    public PlatformAdapter platform() {
        return platform;
    }

    public InMemoryIpCache memoryCache() {
        return memoryCache;
    }

    public ExecutorService asyncExecutor() {
        return asyncExecutor;
    }

    private void initializeDiscordWithDiagnostics(LoadedConfig cfg) {
        var d = cfg.discordConfig();
        if (!d.enabled()) {
            if (d.hasBotToken() || d.hasWebhook() || d.hasChannelId() || d.hasCategoryId()) {
                getLogger().warning("Discord credentials/IDs are configured, but discord.enabled is false in config.yml. "
                        + "Set discord.enabled: true in config.yml and run /gatekeep reload.");
            }
            return;
        }
        discordAlertService.configureAndInitialize(d).thenAccept(channelId -> {
            if (d.mode().name().equals("BOT_TOKEN") && (channelId == null || channelId.isBlank())) {
                getLogger().warning("Discord alerts enabled, but no channel-id could be resolved. Run /gatekeep discord test for details.");
            } else {
                String target = d.mode().name().equals("WEBHOOK") ? "webhook" : "channel " + channelId;
                getLogger().info("Discord alerts ready (" + d.mode().name() + " -> " + target + ").");
            }
        });
    }

    private void mergeMissingConfigDefaults() {
        var cfg = getConfig();
        if (!cfg.contains("discord")
                || !cfg.contains("geo")
                || !cfg.contains("anti-bot")
                || !cfg.contains("blocklist")
                || !cfg.contains("detection.max-risk-score")) {
            cfg.options().copyDefaults(true);
            saveConfig();
            reloadConfig();
            getLogger().info("Updated config.yml with new Gatekeep configuration sections.");
        }
    }

    private void saveDefaultSecretsFile() {
        File secretsFile = new File(getDataFolder(), "secrets.yml");
        if (!secretsFile.exists()) {
            saveResource("secrets.yml", false);
        }
    }

    private YamlConfiguration loadSecretsConfig() {
        File secretsFile = new File(getDataFolder(), "secrets.yml");
        if (!secretsFile.exists()) {
            return new YamlConfiguration();
        }
        return YamlConfiguration.loadConfiguration(secretsFile);
    }

    private synchronized void persistResolvedDiscordChannelId(String channelId) {
        if (channelId == null || channelId.isBlank()) {
            return;
        }
        File secretsFile = new File(getDataFolder(), "secrets.yml");
        YamlConfiguration secrets = secretsFile.exists()
                ? YamlConfiguration.loadConfiguration(secretsFile)
                : new YamlConfiguration();
        secrets.set("discord.channel-id", channelId);
        try {
            secrets.save(secretsFile);
        } catch (IOException e) {
            getLogger().warning("Could not save auto-created Discord channel-id to secrets.yml: " + e.getMessage());
        }
    }

    private List<DetectionProvider> buildProviders(GatekeepConfig cfg, Clock clock) {
        return List.of(
                new ProxyCheckProvider(cfg.proxyCheck(), cfg.connectionTimeoutMs(), httpClient, clock),
                new IpApiProvider(cfg.ipApi(), cfg.connectionTimeoutMs(), httpClient, clock),
                new IpHubProvider(cfg.ipHub(), cfg.connectionTimeoutMs(), httpClient, clock),
                new VpnApiIoProvider(cfg.vpnApiIo(), cfg.connectionTimeoutMs(), httpClient, clock)
        );
    }

    private void scheduleMaintenance(GatekeepConfig cfg) {
        rescheduleTorTask(cfg);

        maintenanceScheduler.scheduleAtFixedRate(() -> {
            try {
                statsTracker.flushTo(storage);
                memoryCache.evictExpired();
                Instant now = Instant.now();
                storage.purgeExpiredCache(now);
                LoadedConfig loaded = currentConfig.get();
                if (loaded != null) {
                    Instant cutoff = now.minus(loaded.coreConfig().logRetentionDays(), ChronoUnit.DAYS);
                    storage.purgeOldLogs(cutoff);
                    detectionEngine.antiBotGuard().pruneExpired(
                            now.minus(loaded.coreConfig().antiBot().accountWindowMinutes(), ChronoUnit.MINUTES));
                }
            } catch (Exception e) {
                getLogger().warning("Maintenance task error: " + e.getMessage());
            }
        }, 5, 5, TimeUnit.MINUTES);
    }

    private void rescheduleTorTask(GatekeepConfig cfg) {
        if (torRefreshTask != null) {
            torRefreshTask.cancel(false);
            torRefreshTask = null;
        }
        if (cfg.torListEnabled() && cfg.detectTor()) {
            torRefreshTask = maintenanceScheduler.scheduleAtFixedRate(
                    () -> torExitListProvider.refreshAsync(),
                    0,
                    cfg.torListRefreshMinutes(),
                    TimeUnit.MINUTES
            );
        }
    }
}
