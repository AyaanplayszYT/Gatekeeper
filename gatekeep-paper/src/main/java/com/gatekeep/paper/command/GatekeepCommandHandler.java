package com.gatekeep.paper.command;

import com.gatekeep.core.discord.DiscordAlertService;
import com.gatekeep.core.engine.DetectionEngine;
import com.gatekeep.core.engine.StatsTracker;
import com.gatekeep.core.engine.WhitelistManager;
import com.gatekeep.core.model.BlockedConnectionLog;
import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.CheckRequest;
import com.gatekeep.core.model.DetectionStatsSnapshot;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.model.WhitelistEntry;
import com.gatekeep.core.provider.DetectionProvider;
import com.gatekeep.core.provider.TorExitListProvider;
import com.gatekeep.core.storage.GatekeepStorage;
import com.gatekeep.core.util.IpAddressUtil;
import com.gatekeep.paper.GatekeepPlugin;
import com.gatekeep.paper.config.PaperConfigLoader.LoadedConfig;
import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;

import java.net.InetSocketAddress;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;

/**
 * Platform-independent command execution and tab-completion logic for {@code /gatekeep},
 * invoked by both Paper's Brigadier tree and the Spigot/Bukkit fallback command.
 */
public final class GatekeepCommandHandler {

    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("MM-dd HH:mm:ss")
            .withZone(ZoneOffset.UTC);

    private final GatekeepPlugin plugin;
    private final DetectionEngine engine;
    private final WhitelistManager whitelistManager;
    private final StatsTracker statsTracker;
    private final TorExitListProvider torExitListProvider;
    private final GatekeepStorage storage;
    private final DiscordAlertService discordAlertService;

    public GatekeepCommandHandler(
            GatekeepPlugin plugin,
            DetectionEngine engine,
            WhitelistManager whitelistManager,
            StatsTracker statsTracker,
            TorExitListProvider torExitListProvider,
            GatekeepStorage storage,
            DiscordAlertService discordAlertService
    ) {
        this.plugin = plugin;
        this.engine = engine;
        this.whitelistManager = whitelistManager;
        this.statsTracker = statsTracker;
        this.torExitListProvider = torExitListProvider;
        this.storage = storage;
        this.discordAlertService = discordAlertService;
    }

    public static boolean hasAnyPermission(CommandSender sender) {
        return sender.hasPermission("gatekeep.admin")
                || sender.hasPermission("gatekeep.command.check")
                || sender.hasPermission("gatekeep.command.reload")
                || sender.hasPermission("gatekeep.command.stats")
                || sender.hasPermission("gatekeep.command.whitelist")
                || sender.hasPermission("gatekeep.command.info")
                || sender.hasPermission("gatekeep.command.logs")
                || sender.hasPermission("gatekeep.command.cache")
                || sender.hasPermission("gatekeep.command.discord");
    }

    public boolean handleBukkitCommand(CommandSender sender, String[] args) {
        if (!hasAnyPermission(sender)) {
            send(sender, prefix() + "<red>You do not have permission to use Gatekeep commands.");
            return true;
        }
        if (args.length == 0 || "help".equalsIgnoreCase(args[0])) {
            sendHelp(sender);
            return true;
        }

        String sub = args[0].toLowerCase(Locale.ROOT);
        switch (sub) {
            case "info" -> {
                if (!checkPerm(sender, "gatekeep.command.info")) return true;
                executeInfo(sender);
            }
            case "stats" -> {
                if (!checkPerm(sender, "gatekeep.command.stats")) return true;
                executeStats(sender);
            }
            case "reload" -> {
                if (!checkPerm(sender, "gatekeep.command.reload")) return true;
                executeReload(sender);
            }
            case "check" -> {
                if (!checkPerm(sender, "gatekeep.command.check")) return true;
                if (args.length < 2) {
                    send(sender, prefix() + "<red>Usage: /gatekeep check <player|ip>");
                    return true;
                }
                executeCheck(sender, args[1]);
            }
            case "whitelist" -> {
                if (!checkPerm(sender, "gatekeep.command.whitelist")) return true;
                if (args.length < 2) {
                    executeWhitelistList(sender);
                } else {
                    String reason = args.length > 2
                            ? String.join(" ", Arrays.copyOfRange(args, 2, args.length))
                            : "Added by command";
                    executeWhitelistAdd(sender, args[1], reason);
                }
            }
            case "unwhitelist" -> {
                if (!checkPerm(sender, "gatekeep.command.whitelist")) return true;
                if (args.length < 2) {
                    send(sender, prefix() + "<red>Usage: /gatekeep unwhitelist <target>");
                    return true;
                }
                executeWhitelistRemove(sender, args[1]);
            }
            case "logs" -> {
                if (!checkPerm(sender, "gatekeep.command.logs")) return true;
                int limit = 10;
                if (args.length >= 2) {
                    try {
                        limit = Math.max(1, Math.min(50, Integer.parseInt(args[1])));
                    } catch (NumberFormatException ignored) {
                    }
                }
                executeLogs(sender, limit);
            }
            case "history" -> {
                if (!checkPerm(sender, "gatekeep.command.logs")) return true;
                if (args.length < 2) {
                    send(sender, prefix() + "<red>Usage: /gatekeep history <player>");
                    return true;
                }
                executeHistory(sender, args[1], 10);
            }
            case "cache" -> {
                if (!checkPerm(sender, "gatekeep.command.cache")) return true;
                if (args.length >= 2 && "clear".equalsIgnoreCase(args[1])) {
                    executeCacheClear(sender);
                } else {
                    executeCacheStatus(sender);
                }
            }
            case "discord" -> {
                if (!checkPerm(sender, "gatekeep.command.discord")) return true;
                if (args.length >= 2 && "test".equalsIgnoreCase(args[1])) {
                    executeDiscordTest(sender);
                } else {
                    executeDiscordStatus(sender);
                }
            }
            default -> sendHelp(sender);
        }
        return true;
    }

    public List<String> tabComplete(CommandSender sender, String[] args) {
        if (!hasAnyPermission(sender)) {
            return List.of();
        }
        if (args.length == 1) {
            String partial = args[0].toLowerCase(Locale.ROOT);
            List<String> subs = new ArrayList<>();
            if (sender.hasPermission("gatekeep.command.check")) subs.add("check");
            if (sender.hasPermission("gatekeep.command.stats")) subs.add("stats");
            if (sender.hasPermission("gatekeep.command.whitelist")) {
                subs.add("whitelist");
                subs.add("unwhitelist");
            }
            if (sender.hasPermission("gatekeep.command.logs")) {
                subs.add("logs");
                subs.add("history");
            }
            if (sender.hasPermission("gatekeep.command.cache")) subs.add("cache");
            if (sender.hasPermission("gatekeep.command.discord")) subs.add("discord");
            if (sender.hasPermission("gatekeep.command.reload")) subs.add("reload");
            if (sender.hasPermission("gatekeep.command.info")) subs.add("info");
            subs.add("help");
            return subs.stream().filter(s -> s.startsWith(partial)).toList();
        }
        if (args.length == 2) {
            String sub = args[0].toLowerCase(Locale.ROOT);
            String partial = args[1].toLowerCase(Locale.ROOT);
            if (("check".equals(sub) && sender.hasPermission("gatekeep.command.check"))
                    || ("whitelist".equals(sub) && sender.hasPermission("gatekeep.command.whitelist"))
                    || ("history".equals(sub) && sender.hasPermission("gatekeep.command.logs"))) {
                return Bukkit.getOnlinePlayers().stream()
                        .map(Player::getName)
                        .filter(name -> name.toLowerCase(Locale.ROOT).startsWith(partial))
                        .toList();
            }
            if ("unwhitelist".equals(sub) && sender.hasPermission("gatekeep.command.whitelist")) {
                return whitelistManager.listPersistentEntries().stream()
                        .map(WhitelistEntry::value)
                        .filter(v -> v.toLowerCase(Locale.ROOT).startsWith(partial))
                        .toList();
            }
            if ("cache".equals(sub) && sender.hasPermission("gatekeep.command.cache")) {
                return List.of("status", "clear").stream()
                        .filter(s -> s.startsWith(partial))
                        .toList();
            }
            if ("discord".equals(sub) && sender.hasPermission("gatekeep.command.discord")) {
                return List.of("status", "test").stream()
                        .filter(s -> s.startsWith(partial))
                        .toList();
            }
        }
        return List.of();
    }

    public void sendHelp(CommandSender sender) {
        String p = prefix();
        send(sender, p + "<aqua><bold>Gatekeep Commands</bold>");
        send(sender, " <dark_gray>• <white>/gatekeep check <player|ip> <dark_gray>- <gray>Inspect network classification");
        send(sender, " <dark_gray>• <white>/gatekeep stats <dark_gray>- <gray>View detection statistics");
        send(sender, " <dark_gray>• <white>/gatekeep logs [limit] <dark_gray>- <gray>View recent connection logs");
        send(sender, " <dark_gray>• <white>/gatekeep history <player> <dark_gray>- <gray>View check history for a player");
        send(sender, " <dark_gray>• <white>/gatekeep whitelist <player|ip|cidr|asn> [reason] <dark_gray>- <gray>Trust an entry");
        send(sender, " <dark_gray>• <white>/gatekeep unwhitelist <target> <dark_gray>- <gray>Remove a trusted entry");
        send(sender, " <dark_gray>• <white>/gatekeep cache <status|clear> <dark_gray>- <gray>Manage IP caches");
        send(sender, " <dark_gray>• <white>/gatekeep discord <status|test> <dark_gray>- <gray>Check or test Discord alerts");
        send(sender, " <dark_gray>• <white>/gatekeep reload <dark_gray>- <gray>Reload config.yml and secrets.yml");
        send(sender, " <dark_gray>• <white>/gatekeep info <dark_gray>- <gray>Display plugin & provider status");
    }

    public void executeInfo(CommandSender sender) {
        LoadedConfig cfg = plugin.currentConfig();
        var core = cfg.coreConfig();

        StringBuilder providerSummary = new StringBuilder();
        for (DetectionProvider dp : engine.providers()) {
            if (!providerSummary.isEmpty()) providerSummary.append("<dark_gray>, ");
            if (!dp.isAvailable()) {
                providerSummary.append("<dark_gray>").append(dp.name()).append("(off)");
            } else if (dp.isOnCooldown()) {
                providerSummary.append("<yellow>").append(dp.name())
                        .append("(cd ").append(dp.cooldownRemainingSeconds()).append("s)");
            } else {
                providerSummary.append("<green>").append(dp.name());
            }
        }

        String discordState = cfg.discordConfig().enabled()
                ? "<green>Enabled (" + cfg.discordConfig().mode().name() + ")"
                : "<dark_gray>Disabled";

        send(sender, prefix() + "<aqua><bold>Gatekeep v" + plugin.platform().pluginVersion(plugin)
                + "</bold> <dark_gray>(" + plugin.platform().platformType().displayName() + ")");
        send(sender, " <gray>Protection: " + (core.enabled() ? "<green>Enabled" : "<red>Disabled")
                + " <dark_gray>| <gray>Strictness: <white>" + core.strictness()
                + " <dark_gray>| <gray>Fail Mode: <white>" + core.failMode());
        send(sender, " <gray>Detectors: "
                + flag("VPN", core.detectVpn()) + " "
                + flag("Proxy", core.detectProxy()) + " "
                + flag("Tor", core.detectTor()) + " "
                + flag("Datacenter", core.detectDatacenter())
                + " <dark_gray>| <gray>Geo: <white>" + core.geoMode().name());
        send(sender, " <gray>Providers: " + providerSummary);
        send(sender, " <gray>Tor Exit Feed: "
                + (torExitListProvider.isEnabled()
                ? "<green>" + torExitListProvider.loadedNodeCount() + " nodes"
                : "<dark_gray>disabled")
                + " <dark_gray>| <gray>Discord: " + discordState);
        send(sender, " <gray>Storage: <white>SQLite <dark_gray>| <gray>Memory Cache: <white>"
                + plugin.memoryCache().size() + " entries <dark_gray>(TTL " + core.cacheDurationMinutes() + "m)");
    }

    public void executeStats(CommandSender sender) {
        DetectionStatsSnapshot s = statsTracker.snapshot();
        send(sender, prefix() + "<aqua><bold>Detection Statistics</bold>");
        send(sender, String.format(
                " <gray>Total Checks: <white>%d <dark_gray>| <green>Allowed: %d <dark_gray>| <red>Blocked: %d <gray>(%.1f%%)",
                s.totalChecks(), s.allowedConnections(), s.blockedConnections(), s.blockRatePercent()));
        send(sender, String.format(
                " <gray>Block Breakdown: <white>VPN=%d, Proxy=%d, Tor=%d, Datacenter=%d, FailClosed=%d",
                s.blockedVpn(), s.blockedProxy(), s.blockedTor(), s.blockedDatacenter(), s.blockedFailClosed()));
        send(sender, String.format(
                " <gray>Cache Hits: <white>%d <dark_gray>| <gray>Misses: <white>%d <gray>(%.1f%% hit rate) <dark_gray>| <gray>API Errors: <yellow>%d",
                s.cacheHits(), s.cacheMisses(), s.cacheHitRatePercent(), s.apiErrors()));
    }

    public void executeLogs(CommandSender sender, int limit) {
        int clamped = Math.max(1, Math.min(50, limit));
        CompletableFuture.supplyAsync(() -> storage.getRecentLogs(clamped), plugin.asyncExecutor())
                .whenComplete((logs, err) -> runSync(() -> {
                    if (err != null) {
                        send(sender, prefix() + "<red>Failed to read logs: " + err.getMessage());
                        return;
                    }
                    sendLogList(sender, "Recent Check Logs (" + logs.size() + ")", logs);
                }));
    }

    public void executeHistory(CommandSender sender, String playerName, int limit) {
        CompletableFuture.supplyAsync(() -> storage.getLogsForPlayer(playerName, limit), plugin.asyncExecutor())
                .whenComplete((logs, err) -> runSync(() -> {
                    if (err != null) {
                        send(sender, prefix() + "<red>Failed to query player history: " + err.getMessage());
                        return;
                    }
                    sendLogList(sender, "History for " + playerName + " (" + logs.size() + ")", logs);
                }));
    }

    public void executeCacheStatus(CommandSender sender) {
        LoadedConfig cfg = plugin.currentConfig();
        send(sender, prefix() + "<aqua><bold>Cache Status</bold>");
        send(sender, " <gray>L1 Memory Entries: <white>" + plugin.memoryCache().size()
                + " <dark_gray>/ <gray>" + cfg.coreConfig().cacheMaxEntries());
        send(sender, " <gray>TTL: <white>" + cfg.coreConfig().cacheDurationMinutes()
                + "m <dark_gray>| <gray>SQLite Persistence: <white>" + cfg.coreConfig().persistCacheToSqlite());
    }

    public void executeCacheClear(CommandSender sender) {
        CompletableFuture.runAsync(engine::clearCaches, plugin.asyncExecutor())
                .whenComplete((ignored, err) -> runSync(() -> {
                    if (err != null) {
                        send(sender, prefix() + "<red>Failed to clear caches: " + err.getMessage());
                    } else {
                        send(sender, prefix() + "<green>Cleared L1 memory cache and L2 SQLite IP cache.");
                    }
                }));
    }

    public void executeDiscordStatus(CommandSender sender) {
        var d = plugin.currentConfig().discordConfig();
        String ch = discordAlertService.currentChannelId();
        send(sender, prefix() + "<aqua><bold>Discord Alerts Status</bold>");
        send(sender, " <gray>Enabled: " + (d.enabled() ? "<green>true" : "<red>false <dark_gray>(set discord.enabled: true in config.yml)")
                + " <dark_gray>| <gray>Mode: <white>" + d.mode().name());
        send(sender, " <gray>Bot Token: " + (d.hasBotToken() ? "<green>configured" : "<dark_gray>not set")
                + " <dark_gray>| <gray>Webhook: " + (d.hasWebhook() ? "<green>configured" : "<dark_gray>not set"));
        send(sender, " <gray>Channel ID: <white>" + (ch != null && !ch.isBlank() ? ch : "none")
                + " <dark_gray>| <gray>Category ID: <white>" + (d.hasCategoryId() ? d.categoryId() : "none"));
        send(sender, " <gray>Run <white>/gatekeep discord test <gray>to send a live test alert.");
    }

    public void executeDiscordTest(CommandSender sender) {
        send(sender, prefix() + "<gray>Sending test alert to Discord...");
        discordAlertService.sendTestAlertAsync().whenComplete((result, err) -> runSync(() -> {
            if (err != null) {
                send(sender, prefix() + "<red>Discord test failed: " + err.getMessage());
                return;
            }
            if (result.success()) {
                send(sender, prefix() + "<green>" + result.message());
            } else {
                send(sender, prefix() + "<red>" + result.message());
            }
        }));
    }

    public void executeReload(CommandSender sender) {
        CompletableFuture.runAsync(plugin::reloadGatekeep, plugin.asyncExecutor())
                .whenComplete((ignored, err) -> runSync(() -> {
                    if (err != null) {
                        send(sender, prefix() + "<red>Reload failed: " + err.getMessage());
                    } else {
                        send(sender, prefix() + "<green>Configuration, secrets, providers, and whitelists reloaded.");
                    }
                }));
    }

    public void executeCheck(CommandSender sender, String target) {
        CheckRequest req;
        Player online = Bukkit.getPlayerExact(target);
        if (online != null) {
            InetSocketAddress addr = online.getAddress();
            if (addr == null || addr.getAddress() == null) {
                send(sender, prefix() + "<red>Could not resolve IP address for player " + target + ".");
                return;
            }
            req = new CheckRequest(online.getName(), online.getUniqueId(), IpAddressUtil.normalize(addr.getAddress()));
        } else if (IpAddressUtil.parseIp(target).isPresent()) {
            req = CheckRequest.forIpOnly(target);
        } else {
            send(sender, prefix() + "<red>Player <white>" + target
                    + " <red>is not online. Pass an online player name or a valid IPv4/IPv6 address.");
            return;
        }

        send(sender, prefix() + "<gray>Checking <white>" + target + "<gray>...");
        engine.evaluate(req, false).whenComplete((decision, err) -> runSync(() -> {
            if (err != null) {
                send(sender, prefix() + "<red>Check failed: " + err.getMessage());
                return;
            }
            sendCheckReport(sender, target, req.ipAddress(), decision);
        }));
    }

    public void executeWhitelistList(CommandSender sender) {
        CompletableFuture.supplyAsync(whitelistManager::listPersistentEntries, plugin.asyncExecutor())
                .whenComplete((entries, err) -> runSync(() -> {
                    if (err != null) {
                        send(sender, prefix() + "<red>Failed to load whitelist: " + err.getMessage());
                        return;
                    }
                    if (entries.isEmpty()) {
                        send(sender, prefix() + "<gray>No persistent whitelist entries configured.");
                        return;
                    }
                    send(sender, prefix() + "<aqua><bold>Trusted Whitelist (" + entries.size() + ")</bold>");
                    for (WhitelistEntry entry : entries) {
                        send(sender, " <dark_gray>• <white>" + entry.value()
                                + " <dark_gray>[" + entry.entryType().name() + "] <gray>by " + entry.addedBy());
                    }
                }));
    }

    public void executeWhitelistAdd(CommandSender sender, String target, String reason) {
        String actor = sender.getName();
        CompletableFuture.supplyAsync(() -> whitelistManager.addTarget(target, actor, reason), plugin.asyncExecutor())
                .whenComplete((entry, err) -> runSync(() -> {
                    if (err != null) {
                        send(sender, prefix() + "<red>Failed to whitelist target: " + err.getMessage());
                        return;
                    }
                    send(sender, prefix() + "<green>Added <white>" + entry.value()
                            + " <dark_gray>(" + entry.entryType().name() + ") <green>to Gatekeep whitelist.");
                }));
    }

    public void executeWhitelistRemove(CommandSender sender, String target) {
        CompletableFuture.supplyAsync(() -> whitelistManager.removeTarget(target), plugin.asyncExecutor())
                .whenComplete((removedOpt, err) -> runSync(() -> {
                    if (err != null) {
                        send(sender, prefix() + "<red>Failed to remove whitelist entry: " + err.getMessage());
                        return;
                    }
                    if (removedOpt.isPresent()) {
                        WhitelistEntry e = removedOpt.get();
                        send(sender, prefix() + "<yellow>Removed <white>" + e.value()
                                + " <dark_gray>(" + e.entryType().name() + ") <yellow>from whitelist.");
                    } else {
                        send(sender, prefix() + "<red>No persistent whitelist entry matched <white>"
                                + target + "<red>. (Check config.yml if defined statically.)");
                    }
                }));
    }

    public List<WhitelistEntry> persistentWhitelistEntries() {
        return whitelistManager.listPersistentEntries();
    }

    private void sendLogList(CommandSender sender, String title, List<BlockedConnectionLog> logs) {
        if (logs.isEmpty()) {
            send(sender, prefix() + "<gray>No matching connection logs found.");
            return;
        }
        send(sender, prefix() + "<aqua><bold>" + title + "</bold>");
        for (BlockedConnectionLog log : logs) {
            String badge = log.allowed() ? "<green>ALLOW" : "<red>BLOCK";
            String player = log.playerName() != null ? log.playerName() : "-";
            send(sender, " <dark_gray>[" + TIME_FMT.format(log.createdAt()) + "] " + badge
                    + " <white>" + player + " <dark_gray>(" + log.ipAddress() + ") "
                    + "<gray>" + log.action().name() + " <dark_gray>- <gray>" + log.reason());
        }
    }

    private void sendCheckReport(CommandSender sender, String label, String ip, CheckDecision decision) {
        LoadedConfig cfg = plugin.currentConfig();
        String displayIp = cfg.coreConfig().anonymizeIps() ? IpAddressUtil.anonymize(ip) : ip;
        String verdict = decision.allowed() ? "<green>ALLOWED" : "<red>BLOCKED";

        send(sender, prefix() + "<aqua><bold>Check Result: " + label + "</bold>");
        send(sender, " <gray>Verdict: " + verdict + " <dark_gray>(" + decision.action().name() + ")");
        send(sender, " <gray>IP: <white>" + displayIp
                + " <dark_gray>| <gray>Cache: <white>" + (decision.fromCache() ? "HIT" : "MISS")
                + " <dark_gray>| <gray>Time: <white>" + decision.latencyMs() + "ms");
        send(sender, " <gray>Reason: <white>" + decision.reason());

        NetworkClassification c = decision.classification();
        if (c != null) {
            send(sender, " <gray>Flags: "
                    + flag("VPN", c.vpn()) + " "
                    + flag("Proxy", c.proxy()) + " "
                    + flag("Tor", c.tor()) + " "
                    + flag("Datacenter", c.datacenter()) + " "
                    + flag("Mobile", c.mobile()));
            send(sender, " <gray>Network: <white>"
                    + (c.asn() != null ? c.asn() : "N/A")
                    + (c.isp() != null ? " - " + c.isp() : "")
                    + (c.countryCode() != null ? " (" + c.countryCode() + ")" : "")
                    + " <dark_gray>| <gray>Provider: <white>" + c.provider());
        }
    }

    private boolean checkPerm(CommandSender sender, String perm) {
        if (!sender.hasPermission(perm)) {
            send(sender, prefix() + "<red>You do not have permission (<white>" + perm + "<red>).");
            return false;
        }
        return true;
    }

    private void send(CommandSender sender, String msg) {
        plugin.platform().sendFormattedMessage(sender, msg);
    }

    private String prefix() {
        return plugin.currentConfig().messages().prefix();
    }

    private void runSync(Runnable task) {
        if (plugin.isEnabled()) {
            plugin.platform().runMainThread(plugin, task);
        }
    }

    private static String flag(String name, boolean active) {
        return (active ? "<green>" : "<dark_gray>") + name;
    }
}
