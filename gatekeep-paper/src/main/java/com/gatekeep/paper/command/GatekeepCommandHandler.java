package com.gatekeep.paper.command;

import com.gatekeep.core.engine.DetectionEngine;
import com.gatekeep.core.engine.StatsTracker;
import com.gatekeep.core.engine.WhitelistManager;
import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.CheckRequest;
import com.gatekeep.core.model.DetectionStatsSnapshot;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.model.WhitelistEntry;
import com.gatekeep.core.provider.DetectionProvider;
import com.gatekeep.core.provider.TorExitListProvider;
import com.gatekeep.core.util.IpAddressUtil;
import com.gatekeep.paper.GatekeepPlugin;
import com.gatekeep.paper.config.PaperConfigLoader.LoadedConfig;
import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;

import java.net.InetSocketAddress;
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

    private final GatekeepPlugin plugin;
    private final DetectionEngine engine;
    private final WhitelistManager whitelistManager;
    private final StatsTracker statsTracker;
    private final TorExitListProvider torExitListProvider;

    public GatekeepCommandHandler(
            GatekeepPlugin plugin,
            DetectionEngine engine,
            WhitelistManager whitelistManager,
            StatsTracker statsTracker,
            TorExitListProvider torExitListProvider
    ) {
        this.plugin = plugin;
        this.engine = engine;
        this.whitelistManager = whitelistManager;
        this.statsTracker = statsTracker;
        this.torExitListProvider = torExitListProvider;
    }

    public static boolean hasAnyPermission(CommandSender sender) {
        return sender.hasPermission("gatekeep.admin")
                || sender.hasPermission("gatekeep.command.check")
                || sender.hasPermission("gatekeep.command.reload")
                || sender.hasPermission("gatekeep.command.stats")
                || sender.hasPermission("gatekeep.command.whitelist")
                || sender.hasPermission("gatekeep.command.info");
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
            if (sender.hasPermission("gatekeep.command.reload")) subs.add("reload");
            if (sender.hasPermission("gatekeep.command.info")) subs.add("info");
            subs.add("help");
            return subs.stream().filter(s -> s.startsWith(partial)).toList();
        }
        if (args.length == 2) {
            String sub = args[0].toLowerCase(Locale.ROOT);
            String partial = args[1].toLowerCase(Locale.ROOT);
            if (("check".equals(sub) && sender.hasPermission("gatekeep.command.check"))
                    || ("whitelist".equals(sub) && sender.hasPermission("gatekeep.command.whitelist"))) {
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
        }
        return List.of();
    }

    public void sendHelp(CommandSender sender) {
        String p = prefix();
        send(sender, p + "<aqua><bold>Gatekeep Commands</bold>");
        send(sender, " <dark_gray>• <white>/gatekeep check <player|ip> <dark_gray>- <gray>Inspect network classification");
        send(sender, " <dark_gray>• <white>/gatekeep stats <dark_gray>- <gray>View detection statistics");
        send(sender, " <dark_gray>• <white>/gatekeep whitelist <player|ip|cidr|asn> [reason] <dark_gray>- <gray>Trust an entry");
        send(sender, " <dark_gray>• <white>/gatekeep unwhitelist <target> <dark_gray>- <gray>Remove a trusted entry");
        send(sender, " <dark_gray>• <white>/gatekeep reload <dark_gray>- <gray>Reload configuration");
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

        send(sender, prefix() + "<aqua><bold>Gatekeep v" + plugin.platform().pluginVersion(plugin)
                + "</bold> <dark_gray>(" + plugin.platform().platformType().displayName() + ")");
        send(sender, " <gray>Protection: " + (core.enabled() ? "<green>Enabled" : "<red>Disabled")
                + " <dark_gray>| <gray>Strictness: <white>" + core.strictness()
                + " <dark_gray>| <gray>Fail Mode: <white>" + core.failMode());
        send(sender, " <gray>Detectors: "
                + flag("VPN", core.detectVpn()) + " "
                + flag("Proxy", core.detectProxy()) + " "
                + flag("Tor", core.detectTor()) + " "
                + flag("Datacenter", core.detectDatacenter()));
        send(sender, " <gray>Providers: " + providerSummary);
        send(sender, " <gray>Tor Exit Feed: "
                + (torExitListProvider.isEnabled()
                ? "<green>" + torExitListProvider.loadedNodeCount() + " nodes"
                : "<dark_gray>disabled"));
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

    public void executeReload(CommandSender sender) {
        CompletableFuture.runAsync(plugin::reloadGatekeep, plugin.asyncExecutor())
                .whenComplete((ignored, err) -> runSync(() -> {
                    if (err != null) {
                        send(sender, prefix() + "<red>Reload failed: " + err.getMessage());
                    } else {
                        send(sender, prefix() + "<green>Configuration, providers, and whitelists reloaded.");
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
