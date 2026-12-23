package com.gatekeep.paper.listener;

import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.config.GatekeepConfig.FailMode;
import com.gatekeep.core.discord.DiscordAlertService;
import com.gatekeep.core.engine.DetectionEngine;
import com.gatekeep.core.model.CheckAction;
import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.CheckRequest;
import com.gatekeep.core.util.IpAddressUtil;
import com.gatekeep.paper.config.PaperConfigLoader.LoadedConfig;
import com.gatekeep.paper.platform.PlatformAdapter;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.plugin.Plugin;

import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * Intercepts incoming player connections on the asynchronous pre-login thread
 * before the player is allowed onto the server. Never blocks the main server thread.
 */
public final class PreLoginListener implements Listener {

    private final Plugin plugin;
    private final DetectionEngine engine;
    private final PlatformAdapter platform;
    private final DiscordAlertService discordAlertService;
    private final Supplier<LoadedConfig> configSupplier;

    public PreLoginListener(
            Plugin plugin,
            DetectionEngine engine,
            PlatformAdapter platform,
            DiscordAlertService discordAlertService,
            Supplier<LoadedConfig> configSupplier
    ) {
        this.plugin = plugin;
        this.engine = engine;
        this.platform = platform;
        this.discordAlertService = discordAlertService;
        this.configSupplier = configSupplier;
    }

    @EventHandler(priority = EventPriority.LOW)
    public void onAsyncPlayerPreLogin(AsyncPlayerPreLoginEvent event) {
        if (event.getLoginResult() != AsyncPlayerPreLoginEvent.Result.ALLOWED) {
            return;
        }

        LoadedConfig loaded = configSupplier.get();
        GatekeepConfig coreCfg = loaded.coreConfig();
        if (!coreCfg.enabled()) {
            return;
        }

        String rawIp = IpAddressUtil.normalize(event.getAddress());
        CheckRequest request = new CheckRequest(event.getName(), event.getUniqueId(), rawIp);

        long waitLimitMs = Math.max(1500L, coreCfg.connectionTimeoutMs() + 1000L);
        CheckDecision decision;
        try {
            decision = engine.evaluate(request, true).get(waitLimitMs, TimeUnit.MILLISECONDS);
        } catch (Exception ex) {
            plugin.getLogger().warning("Detection check timed out or failed for " + event.getName() + ": " + ex.getMessage());
            if (coreCfg.failMode() == FailMode.FAIL_CLOSED) {
                decision = new CheckDecision(false, CheckAction.BLOCK_FAIL_CLOSED,
                        "Verification timed out", null, false, waitLimitMs);
            } else {
                return;
            }
        }

        if (decision.allowed()) {
            return;
        }

        String template = loaded.messages().templateFor(decision.action());
        platform.disallowPreLogin(event, template, event.getName(), decision);

        String displayIp = coreCfg.anonymizeIps() ? IpAddressUtil.anonymize(rawIp) : rawIp;
        discordAlertService.enqueueBlockedAlert(event.getName(), displayIp, decision);

        if (loaded.consoleAlerts()) {
            plugin.getLogger().info(String.format(
                    "Blocked %s (%s) [%s] - %s (provider=%s, %dms)",
                    event.getName(), displayIp, decision.action().name(),
                    decision.reason(), decision.providerName(), decision.latencyMs()));
        }

        if (loaded.notifyStaff()) {
            String alertMarkup = loaded.messages().prefix()
                    + "<red>Blocked <white>" + escapeMiniMessage(event.getName())
                    + " <dark_gray>(<gray>" + displayIp + "<dark_gray>) <gray>- <yellow>"
                    + escapeMiniMessage(decision.reason());
            platform.runMainThread(plugin, () -> {
                for (Player online : plugin.getServer().getOnlinePlayers()) {
                    if (online.hasPermission("gatekeep.notify")) {
                        platform.sendFormattedMessage(online, alertMarkup);
                    }
                }
            });
        }
    }

    private static String escapeMiniMessage(String input) {
        if (input == null) {
            return "";
        }
        return input.replace("<", "\\<").replace(">", "\\>");
    }
}
