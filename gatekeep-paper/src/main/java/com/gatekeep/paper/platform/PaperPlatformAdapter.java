package com.gatekeep.paper.platform;

import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.paper.GatekeepPlugin;
import com.gatekeep.paper.command.GatekeepCommand;
import com.gatekeep.paper.command.GatekeepCommandHandler;
import com.gatekeep.paper.util.MessageFormatter;
import io.papermc.paper.plugin.lifecycle.event.types.LifecycleEvents;
import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.plugin.Plugin;

import java.util.List;

/**
 * Paper / Purpur / Folia platform adapter leveraging native Brigadier commands,
 * Adventure {@link Component} messaging, and Folia-aware global scheduling.
 */
public final class PaperPlatformAdapter implements PlatformAdapter {

    private final PlatformType platformType;
    private final boolean folia;

    public PaperPlatformAdapter(PlatformType platformType) {
        this.platformType = platformType;
        this.folia = platformType == PlatformType.FOLIA;
    }

    @Override
    public PlatformType platformType() {
        return platformType;
    }

    @Override
    public String pluginVersion(Plugin plugin) {
        return plugin.getPluginMeta().getVersion();
    }

    @Override
    public void registerCommand(GatekeepPlugin plugin, GatekeepCommandHandler handler) {
        GatekeepCommand brigadier = new GatekeepCommand(handler);
        plugin.getLifecycleManager().registerEventHandler(LifecycleEvents.COMMANDS, event ->
                event.registrar().register(
                        brigadier.buildCommand().build(),
                        "Manage Gatekeep VPN/Proxy/Tor protection",
                        List.of("gk")
                )
        );
    }

    @Override
    public void disallowPreLogin(
            AsyncPlayerPreLoginEvent event,
            String messageTemplate,
            String playerName,
            CheckDecision decision
    ) {
        Component kickComponent = MessageFormatter.formatKickMessage(messageTemplate, playerName, decision);
        event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, kickComponent);
    }

    @Override
    public void sendFormattedMessage(CommandSender sender, String miniMessageOrLegacy) {
        sender.sendMessage(MessageFormatter.parse(miniMessageOrLegacy));
    }

    @Override
    public void sendPlainConsoleLine(String line) {
        Bukkit.getConsoleSender().sendMessage(MessageFormatter.parse(line));
    }

    @Override
    public void runMainThread(Plugin plugin, Runnable task) {
        if (folia) {
            Bukkit.getGlobalRegionScheduler().run(plugin, scheduled -> task.run());
        } else {
            plugin.getServer().getScheduler().runTask(plugin, task);
        }
    }
}
