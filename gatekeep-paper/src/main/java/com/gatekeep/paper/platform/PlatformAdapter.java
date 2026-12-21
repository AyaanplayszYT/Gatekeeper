package com.gatekeep.paper.platform;

import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.paper.GatekeepPlugin;
import com.gatekeep.paper.command.GatekeepCommandHandler;
import org.bukkit.command.CommandSender;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.plugin.Plugin;

/**
 * Platform abstraction decoupling core plugin logic from Paper-only APIs so a single JAR
 * runs cleanly on Paper, Purpur, Folia, Spigot, and CraftBukkit.
 */
public interface PlatformAdapter {

    PlatformType platformType();

    String pluginVersion(Plugin plugin);

    void registerCommand(GatekeepPlugin plugin, GatekeepCommandHandler handler);

    void disallowPreLogin(
            AsyncPlayerPreLoginEvent event,
            String messageTemplate,
            String playerName,
            CheckDecision decision
    );

    void sendFormattedMessage(CommandSender sender, String miniMessageOrLegacy);

    void sendPlainConsoleLine(String line);

    void runMainThread(Plugin plugin, Runnable task);
}
