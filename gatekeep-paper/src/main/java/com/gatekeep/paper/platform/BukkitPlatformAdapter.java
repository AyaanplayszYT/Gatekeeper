package com.gatekeep.paper.platform;

import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.paper.GatekeepPlugin;
import com.gatekeep.paper.command.GatekeepCommandHandler;
import com.gatekeep.paper.util.LegacyTextFormatter;
import org.bukkit.Bukkit;
import org.bukkit.command.CommandMap;
import org.bukkit.command.CommandSender;
import org.bukkit.command.defaults.BukkitCommand;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.bukkit.plugin.Plugin;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

/**
 * Universal Bukkit / Spigot / CraftBukkit fallback adapter using zero Paper-only classes.
 */
public final class BukkitPlatformAdapter implements PlatformAdapter {

    private final PlatformType platformType;

    public BukkitPlatformAdapter(PlatformType platformType) {
        this.platformType = platformType;
    }

    @Override
    public PlatformType platformType() {
        return platformType;
    }

    @Override
    @SuppressWarnings("deprecation")
    public String pluginVersion(Plugin plugin) {
        return plugin.getDescription().getVersion();
    }

    @Override
    public void registerCommand(GatekeepPlugin plugin, GatekeepCommandHandler handler) {
        BukkitCommand command = new BukkitCommand(
                "gatekeep",
                "Manage Gatekeep VPN/Proxy/Tor protection",
                "/gatekeep <check|stats|whitelist|unwhitelist|reload|info|help>",
                List.of("gk")
        ) {
            @Override
            public boolean execute(CommandSender sender, String commandLabel, String[] args) {
                return handler.handleBukkitCommand(sender, args);
            }

            @Override
            public List<String> tabComplete(CommandSender sender, String alias, String[] args) {
                return handler.tabComplete(sender, args);
            }
        };

        CommandMap commandMap = resolveCommandMap();
        if (commandMap != null) {
            commandMap.register("gatekeep", command);
        } else {
            plugin.getLogger().warning("Could not resolve Bukkit CommandMap; /gatekeep command unavailable.");
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    public void disallowPreLogin(
            AsyncPlayerPreLoginEvent event,
            String messageTemplate,
            String playerName,
            CheckDecision decision
    ) {
        String populated = LegacyTextFormatter.formatPlaceholders(messageTemplate, playerName, decision);
        String legacy = LegacyTextFormatter.toLegacySectionString(populated);
        event.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, legacy);
    }

    @Override
    public void sendFormattedMessage(CommandSender sender, String miniMessageOrLegacy) {
        sender.sendMessage(LegacyTextFormatter.toLegacySectionString(miniMessageOrLegacy));
    }

    @Override
    public void sendPlainConsoleLine(String line) {
        Bukkit.getConsoleSender().sendMessage(LegacyTextFormatter.toLegacySectionString(line));
    }

    @Override
    public void runMainThread(Plugin plugin, Runnable task) {
        plugin.getServer().getScheduler().runTask(plugin, task);
    }

    private static CommandMap resolveCommandMap() {
        try {
            Method getter = Bukkit.getServer().getClass().getMethod("getCommandMap");
            if (getter.invoke(Bukkit.getServer()) instanceof CommandMap map) {
                return map;
            }
        } catch (ReflectiveOperationException ignored) {
        }
        try {
            Field field = Bukkit.getServer().getClass().getDeclaredField("commandMap");
            field.setAccessible(true);
            if (field.get(Bukkit.getServer()) instanceof CommandMap map) {
                return map;
            }
        } catch (ReflectiveOperationException ignored) {
        }
        return null;
    }
}
