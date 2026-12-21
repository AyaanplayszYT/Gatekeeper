package com.gatekeep.paper.boot;

import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.provider.DetectionProvider;
import com.gatekeep.paper.platform.BukkitPlatformAdapter;
import com.gatekeep.paper.platform.PlatformAdapter;
import com.gatekeep.paper.platform.PlatformType;
import org.bukkit.Bukkit;
import org.bukkit.plugin.Plugin;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Bootloader responsible for runtime server platform detection (Paper, Purpur, Folia,
 * Spigot, CraftBukkit), adapter binding, and printing the {@code gatekeeper.txt} startup banner.
 */
public final class GatekeepBootloader {

    private static final String BANNER_RESOURCE = "gatekeeper.txt";

    private GatekeepBootloader() {
    }

    /**
     * Detects the running server implementation and instantiates the best compatible
     * {@link PlatformAdapter} without eagerly linking Paper-only classes on Spigot/Bukkit.
     */
    public static PlatformAdapter detectAndCreateAdapter() {
        PlatformType type = detectPlatformType();
        if (type.isPaperCompatible() && hasPaperBrigadierAndAdventure()) {
            try {
                Class<?> adapterClass = Class.forName("com.gatekeep.paper.platform.PaperPlatformAdapter");
                return (PlatformAdapter) adapterClass
                        .getConstructor(PlatformType.class)
                        .newInstance(type);
            } catch (Throwable ignored) {
                // Fall back to universal Bukkit adapter if Paper classes differ
            }
        }
        return new BukkitPlatformAdapter(type.isPaperCompatible() ? PlatformType.BUKKIT : type);
    }

    public static PlatformType detectPlatformType() {
        if (classExists("io.papermc.paper.threadedregions.RegionizedServer")) {
            return PlatformType.FOLIA;
        }
        if (classExists("org.purpurmc.purpur.PurpurConfig")) {
            return PlatformType.PURPUR;
        }
        if (classExists("io.papermc.paper.configuration.Configuration")
                || classExists("com.destroystokyo.paper.PaperConfig")) {
            return PlatformType.PAPER;
        }
        if (classExists("org.spigotmc.SpigotConfig")) {
            return PlatformType.SPIGOT;
        }
        String serverName = Bukkit.getName();
        if (serverName != null && serverName.toLowerCase().contains("craftbukkit")) {
            return PlatformType.CRAFTBUKKIT;
        }
        return PlatformType.BUKKIT;
    }

    public static List<String> loadBannerLines(ClassLoader classLoader) {
        try (InputStream stream = classLoader.getResourceAsStream(BANNER_RESOURCE)) {
            if (stream == null) {
                return List.of("GATEKEEPER");
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                List<String> lines = new ArrayList<>();
                String line;
                while ((line = reader.readLine()) != null) {
                    if (!line.isBlank()) {
                        lines.add(line);
                    }
                }
                return lines.isEmpty() ? List.of("GATEKEEPER") : List.copyOf(lines);
            }
        } catch (IOException e) {
            return List.of("GATEKEEPER");
        }
    }

    public static void printStartupBanner(
            Plugin plugin,
            PlatformAdapter adapter,
            GatekeepConfig config,
            List<DetectionProvider> providers,
            long bootMs
    ) {
        List<String> banner = loadBannerLines(plugin.getClass().getClassLoader());
        adapter.sendPlainConsoleLine("");
        for (String line : banner) {
            adapter.sendPlainConsoleLine("<aqua>" + escapeMiniMessage(line));
        }

        String enabledProviders = providers.stream()
                .filter(DetectionProvider::isAvailable)
                .map(DetectionProvider::name)
                .collect(Collectors.joining(", "));
        if (enabledProviders.isBlank()) {
            enabledProviders = "none";
        }

        String version = adapter.pluginVersion(plugin);
        adapter.sendPlainConsoleLine("<dark_gray>----------------------------------------------------------------");
        adapter.sendPlainConsoleLine(" <aqua>Gatekeep <white>v" + version
                + " <dark_gray>| <gray>Platform: <green>" + adapter.platformType().displayName()
                + " <dark_gray>(" + escapeMiniMessage(Bukkit.getVersion()) + ")");
        adapter.sendPlainConsoleLine(" <gray>Java: <white>" + System.getProperty("java.version")
                + " <dark_gray>| <gray>Strictness: <white>" + config.strictness()
                + " <dark_gray>| <gray>Fail Mode: <white>" + config.failMode());
        adapter.sendPlainConsoleLine(" <gray>Providers: <white>" + enabledProviders
                + " <dark_gray>| <gray>Storage: <white>SQLite"
                + " <dark_gray>| <gray>Booted in <green>" + bootMs + "ms");
        adapter.sendPlainConsoleLine("<dark_gray>----------------------------------------------------------------");
    }

    private static boolean hasPaperBrigadierAndAdventure() {
        return classExists("io.papermc.paper.plugin.lifecycle.event.types.LifecycleEvents")
                && classExists("io.papermc.paper.command.brigadier.Commands")
                && classExists("net.kyori.adventure.text.minimessage.MiniMessage");
    }

    private static boolean classExists(String className) {
        try {
            Class.forName(className, false, GatekeepBootloader.class.getClassLoader());
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private static String escapeMiniMessage(String input) {
        return input == null ? "" : input.replace("<", "\\<").replace(">", "\\>");
    }
}
