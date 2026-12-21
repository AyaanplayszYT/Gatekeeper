package com.gatekeep.paper.util;

import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.NetworkClassification;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Converts MiniMessage-like markup and {@code &}-codes into standard Bukkit {@code §} legacy strings
 * for Spigot and CraftBukkit compatibility without any Adventure dependency.
 */
public final class LegacyTextFormatter {

    private static final Pattern TAG_PATTERN = Pattern.compile("<(/?[a-zA-Z0-9_#-]+)>");
    private static final Pattern AMP_COLOR_PATTERN = Pattern.compile("&([0-9a-fk-orA-FK-OR])");

    private static final Map<String, String> MINI_TO_LEGACY = Map.ofEntries(
            Map.entry("black", "§0"),
            Map.entry("dark_blue", "§1"),
            Map.entry("dark_green", "§2"),
            Map.entry("dark_aqua", "§3"),
            Map.entry("dark_red", "§4"),
            Map.entry("dark_purple", "§5"),
            Map.entry("gold", "§6"),
            Map.entry("gray", "§7"),
            Map.entry("grey", "§7"),
            Map.entry("dark_gray", "§8"),
            Map.entry("dark_grey", "§8"),
            Map.entry("blue", "§9"),
            Map.entry("green", "§a"),
            Map.entry("aqua", "§b"),
            Map.entry("red", "§c"),
            Map.entry("light_purple", "§d"),
            Map.entry("yellow", "§e"),
            Map.entry("white", "§f"),
            Map.entry("obfuscated", "§k"),
            Map.entry("bold", "§l"),
            Map.entry("b", "§l"),
            Map.entry("strikethrough", "§m"),
            Map.entry("st", "§m"),
            Map.entry("underlined", "§n"),
            Map.entry("u", "§n"),
            Map.entry("italic", "§o"),
            Map.entry("i", "§o"),
            Map.entry("reset", "§r")
    );

    private LegacyTextFormatter() {
    }

    public static String formatPlaceholders(String template, String playerName, CheckDecision decision) {
        if (template == null) {
            return "";
        }
        NetworkClassification c = decision.classification();
        String asn = c != null && c.asn() != null ? c.asn() : "Unknown";
        String isp = c != null && c.isp() != null ? c.isp() : "Unknown";
        return template
                .replace("{player}", safe(playerName))
                .replace("{reason}", safe(decision.reason()))
                .replace("{action}", decision.action().name())
                .replace("{provider}", safe(decision.providerName()))
                .replace("{asn}", asn)
                .replace("{isp}", isp);
    }

    public static String toLegacySectionString(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String text = raw.replace("\\n", "\n").replace("<newline>", "\n");
        text = AMP_COLOR_PATTERN.matcher(text).replaceAll("§$1");

        StringBuilder out = new StringBuilder(text.length());
        Matcher matcher = TAG_PATTERN.matcher(text);
        int last = 0;
        while (matcher.find()) {
            // Skip escaped tags like \<tag>
            if (matcher.start() > 0 && text.charAt(matcher.start() - 1) == '\\') {
                out.append(text, last, matcher.start() - 1);
                out.append(matcher.group(0));
                last = matcher.end();
                continue;
            }
            out.append(text, last, matcher.start());
            String tag = matcher.group(1).toLowerCase();
            if (!tag.startsWith("/")) {
                String mapped = MINI_TO_LEGACY.get(tag);
                if (mapped != null) {
                    out.append(mapped);
                }
            }
            last = matcher.end();
        }
        out.append(text, last, text.length());
        return out.toString().replace("\\<", "<").replace("\\>", ">");
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}
