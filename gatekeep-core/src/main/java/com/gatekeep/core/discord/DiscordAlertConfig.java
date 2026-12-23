package com.gatekeep.core.discord;

import java.util.List;
import java.util.Objects;

/**
 * Immutable configuration for Gatekeep's REST-only Discord alert integration.
 */
public record DiscordAlertConfig(
        boolean enabled,
        DeliveryMode mode,
        String webhookUrl,
        String botToken,
        String channelId,
        String categoryId,
        String privateChannelName,
        boolean autoCreatePrivateChannel,
        List<String> allowedRoleIds,
        String apiBaseUrl,
        int minIntervalSeconds,
        String serverName
) {
    public DiscordAlertConfig {
        Objects.requireNonNull(mode, "mode");
        webhookUrl = sanitize(webhookUrl);
        botToken = stripBotPrefix(sanitize(botToken));
        channelId = sanitize(channelId);
        categoryId = sanitize(categoryId);
        privateChannelName = sanitize(privateChannelName).isEmpty() ? "gatekeep-alerts" : sanitize(privateChannelName);
        allowedRoleIds = allowedRoleIds == null ? List.of() : List.copyOf(allowedRoleIds);
        apiBaseUrl = sanitize(apiBaseUrl).isEmpty() ? "https://discord.com/api/v10" : stripTrailingSlash(sanitize(apiBaseUrl));
        minIntervalSeconds = Math.max(0, minIntervalSeconds);
        serverName = sanitize(serverName).isEmpty() ? "Minecraft Server" : sanitize(serverName);
    }

    public boolean hasWebhook() {
        return !webhookUrl.isEmpty();
    }

    public boolean hasBotToken() {
        return !botToken.isEmpty();
    }

    public boolean hasChannelId() {
        return !channelId.isEmpty();
    }

    public boolean hasCategoryId() {
        return !categoryId.isEmpty();
    }

    public enum DeliveryMode {
        BOT_TOKEN,
        WEBHOOK
    }

    public static DiscordAlertConfig disabled() {
        return new DiscordAlertConfig(
                false, DeliveryMode.BOT_TOKEN, "", "", "", "",
                "gatekeep-alerts", true, List.of(),
                "https://discord.com/api/v10", 2, "Minecraft Server"
        );
    }

    private static String sanitize(String s) {
        return s == null ? "" : s.trim();
    }

    private static String stripBotPrefix(String token) {
        if (token.regionMatches(true, 0, "Bot ", 0, 4)) {
            return token.substring(4).trim();
        }
        return token;
    }

    private static String stripTrailingSlash(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }
}
