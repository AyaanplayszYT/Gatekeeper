package com.gatekeep.core.discord;

import com.gatekeep.core.discord.DiscordAlertConfig.DeliveryMode;
import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.NetworkClassification;
import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Asynchronous, REST-only Discord alert sender.
 * <p>
 * Never opens a Discord Gateway/WebSocket connection, making it safe to share the same bot token
 * with an existing Discord cross-chat bot without duplicate events or session conflicts.
 */
public final class DiscordAlertService implements AutoCloseable {

    private static final Logger LOGGER = LoggerFactory.getLogger(DiscordAlertService.class);
    private static final Gson GSON = new Gson();
    private static final String PERMISSION_PRIVATE_ALERT_ACCESS = "84992"; // VIEW_CHANNEL | SEND_MESSAGES | EMBED_LINKS | READ_MESSAGE_HISTORY
    private static final String PERMISSION_VIEW_CHANNEL = "1024";

    private record AlertPayload(
            String playerName,
            String displayIp,
            CheckDecision decision,
            Instant timestamp
    ) {
    }

    private final HttpClient httpClient;
    private final Consumer<String> onChannelResolved;
    private final ArrayBlockingQueue<AlertPayload> queue = new ArrayBlockingQueue<>(100);
    private final AtomicReference<DiscordAlertConfig> configRef = new AtomicReference<>(DiscordAlertConfig.disabled());
    private final AtomicReference<String> resolvedChannelId = new AtomicReference<>("");
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final ExecutorService worker;

    public DiscordAlertService(HttpClient httpClient, Consumer<String> onChannelResolved) {
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        this.onChannelResolved = onChannelResolved != null ? onChannelResolved : id -> {};
        this.worker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "gatekeep-discord-alerts");
            t.setDaemon(true);
            return t;
        });
        this.worker.submit(this::drainLoop);
    }

    public CompletableFuture<String> configureAndInitialize(DiscordAlertConfig config) {
        configRef.set(Objects.requireNonNull(config, "config"));
        resolvedChannelId.set(config.channelId());

        if (!config.enabled()) {
            return CompletableFuture.completedFuture("");
        }
        if (config.mode() == DeliveryMode.WEBHOOK) {
            return CompletableFuture.completedFuture("");
        }
        if (!config.hasBotToken()) {
            LOGGER.warn("Discord alerts enabled in BOT_TOKEN mode, but bot-token is empty.");
            return CompletableFuture.completedFuture("");
        }
        if (config.hasChannelId()) {
            return CompletableFuture.completedFuture(config.channelId());
        }
        if (config.hasCategoryId() && config.autoCreatePrivateChannel()) {
            return ensurePrivateChannelAsync(config);
        }
        LOGGER.warn("Discord alerts enabled in BOT_TOKEN mode, but neither channel-id nor category-id is configured.");
        return CompletableFuture.completedFuture("");
    }

    public record TestResult(boolean success, String message) {
    }

    public String currentChannelId() {
        return resolvedChannelId.get();
    }

    public DiscordAlertConfig currentConfig() {
        return configRef.get();
    }

    /**
     * Sends an immediate test embed to the configured Discord webhook or channel and returns
     * a clear diagnostic result.
     */
    public CompletableFuture<TestResult> sendTestAlertAsync() {
        DiscordAlertConfig cfg = configRef.get();
        if (!cfg.enabled()) {
            return CompletableFuture.completedFuture(new TestResult(
                    false, "discord.enabled is false in config.yml. Set it to true and run /gatekeep reload."));
        }
        if (cfg.mode() == DeliveryMode.WEBHOOK && !cfg.hasWebhook()) {
            return CompletableFuture.completedFuture(new TestResult(
                    false, "discord.mode is WEBHOOK, but webhook-url is empty in secrets.yml/config.yml."));
        }
        if (cfg.mode() == DeliveryMode.BOT_TOKEN && !cfg.hasBotToken()) {
            return CompletableFuture.completedFuture(new TestResult(
                    false, "discord.mode is BOT_TOKEN, but bot-token is empty in secrets.yml/config.yml."));
        }

        CompletableFuture<String> channelFuture = (cfg.mode() == DeliveryMode.BOT_TOKEN
                && (resolvedChannelId.get() == null || resolvedChannelId.get().isBlank())
                && cfg.hasCategoryId() && cfg.autoCreatePrivateChannel())
                ? ensurePrivateChannelAsync(cfg)
                : CompletableFuture.completedFuture(resolvedChannelId.get());

        return channelFuture.thenApplyAsync(ch -> {
            if (cfg.mode() == DeliveryMode.BOT_TOKEN && (ch == null || ch.isBlank())) {
                return new TestResult(false,
                        "No channel-id resolved. Set discord.channel-id or discord.category-id in secrets.yml.");
            }
            try {
                JsonObject payload = buildTestEmbedPayload(cfg);
                HttpRequest req = buildMessageRequest(cfg, ch, GSON.toJson(payload));
                HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                    String target = cfg.mode() == DeliveryMode.WEBHOOK ? "webhook" : "channel " + ch;
                    return new TestResult(true, "Test alert delivered to Discord (" + target + ").");
                }
                String detail = extractDiscordError(resp.body());
                return new TestResult(false, "Discord returned HTTP " + resp.statusCode()
                        + (detail.isEmpty() ? "" : ": " + detail));
            } catch (Exception e) {
                return new TestResult(false, "Request error: " + redactSecrets(e.getMessage(), cfg));
            }
        });
    }

    public boolean enqueueBlockedAlert(String playerName, String displayIp, CheckDecision decision) {
        DiscordAlertConfig cfg = configRef.get();
        if (!cfg.enabled() || decision == null || decision.allowed()) {
            return false;
        }
        return queue.offer(new AlertPayload(playerName, displayIp, decision, Instant.now()));
    }

    /**
     * Resolves or creates a private text channel inside the configured Discord category ID.
     */
    public CompletableFuture<String> ensurePrivateChannelAsync(DiscordAlertConfig cfg) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                // 1. Fetch category channel to discover guild_id
                HttpRequest catReq = botGet(cfg, cfg.apiBaseUrl() + "/channels/" + cfg.categoryId());
                HttpResponse<String> catResp = httpClient.send(catReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (catResp.statusCode() < 200 || catResp.statusCode() >= 300) {
                    LOGGER.warn("Failed to read Discord category {} (HTTP {})", cfg.categoryId(), catResp.statusCode());
                    return "";
                }
                JsonObject catJson = JsonParser.parseString(catResp.body()).getAsJsonObject();
                String guildId = catJson.has("guild_id") && !catJson.get("guild_id").isJsonNull()
                        ? catJson.get("guild_id").getAsString()
                        : "";
                if (guildId.isBlank()) {
                    LOGGER.warn("Discord category {} has no guild_id.", cfg.categoryId());
                    return "";
                }

                // 2. Check if private channel already exists under this category
                HttpRequest listReq = botGet(cfg, cfg.apiBaseUrl() + "/guilds/" + guildId + "/channels");
                HttpResponse<String> listResp = httpClient.send(listReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (listResp.statusCode() >= 200 && listResp.statusCode() < 300) {
                    JsonArray channels = JsonParser.parseString(listResp.body()).getAsJsonArray();
                    for (JsonElement el : channels) {
                        JsonObject ch = el.getAsJsonObject();
                        String parentId = getString(ch, "parent_id");
                        String chName = getString(ch, "name");
                        int type = ch.has("type") ? ch.get("type").getAsInt() : -1;
                        if (type == 0 && cfg.categoryId().equals(parentId)
                                && cfg.privateChannelName().equalsIgnoreCase(chName)) {
                            String existingId = getString(ch, "id");
                            if (!existingId.isEmpty()) {
                                resolvedChannelId.set(existingId);
                                onChannelResolved.accept(existingId);
                                return existingId;
                            }
                        }
                    }
                }

                // 3. Resolve bot user ID so the bot always retains access in its own private channel
                String botUserId = fetchBotUserId(cfg);

                // 4. Create private channel under categoryId
                JsonObject body = new JsonObject();
                body.addProperty("name", cfg.privateChannelName());
                body.addProperty("type", 0);
                body.addProperty("parent_id", cfg.categoryId());
                body.addProperty("topic", "Gatekeep automated security & anti-VPN alerts");

                JsonArray overwrites = new JsonArray();
                // Deny @everyone (role id == guildId)
                JsonObject everyoneOverwrite = new JsonObject();
                everyoneOverwrite.addProperty("id", guildId);
                everyoneOverwrite.addProperty("type", 0);
                everyoneOverwrite.addProperty("deny", PERMISSION_VIEW_CHANNEL);
                overwrites.add(everyoneOverwrite);

                if (!botUserId.isEmpty()) {
                    JsonObject botOverwrite = new JsonObject();
                    botOverwrite.addProperty("id", botUserId);
                    botOverwrite.addProperty("type", 1);
                    botOverwrite.addProperty("allow", PERMISSION_PRIVATE_ALERT_ACCESS);
                    overwrites.add(botOverwrite);
                }

                for (String roleId : cfg.allowedRoleIds()) {
                    if (roleId == null || roleId.isBlank()) continue;
                    JsonObject roleOverwrite = new JsonObject();
                    roleOverwrite.addProperty("id", roleId.trim());
                    roleOverwrite.addProperty("type", 0);
                    roleOverwrite.addProperty("allow", PERMISSION_PRIVATE_ALERT_ACCESS);
                    overwrites.add(roleOverwrite);
                }
                body.add("permission_overwrites", overwrites);

                HttpRequest createReq = HttpRequest.newBuilder(
                                URI.create(cfg.apiBaseUrl() + "/guilds/" + guildId + "/channels"))
                        .timeout(Duration.ofSeconds(8))
                        .header("Authorization", "Bot " + cfg.botToken())
                        .header("Content-Type", "application/json")
                        .header("User-Agent", "Gatekeep (https://github.com/gatekeep/gatekeep, 1.0)")
                        .POST(HttpRequest.BodyPublishers.ofString(GSON.toJson(body), StandardCharsets.UTF_8))
                        .build();

                HttpResponse<String> createResp = httpClient.send(createReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (createResp.statusCode() >= 200 && createResp.statusCode() < 300) {
                    JsonObject created = JsonParser.parseString(createResp.body()).getAsJsonObject();
                    String newId = getString(created, "id");
                    if (!newId.isEmpty()) {
                        resolvedChannelId.set(newId);
                        onChannelResolved.accept(newId);
                        LOGGER.info("Created private Discord alerts channel #{} (id={}) under category {}",
                                cfg.privateChannelName(), newId, cfg.categoryId());
                        return newId;
                    }
                } else {
                    LOGGER.warn("Failed to create private Discord channel under category {} (HTTP {})",
                            cfg.categoryId(), createResp.statusCode());
                }
            } catch (Exception e) {
                LOGGER.warn("Error provisioning private Discord channel: {}", redactSecrets(e.getMessage(), cfg));
            }
            return "";
        });
    }

    private String fetchBotUserId(DiscordAlertConfig cfg) {
        try {
            HttpRequest meReq = botGet(cfg, cfg.apiBaseUrl() + "/users/@me");
            HttpResponse<String> resp = httpClient.send(meReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                JsonObject obj = JsonParser.parseString(resp.body()).getAsJsonObject();
                return getString(obj, "id");
            }
        } catch (Exception ignored) {
        }
        return "";
    }

    private void drainLoop() {
        while (running.get()) {
            try {
                AlertPayload payload = queue.take();
                DiscordAlertConfig cfg = configRef.get();
                if (!cfg.enabled()) {
                    continue;
                }
                sendPayload(cfg, payload);
                if (cfg.minIntervalSeconds() > 0) {
                    Thread.sleep(cfg.minIntervalSeconds() * 1000L);
                }
            } catch (InterruptedException e) {
                if (!running.get()) {
                    break;
                }
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                LOGGER.debug("Discord alert worker error: {}", redactSecrets(e.getMessage(), configRef.get()));
            }
        }
    }

    private void sendPayload(DiscordAlertConfig cfg, AlertPayload payload) throws Exception {
        String jsonBody = GSON.toJson(buildEmbedPayload(cfg, payload));
        if (cfg.mode() == DeliveryMode.WEBHOOK && !cfg.hasWebhook()) {
            return;
        }
        String channel = resolvedChannelId.get();
        if (cfg.mode() == DeliveryMode.BOT_TOKEN && (!cfg.hasBotToken() || channel == null || channel.isBlank())) {
            return;
        }
        HttpRequest request = buildMessageRequest(cfg, channel, jsonBody);
        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (response.statusCode() == 429) {
            long waitMs = parseRateLimitWaitMs(response);
            Thread.sleep(Math.min(waitMs, 15_000L));
        } else if (response.statusCode() < 200 || response.statusCode() >= 300) {
            String detail = extractDiscordError(response.body());
            LOGGER.warn("Discord alert delivery failed (HTTP {}){}",
                    response.statusCode(), detail.isEmpty() ? "" : ": " + detail);
        }
    }

    private static HttpRequest buildMessageRequest(DiscordAlertConfig cfg, String channelId, String jsonBody) {
        if (cfg.mode() == DeliveryMode.WEBHOOK) {
            return HttpRequest.newBuilder(URI.create(cfg.webhookUrl()))
                    .timeout(Duration.ofSeconds(6))
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "Gatekeep/1.0")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
                    .build();
        }
        return HttpRequest.newBuilder(URI.create(cfg.apiBaseUrl() + "/channels/" + channelId + "/messages"))
                .timeout(Duration.ofSeconds(6))
                .header("Authorization", "Bot " + cfg.botToken())
                .header("Content-Type", "application/json")
                .header("User-Agent", "Gatekeep (https://github.com/gatekeep/gatekeep, 1.0)")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8))
                .build();
    }

    private static JsonObject buildTestEmbedPayload(DiscordAlertConfig cfg) {
        JsonObject embed = new JsonObject();
        embed.addProperty("title", "Gatekeep Discord Alerts Connected");
        embed.addProperty("description", "Test alert from **" + cfg.serverName() + "**. Blocked connections will appear here.");
        embed.addProperty("color", 0x2ECC71);
        embed.addProperty("timestamp", Instant.now().toString());
        JsonObject footer = new JsonObject();
        footer.addProperty("text", "Gatekeep • " + cfg.serverName());
        embed.add("footer", footer);
        JsonArray embeds = new JsonArray();
        embeds.add(embed);
        JsonObject root = new JsonObject();
        root.add("embeds", embeds);
        return root;
    }

    private static String extractDiscordError(String body) {
        if (body == null || body.isBlank()) {
            return "";
        }
        try {
            JsonObject obj = JsonParser.parseString(body).getAsJsonObject();
            String msg = getString(obj, "message");
            int code = obj.has("code") ? obj.get("code").getAsInt() : 0;
            if (!msg.isEmpty()) {
                return code != 0 ? msg + " (code " + code + ")" : msg;
            }
        } catch (Exception ignored) {
        }
        return "";
    }

    static JsonObject buildEmbedPayload(DiscordAlertConfig cfg, AlertPayload payload) {
        CheckDecision decision = payload.decision();
        NetworkClassification c = decision.classification();

        JsonObject embed = new JsonObject();
        embed.addProperty("title", "Connection Blocked — " + decision.action().name());
        embed.addProperty("color", 0xE74C3C);
        embed.addProperty("timestamp", payload.timestamp().toString());

        JsonArray fields = new JsonArray();
        fields.add(field("Player", payload.playerName() != null ? payload.playerName() : "Unknown", true));
        fields.add(field("IP Address", "`" + payload.displayIp() + "`", true));
        fields.add(field("Provider", decision.providerName(), true));
        fields.add(field("Reason", decision.reason(), false));

        if (c != null) {
            String networkInfo = (c.asn() != null ? c.asn() : "N/A")
                    + (c.isp() != null ? " • " + c.isp() : "")
                    + (c.countryCode() != null ? " (" + c.countryCode() + ")" : "");
            fields.add(field("Network", networkInfo, true));
            fields.add(field("Classification", c.summary(), true));
        }
        embed.add("fields", fields);

        JsonObject footer = new JsonObject();
        footer.addProperty("text", "Gatekeep • " + cfg.serverName());
        embed.add("footer", footer);

        JsonArray embeds = new JsonArray();
        embeds.add(embed);

        JsonObject root = new JsonObject();
        root.add("embeds", embeds);
        return root;
    }

    private static JsonObject field(String name, String value, boolean inline) {
        JsonObject f = new JsonObject();
        f.addProperty("name", name);
        f.addProperty("value", value == null || value.isBlank() ? "N/A" : value);
        f.addProperty("inline", inline);
        return f;
    }

    private static HttpRequest botGet(DiscordAlertConfig cfg, String url) {
        return HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(6))
                .header("Authorization", "Bot " + cfg.botToken())
                .header("User-Agent", "Gatekeep (https://github.com/gatekeep/gatekeep, 1.0)")
                .GET()
                .build();
    }

    private static long parseRateLimitWaitMs(HttpResponse<String> response) {
        try {
            if (response.body() != null && !response.body().isBlank()) {
                JsonObject obj = JsonParser.parseString(response.body()).getAsJsonObject();
                if (obj.has("retry_after")) {
                    return Math.max(1000L, (long) (obj.get("retry_after").getAsDouble() * 1000.0));
                }
            }
        } catch (Exception ignored) {
        }
        return 2000L;
    }

    private static String getString(JsonObject obj, String key) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return "";
        }
        return obj.get(key).getAsString();
    }

    private static String redactSecrets(String msg, DiscordAlertConfig cfg) {
        if (msg == null || msg.isEmpty() || cfg == null) {
            return msg;
        }
        String out = msg;
        if (cfg.hasBotToken()) {
            out = out.replace(cfg.botToken(), "[REDACTED]");
        }
        if (cfg.hasWebhook()) {
            out = out.replace(cfg.webhookUrl(), "[REDACTED]");
        }
        return out;
    }

    @Override
    public void close() {
        running.set(false);
        worker.shutdownNow();
    }
}
