package com.gatekeep.core.provider;

import com.gatekeep.core.config.GatekeepConfig.ProviderSettings;
import com.gatekeep.core.model.ProviderResult;
import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Shared asynchronous HTTP provider foundation with timeout, rate-limit handling,
 * and automatic cooldown circuit-breaking.
 */
public abstract class AbstractHttpProvider implements DetectionProvider {

    private static final Logger LOGGER = LoggerFactory.getLogger(AbstractHttpProvider.class);
    protected static final Gson GSON = new Gson();

    private final String name;
    private final ProviderSettings settings;
    private final int timeoutMs;
    private final HttpClient httpClient;
    private final Clock clock;
    private final AtomicLong cooldownUntilMs = new AtomicLong(0);
    private final AtomicInteger consecutiveFailures = new AtomicInteger(0);

    protected AbstractHttpProvider(
            String name,
            ProviderSettings settings,
            int timeoutMs,
            HttpClient httpClient,
            Clock clock
    ) {
        this.name = Objects.requireNonNull(name, "name");
        this.settings = Objects.requireNonNull(settings, "settings");
        this.timeoutMs = Math.max(250, timeoutMs);
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public final String name() {
        return name;
    }

    @Override
    public final int priority() {
        return settings.priority();
    }

    protected final ProviderSettings settings() {
        return settings;
    }

    protected boolean requiresApiKey() {
        return false;
    }

    @Override
    public boolean isAvailable() {
        return settings.enabled() && (!requiresApiKey() || settings.hasApiKey());
    }

    @Override
    public boolean isOnCooldown() {
        return clock.millis() < cooldownUntilMs.get();
    }

    @Override
    public long cooldownRemainingSeconds() {
        long remainingMs = cooldownUntilMs.get() - clock.millis();
        return remainingMs > 0 ? (remainingMs + 999) / 1000 : 0;
    }

    @Override
    public void resetCooldown() {
        cooldownUntilMs.set(0);
        consecutiveFailures.set(0);
    }

    @Override
    public CompletableFuture<ProviderResult> checkIp(String normalizedIp) {
        if (!isAvailable()) {
            return CompletableFuture.completedFuture(
                    new ProviderResult.Unavailable(name, "Provider disabled or missing API key"));
        }
        if (isOnCooldown()) {
            return CompletableFuture.completedFuture(
                    new ProviderResult.Unavailable(name, "Provider in cooldown (" + cooldownRemainingSeconds() + "s remaining)"));
        }

        HttpRequest request;
        try {
            request = buildRequest(normalizedIp);
        } catch (Exception e) {
            return CompletableFuture.completedFuture(
                    new ProviderResult.Failure(name, "Failed to build request: " + redactSecrets(e.getMessage())));
        }

        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
                .thenApply(response -> handleResponse(normalizedIp, response))
                .exceptionally(ex -> {
                    recordTransientFailure();
                    Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                    String safeMsg = redactSecrets(cause.getMessage());
                    LOGGER.debug("Provider {} request error for {}: {}", name, normalizedIp, safeMsg);
                    return new ProviderResult.Failure(name, cause.getClass().getSimpleName() + ": " + safeMsg);
                });
    }

    protected HttpRequest.Builder newRequestBuilder(String url) {
        return HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofMillis(timeoutMs))
                .header("Accept", "application/json")
                .header("User-Agent", "Gatekeep/1.0")
                .GET();
    }

    protected static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    protected static String trimTrailingSlash(String url) {
        if (url == null) return "";
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    private String redactSecrets(String message) {
        if (message == null || message.isEmpty() || !settings.hasApiKey()) {
            return message;
        }
        String key = settings.apiKey();
        String redacted = message.replace(key, "[REDACTED]");
        String encodedKey = encode(key);
        if (!encodedKey.equals(key)) {
            redacted = redacted.replace(encodedKey, "[REDACTED]");
        }
        return redacted;
    }

    protected abstract HttpRequest buildRequest(String normalizedIp);

    protected abstract ProviderResult parsePayload(String normalizedIp, int statusCode, JsonObject json);

    private ProviderResult handleResponse(String normalizedIp, HttpResponse<String> response) {
        int status = response.statusCode();
        if (status == 429) {
            long retryAfter = parseRetryAfter(response);
            tripCooldown(retryAfter);
            return new ProviderResult.RateLimited(name, "HTTP 429 rate limited", retryAfter);
        }
        if (status >= 500) {
            recordTransientFailure();
            return new ProviderResult.Failure(name, "HTTP " + status + " server error");
        }

        String body = response.body();
        if (body == null || body.isBlank()) {
            recordTransientFailure();
            return new ProviderResult.Failure(name, "Empty response body (HTTP " + status + ")");
        }

        JsonObject json;
        try {
            JsonElement element = JsonParser.parseString(body);
            if (!element.isJsonObject()) {
                return new ProviderResult.Failure(name, "Expected JSON object response");
            }
            json = element.getAsJsonObject();
        } catch (JsonSyntaxException e) {
            return new ProviderResult.Failure(name, "Malformed JSON response");
        }

        ProviderResult parsed = parsePayload(normalizedIp, status, json);
        if (parsed instanceof ProviderResult.Success) {
            consecutiveFailures.set(0);
        } else if (parsed instanceof ProviderResult.RateLimited rl) {
            tripCooldown(rl.retryAfterSeconds() > 0 ? rl.retryAfterSeconds() : settings.cooldownSeconds());
        } else if (parsed instanceof ProviderResult.Failure) {
            recordTransientFailure();
        }
        return parsed;
    }

    private long parseRetryAfter(HttpResponse<?> response) {
        return response.headers().firstValue("Retry-After")
                .map(val -> {
                    try {
                        return Math.max(5L, Long.parseLong(val.trim()));
                    } catch (NumberFormatException e) {
                        return (long) settings.cooldownSeconds();
                    }
                })
                .orElse((long) settings.cooldownSeconds());
    }

    private void recordTransientFailure() {
        int failures = consecutiveFailures.incrementAndGet();
        if (failures >= 3) {
            tripCooldown(settings.cooldownSeconds());
        }
    }

    private void tripCooldown(long seconds) {
        long until = clock.millis() + (Math.max(5, seconds) * 1000L);
        cooldownUntilMs.accumulateAndGet(until, Math::max);
    }

    protected static String getStringOrNull(JsonObject obj, String key) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return null;
        }
        JsonElement el = obj.get(key);
        if (!el.isJsonPrimitive()) {
            return null;
        }
        String val = el.getAsString();
        return val.isBlank() ? null : val.trim();
    }

    protected static boolean getBooleanOrFalse(JsonObject obj, String key) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return false;
        }
        JsonElement el = obj.get(key);
        if (el.isJsonPrimitive()) {
            if (el.getAsJsonPrimitive().isBoolean()) {
                return el.getAsBoolean();
            }
            String s = el.getAsString().trim();
            return "true".equalsIgnoreCase(s) || "yes".equalsIgnoreCase(s) || "1".equals(s);
        }
        return false;
    }

    protected static int getIntOrDefault(JsonObject obj, String key, int defaultValue) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return defaultValue;
        }
        try {
            return obj.get(key).getAsInt();
        } catch (Exception e) {
            return defaultValue;
        }
    }
}
