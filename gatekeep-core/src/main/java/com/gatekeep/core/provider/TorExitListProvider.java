package com.gatekeep.core.provider;

import com.gatekeep.core.util.IpAddressUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Maintains an in-memory set of known Tor exit node IP addresses refreshed asynchronously
 * from the configured exit-list feed (e.g. {@code https://check.torproject.org/torbulkexitlist}).
 */
public final class TorExitListProvider {

    private static final Logger LOGGER = LoggerFactory.getLogger(TorExitListProvider.class);

    private final HttpClient httpClient;
    private volatile String feedUrl;
    private volatile boolean enabled;
    private final int timeoutMs;
    private final AtomicReference<Set<String>> exitNodes = new AtomicReference<>(Set.of());
    private volatile Instant lastUpdated;

    public TorExitListProvider(HttpClient httpClient, boolean enabled, String feedUrl, int timeoutMs) {
        this.httpClient = httpClient;
        this.enabled = enabled;
        this.feedUrl = feedUrl;
        this.timeoutMs = Math.max(1000, timeoutMs);
    }

    public void updateSettings(boolean enabled, String feedUrl) {
        this.enabled = enabled;
        this.feedUrl = feedUrl;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public int loadedNodeCount() {
        return exitNodes.get().size();
    }

    public Optional<Instant> lastUpdated() {
        return Optional.ofNullable(lastUpdated);
    }

    /**
     * Checks in O(1) memory whether the normalized IP is in the cached Tor exit list.
     */
    public boolean isTorExitNode(String normalizedIp) {
        if (!enabled || normalizedIp == null) {
            return false;
        }
        return exitNodes.get().contains(normalizedIp);
    }

    /**
     * Allows unit tests or local overrides to seed known Tor exit nodes directly.
     */
    public void seedExitNodes(Set<String> rawIps) {
        Set<String> normalized = new HashSet<>();
        for (String raw : rawIps) {
            IpAddressUtil.normalize(raw).ifPresent(normalized::add);
        }
        exitNodes.set(Set.copyOf(normalized));
        lastUpdated = Instant.now();
    }

    /**
     * Asynchronously downloads and refreshes the Tor exit list. Keeps the previous list on failure.
     */
    public CompletableFuture<Integer> refreshAsync() {
        if (!enabled || feedUrl == null || feedUrl.isBlank()) {
            return CompletableFuture.completedFuture(0);
        }
        HttpRequest request = HttpRequest.newBuilder(URI.create(feedUrl.trim()))
                .timeout(Duration.ofMillis(timeoutMs))
                .header("User-Agent", "Gatekeep/1.0")
                .GET()
                .build();

        return httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8))
                .thenApply(response -> {
                    if (response.statusCode() != 200 || response.body() == null) {
                        LOGGER.warn("Tor exit list refresh returned HTTP {}", response.statusCode());
                        return exitNodes.get().size();
                    }
                    Set<String> parsed = parseExitList(response.body());
                    if (!parsed.isEmpty()) {
                        exitNodes.set(Set.copyOf(parsed));
                        lastUpdated = Instant.now();
                        LOGGER.debug("Refreshed Tor exit list: {} nodes", parsed.size());
                    }
                    return exitNodes.get().size();
                })
                .exceptionally(ex -> {
                    LOGGER.warn("Failed to refresh Tor exit list from {}: {}", feedUrl, ex.getMessage());
                    return exitNodes.get().size();
                });
    }

    public static Set<String> parseExitList(String body) {
        Set<String> nodes = new HashSet<>();
        String[] lines = body.split("\\R");
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }
            IpAddressUtil.normalize(trimmed).ifPresent(nodes::add);
        }
        return nodes;
    }
}
