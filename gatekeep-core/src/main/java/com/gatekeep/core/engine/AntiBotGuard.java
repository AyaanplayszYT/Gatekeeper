package com.gatekeep.core.engine;

import com.gatekeep.core.config.GatekeepConfig.AntiBotSettings;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe, memory-bounded anti-bot shield tracking:
 * <ul>
 *     <li>Distinct player accounts connecting from the same IP within a sliding window.</li>
 *     <li>Global connection velocity spikes (bot surges) to tighten enforcement temporarily.</li>
 * </ul>
 */
public final class AntiBotGuard {

    private static final int MAX_TRACKED_IPS = 20_000;

    private final Clock clock;
    private final ConcurrentHashMap<String, ConcurrentHashMap<String, Instant>> accountsByIp =
            new ConcurrentHashMap<>();
    private final ConcurrentLinkedDeque<Long> recentConnectionsMs = new ConcurrentLinkedDeque<>();
    private final AtomicLong surgeUntilMs = new AtomicLong(0);

    public AntiBotGuard(Clock clock) {
        this.clock = clock;
    }

    /**
     * Records a connection attempt for global surge rate tracking and returns {@code true}
     * if bot-surge mode is currently active.
     */
    public boolean recordConnectionAndCheckSurge(AntiBotSettings settings) {
        if (!settings.surgeProtectionEnabled()) {
            return false;
        }
        long now = clock.millis();
        recentConnectionsMs.addLast(now);
        long oneSecondAgo = now - 1000L;
        while (true) {
            Long head = recentConnectionsMs.peekFirst();
            if (head == null || head >= oneSecondAgo) {
                break;
            }
            recentConnectionsMs.pollFirst();
        }
        if (recentConnectionsMs.size() >= settings.surgeMaxConnectionsPerSecond()) {
            long until = now + (settings.surgeDurationSeconds() * 1000L);
            surgeUntilMs.accumulateAndGet(until, Math::max);
        }
        return isSurgeActive();
    }

    public boolean isSurgeActive() {
        return clock.millis() < surgeUntilMs.get();
    }

    /**
     * Checks whether the IP has exceeded the maximum distinct player usernames allowed within the window.
     * Existing accounts already seen on that IP remain allowed.
     */
    public boolean checkAndRecordMultiAccount(String normalizedIp, String playerName, AntiBotSettings settings) {
        if (!settings.multiAccountEnabled() || normalizedIp == null || playerName == null || playerName.isBlank()) {
            return true;
        }
        Instant now = clock.instant();
        Instant cutoff = now.minus(Duration.ofMinutes(settings.accountWindowMinutes()));
        String playerKey = playerName.trim().toLowerCase(Locale.ROOT);

        if (accountsByIp.size() > MAX_TRACKED_IPS) {
            pruneExpired(cutoff);
        }

        ConcurrentHashMap<String, Instant> seen = accountsByIp.computeIfAbsent(
                normalizedIp, k -> new ConcurrentHashMap<>());
        // Remove expired entries for this IP
        seen.entrySet().removeIf(e -> e.getValue().isBefore(cutoff));

        if (seen.containsKey(playerKey)) {
            seen.put(playerKey, now);
            return true;
        }
        if (seen.size() >= settings.maxAccountsPerIp()) {
            return false;
        }
        seen.put(playerKey, now);
        return true;
    }

    public void pruneExpired(Instant cutoff) {
        for (Map.Entry<String, ConcurrentHashMap<String, Instant>> entry : accountsByIp.entrySet()) {
            entry.getValue().entrySet().removeIf(e -> e.getValue().isBefore(cutoff));
            if (entry.getValue().isEmpty()) {
                accountsByIp.remove(entry.getKey(), entry.getValue());
            }
        }
    }

    public void clear() {
        accountsByIp.clear();
        recentConnectionsMs.clear();
        surgeUntilMs.set(0);
    }
}
