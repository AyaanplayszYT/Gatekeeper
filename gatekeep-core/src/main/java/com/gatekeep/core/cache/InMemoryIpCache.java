package com.gatekeep.core.cache;

import com.gatekeep.core.model.NetworkClassification;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;

/**
 * Thread-safe, bounded L1 in-memory IP classification cache with configurable TTL.
 */
public final class InMemoryIpCache {

    private record CacheEntry(NetworkClassification classification, Instant expiresAt) {
        boolean isExpired(Instant now) {
            return !now.isBefore(expiresAt);
        }
    }

    private final ConcurrentHashMap<String, CacheEntry> entries = new ConcurrentHashMap<>();
    private final ConcurrentLinkedDeque<String> insertionOrder = new ConcurrentLinkedDeque<>();
    private final Clock clock;
    private volatile int maxEntries;
    private volatile Duration ttl;

    public InMemoryIpCache(int maxEntries, Duration ttl, Clock clock) {
        this.maxEntries = Math.max(100, maxEntries);
        this.ttl = ttl;
        this.clock = clock;
    }

    public void reconfigure(int maxEntries, Duration ttl) {
        this.maxEntries = Math.max(100, maxEntries);
        this.ttl = ttl;
        evictIfNeeded();
    }

    public Optional<NetworkClassification> get(String normalizedIp) {
        if (normalizedIp == null || ttl.isZero() || ttl.isNegative()) {
            return Optional.empty();
        }
        CacheEntry entry = entries.get(normalizedIp);
        if (entry == null) {
            return Optional.empty();
        }
        if (entry.isExpired(clock.instant())) {
            entries.remove(normalizedIp, entry);
            return Optional.empty();
        }
        return Optional.of(entry.classification());
    }

    public void put(NetworkClassification classification) {
        if (classification == null || ttl.isZero() || ttl.isNegative()) {
            return;
        }
        Instant expiresAt = clock.instant().plus(ttl);
        entries.put(classification.ip(), new CacheEntry(classification, expiresAt));
        insertionOrder.addLast(classification.ip());
        evictIfNeeded();
    }

    public void invalidate(String normalizedIp) {
        if (normalizedIp != null) {
            entries.remove(normalizedIp);
        }
    }

    public void clear() {
        entries.clear();
        insertionOrder.clear();
    }

    public int size() {
        return entries.size();
    }

    public int evictExpired() {
        Instant now = clock.instant();
        int removed = 0;
        for (var it = entries.entrySet().iterator(); it.hasNext(); ) {
            var e = it.next();
            if (e.getValue().isExpired(now)) {
                if (entries.remove(e.getKey(), e.getValue())) {
                    removed++;
                }
            }
        }
        return removed;
    }

    private void evictIfNeeded() {
        int limit = maxEntries;
        while (entries.size() > limit) {
            String oldest = insertionOrder.pollFirst();
            if (oldest == null) {
                break;
            }
            entries.remove(oldest);
        }
    }
}
