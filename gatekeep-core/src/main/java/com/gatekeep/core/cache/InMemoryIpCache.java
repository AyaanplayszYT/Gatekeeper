package com.gatekeep.core.cache;

import com.gatekeep.core.model.NetworkClassification;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Thread-safe, bounded L1 in-memory LRU IP classification cache with configurable TTL.
 */
public final class InMemoryIpCache {

    private record CacheEntry(NetworkClassification classification, Instant expiresAt) {
        boolean isExpired(Instant now) {
            return !now.isBefore(expiresAt);
        }
    }

    private final ReentrantLock lock = new ReentrantLock();
    private final LinkedHashMap<String, CacheEntry> entries = new LinkedHashMap<>(128, 0.75f, true);
    private final Clock clock;
    private volatile int maxEntries;
    private volatile Duration ttl;

    public InMemoryIpCache(int maxEntries, Duration ttl, Clock clock) {
        this.maxEntries = Math.max(100, maxEntries);
        this.ttl = ttl;
        this.clock = clock;
    }

    public void reconfigure(int maxEntries, Duration ttl) {
        lock.lock();
        try {
            this.maxEntries = Math.max(100, maxEntries);
            this.ttl = ttl;
            evictIfNeededLocked();
        } finally {
            lock.unlock();
        }
    }

    public Optional<NetworkClassification> get(String normalizedIp) {
        if (normalizedIp == null || ttl.isZero() || ttl.isNegative()) {
            return Optional.empty();
        }
        lock.lock();
        try {
            CacheEntry entry = entries.get(normalizedIp);
            if (entry == null) {
                return Optional.empty();
            }
            if (entry.isExpired(clock.instant())) {
                entries.remove(normalizedIp);
                return Optional.empty();
            }
            return Optional.of(entry.classification());
        } finally {
            lock.unlock();
        }
    }

    public void put(NetworkClassification classification) {
        if (classification == null || ttl.isZero() || ttl.isNegative()) {
            return;
        }
        Instant expiresAt = clock.instant().plus(ttl);
        lock.lock();
        try {
            entries.put(classification.ip(), new CacheEntry(classification, expiresAt));
            evictIfNeededLocked();
        } finally {
            lock.unlock();
        }
    }

    public void invalidate(String normalizedIp) {
        if (normalizedIp == null) {
            return;
        }
        lock.lock();
        try {
            entries.remove(normalizedIp);
        } finally {
            lock.unlock();
        }
    }

    public void clear() {
        lock.lock();
        try {
            entries.clear();
        } finally {
            lock.unlock();
        }
    }

    public int size() {
        lock.lock();
        try {
            return entries.size();
        } finally {
            lock.unlock();
        }
    }

    public int evictExpired() {
        Instant now = clock.instant();
        int removed = 0;
        lock.lock();
        try {
            Iterator<Map.Entry<String, CacheEntry>> it = entries.entrySet().iterator();
            while (it.hasNext()) {
                if (it.next().getValue().isExpired(now)) {
                    it.remove();
                    removed++;
                }
            }
            return removed;
        } finally {
            lock.unlock();
        }
    }

    private void evictIfNeededLocked() {
        int limit = maxEntries;
        if (entries.size() <= limit) {
            return;
        }
        Iterator<Map.Entry<String, CacheEntry>> it = entries.entrySet().iterator();
        while (entries.size() > limit && it.hasNext()) {
            it.next();
            it.remove();
        }
    }
}
