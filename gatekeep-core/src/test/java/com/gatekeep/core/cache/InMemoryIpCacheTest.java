package com.gatekeep.core.cache;

import com.gatekeep.core.model.NetworkClassification;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class InMemoryIpCacheTest {

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> now;

        MutableClock(Instant initial) {
            this.now = new AtomicReference<>(initial);
        }

        void advance(Duration d) {
            now.updateAndGet(t -> t.plus(d));
        }

        @Override
        public ZoneId getZone() { return ZoneId.of("UTC"); }
        @Override
        public Clock withZone(ZoneId zone) { return this; }
        @Override
        public Instant instant() { return now.get(); }
    }

    @Test
    void cachesAndExpiresEntriesByTtl() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-01T00:00:00Z"));
        InMemoryIpCache cache = new InMemoryIpCache(100, Duration.ofMinutes(10), clock);

        NetworkClassification entry = NetworkClassification.builder("198.51.100.10", "proxycheck")
                .vpn(true)
                .classifiedAt(clock.instant())
                .build();
        cache.put(entry);

        assertTrue(cache.get("198.51.100.10").isPresent());
        clock.advance(Duration.ofMinutes(9));
        assertTrue(cache.get("198.51.100.10").isPresent());

        clock.advance(Duration.ofMinutes(2));
        assertTrue(cache.get("198.51.100.10").isEmpty());
    }

    @Test
    void evictsOldestWhenCapacityExceeded() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-01T00:00:00Z"));
        InMemoryIpCache cache = new InMemoryIpCache(100, Duration.ofMinutes(60), clock);

        for (int i = 1; i <= 105; i++) {
            cache.put(NetworkClassification.builder("198.51.100." + i, "test").build());
        }
        assertEquals(100, cache.size());
        assertTrue(cache.get("198.51.100.1").isEmpty());
        assertTrue(cache.get("198.51.100.105").isPresent());
    }
}
