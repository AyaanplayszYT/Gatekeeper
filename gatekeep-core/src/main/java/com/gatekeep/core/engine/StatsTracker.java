package com.gatekeep.core.engine;

import com.gatekeep.core.model.CheckAction;
import com.gatekeep.core.model.DetectionStatsSnapshot;
import com.gatekeep.core.storage.GatekeepStorage;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Lock-free atomic detection statistics tracker backed by persistent SQLite storage.
 */
public final class StatsTracker {

    private final AtomicLong totalChecks = new AtomicLong();
    private final AtomicLong allowedConnections = new AtomicLong();
    private final AtomicLong blockedConnections = new AtomicLong();
    private final AtomicLong blockedVpn = new AtomicLong();
    private final AtomicLong blockedProxy = new AtomicLong();
    private final AtomicLong blockedTor = new AtomicLong();
    private final AtomicLong blockedDatacenter = new AtomicLong();
    private final AtomicLong blockedFailClosed = new AtomicLong();
    private final AtomicLong cacheHits = new AtomicLong();
    private final AtomicLong cacheMisses = new AtomicLong();
    private final AtomicLong apiErrors = new AtomicLong();

    public void loadFrom(GatekeepStorage storage) {
        DetectionStatsSnapshot s = storage.loadStats();
        totalChecks.set(s.totalChecks());
        allowedConnections.set(s.allowedConnections());
        blockedConnections.set(s.blockedConnections());
        blockedVpn.set(s.blockedVpn());
        blockedProxy.set(s.blockedProxy());
        blockedTor.set(s.blockedTor());
        blockedDatacenter.set(s.blockedDatacenter());
        blockedFailClosed.set(s.blockedFailClosed());
        cacheHits.set(s.cacheHits());
        cacheMisses.set(s.cacheMisses());
        apiErrors.set(s.apiErrors());
    }

    public void recordDecision(CheckAction action, boolean countCacheHit, boolean countCacheMiss) {
        totalChecks.incrementAndGet();
        if (action.isAllowed()) {
            allowedConnections.incrementAndGet();
        } else {
            blockedConnections.incrementAndGet();
            switch (action) {
                case BLOCK_VPN -> blockedVpn.incrementAndGet();
                case BLOCK_PROXY -> blockedProxy.incrementAndGet();
                case BLOCK_TOR -> blockedTor.incrementAndGet();
                case BLOCK_DATACENTER -> blockedDatacenter.incrementAndGet();
                case BLOCK_FAIL_CLOSED -> blockedFailClosed.incrementAndGet();
                default -> { }
            }
        }
        if (countCacheHit) {
            cacheHits.incrementAndGet();
        }
        if (countCacheMiss) {
            cacheMisses.incrementAndGet();
        }
    }

    public void recordApiError() {
        apiErrors.incrementAndGet();
    }

    public DetectionStatsSnapshot snapshot() {
        return new DetectionStatsSnapshot(
                totalChecks.get(),
                allowedConnections.get(),
                blockedConnections.get(),
                blockedVpn.get(),
                blockedProxy.get(),
                blockedTor.get(),
                blockedDatacenter.get(),
                blockedFailClosed.get(),
                cacheHits.get(),
                cacheMisses.get(),
                apiErrors.get()
        );
    }

    public void flushTo(GatekeepStorage storage) {
        storage.saveStats(snapshot());
    }
}
