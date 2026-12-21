package com.gatekeep.core.model;

/**
 * Immutable snapshot of Gatekeep detection metrics.
 */
public record DetectionStatsSnapshot(
        long totalChecks,
        long allowedConnections,
        long blockedConnections,
        long blockedVpn,
        long blockedProxy,
        long blockedTor,
        long blockedDatacenter,
        long blockedFailClosed,
        long cacheHits,
        long cacheMisses,
        long apiErrors
) {
    public double blockRatePercent() {
        if (totalChecks == 0) {
            return 0.0;
        }
        return (blockedConnections * 100.0) / totalChecks;
    }

    public double cacheHitRatePercent() {
        long lookups = cacheHits + cacheMisses;
        if (lookups == 0) {
            return 0.0;
        }
        return (cacheHits * 100.0) / lookups;
    }
}
