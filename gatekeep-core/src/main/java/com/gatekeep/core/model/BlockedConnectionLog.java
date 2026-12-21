package com.gatekeep.core.model;

import java.time.Instant;
import java.util.Objects;

/**
 * Audit log entry for connection checks persisted to SQLite.
 */
public record BlockedConnectionLog(
        long id,
        String playerName,
        String playerUuid,
        String ipAddress,
        CheckAction action,
        boolean allowed,
        String reason,
        String provider,
        String classificationSummary,
        Instant createdAt
) {
    public BlockedConnectionLog {
        Objects.requireNonNull(ipAddress, "ipAddress");
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(reason, "reason");
        Objects.requireNonNull(createdAt, "createdAt");
    }
}
