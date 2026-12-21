package com.gatekeep.core.model;

import java.time.Instant;
import java.util.Objects;

/**
 * Represents a persistent whitelist entry stored in SQLite.
 */
public record WhitelistEntry(
        EntryType entryType,
        String value,
        String addedBy,
        String reason,
        Instant createdAt
) {
    public WhitelistEntry {
        Objects.requireNonNull(entryType, "entryType");
        Objects.requireNonNull(value, "value");
        Objects.requireNonNull(createdAt, "createdAt");
    }

    public enum EntryType {
        PLAYER_NAME,
        UUID,
        IP,
        CIDR,
        ASN
    }
}
