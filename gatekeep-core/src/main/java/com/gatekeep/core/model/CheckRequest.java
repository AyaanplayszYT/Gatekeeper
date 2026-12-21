package com.gatekeep.core.model;

import java.util.Objects;
import java.util.UUID;

/**
 * Represents an incoming player connection or administrative lookup request.
 */
public record CheckRequest(
        String playerName,
        UUID playerUuid,
        String ipAddress
) {
    public CheckRequest {
        Objects.requireNonNull(ipAddress, "ipAddress");
    }

    public static CheckRequest forIpOnly(String ipAddress) {
        return new CheckRequest(null, null, ipAddress);
    }
}
