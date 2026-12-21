package com.gatekeep.core.model;

import java.util.Objects;

/**
 * Final connection decision produced by the Gatekeep detection engine.
 */
public record CheckDecision(
        boolean allowed,
        CheckAction action,
        String reason,
        NetworkClassification classification,
        boolean fromCache,
        long latencyMs
) {
    public CheckDecision {
        Objects.requireNonNull(action, "action");
        Objects.requireNonNull(reason, "reason");
    }

    public String providerName() {
        return classification != null ? classification.provider() : "policy";
    }
}
