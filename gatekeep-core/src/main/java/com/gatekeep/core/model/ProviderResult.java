package com.gatekeep.core.model;

import java.util.Objects;

/**
 * Result returned by an individual {@link com.gatekeep.core.provider.DetectionProvider}.
 */
public sealed interface ProviderResult permits
        ProviderResult.Success,
        ProviderResult.RateLimited,
        ProviderResult.Unavailable,
        ProviderResult.Failure {

    String providerName();

    record Success(String providerName, NetworkClassification classification) implements ProviderResult {
        public Success {
            Objects.requireNonNull(providerName, "providerName");
            Objects.requireNonNull(classification, "classification");
        }
    }

    record RateLimited(String providerName, String message, long retryAfterSeconds) implements ProviderResult {
        public RateLimited {
            Objects.requireNonNull(providerName, "providerName");
        }
    }

    record Unavailable(String providerName, String reason) implements ProviderResult {
        public Unavailable {
            Objects.requireNonNull(providerName, "providerName");
        }
    }

    record Failure(String providerName, String error) implements ProviderResult {
        public Failure {
            Objects.requireNonNull(providerName, "providerName");
        }
    }
}
