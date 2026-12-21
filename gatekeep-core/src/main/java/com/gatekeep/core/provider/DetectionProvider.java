package com.gatekeep.core.provider;

import com.gatekeep.core.model.ProviderResult;

import java.util.concurrent.CompletableFuture;

/**
 * Asynchronous IP intelligence provider.
 */
public interface DetectionProvider {

    /**
     * Unique provider name (e.g. {@code "proxycheck"}, {@code "ip-api"}).
     */
    String name();

    /**
     * Priority order (lower number = higher priority).
     */
    int priority();

    /**
     * Whether this provider is enabled and properly configured (e.g. has required API key).
     */
    boolean isAvailable();

    /**
     * Whether this provider is temporarily cooling down due to rate limits or outages.
     */
    boolean isOnCooldown();

    /**
     * Remaining cooldown seconds, or {@code 0} if healthy.
     */
    long cooldownRemainingSeconds();

    /**
     * Resets any active cooldown (e.g. on configuration reload).
     */
    void resetCooldown();

    /**
     * Asynchronously classifies the given normalized IPv4 or IPv6 address.
     */
    CompletableFuture<ProviderResult> checkIp(String normalizedIp);
}
