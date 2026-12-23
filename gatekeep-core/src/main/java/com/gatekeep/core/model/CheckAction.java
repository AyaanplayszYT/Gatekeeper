package com.gatekeep.core.model;

/**
 * Specific evaluation outcome explaining why a connection was allowed or blocked.
 */
public enum CheckAction {
    ALLOW_LOCAL(true, "Local or private network address"),
    ALLOW_WHITELIST_PLAYER(true, "Whitelisted player name"),
    ALLOW_WHITELIST_UUID(true, "Whitelisted player UUID"),
    ALLOW_WHITELIST_IP(true, "Whitelisted IP or CIDR range"),
    ALLOW_WHITELIST_ASN(true, "Trusted ASN override"),
    ALLOW_WHITELIST_ISP(true, "Trusted ISP override"),
    ALLOW_MOBILE_OVERRIDE(true, "Mobile carrier override"),
    ALLOW_CLEAN(true, "Clean residential or allowed network"),
    ALLOW_UNCERTAIN(true, "Uncertain classification allowed by policy"),
    ALLOW_FAIL_OPEN(true, "Allowed due to fail-open policy during provider outage"),

    BLOCK_VPN(false, "VPN connection detected"),
    BLOCK_PROXY(false, "Proxy connection detected"),
    BLOCK_TOR(false, "Tor exit node detected"),
    BLOCK_DATACENTER(false, "Datacenter or hosting-provider network detected"),
    BLOCK_ASN(false, "Blocked ASN policy match"),
    BLOCK_IP_BLOCKLIST(false, "Matched local blocked IP/CIDR list"),
    BLOCK_GEO(false, "Country restricted by GeoIP policy"),
    BLOCK_RISK_SCORE(false, "Risk score exceeded configured threshold"),
    BLOCK_MULTI_ACCOUNT(false, "Too many distinct accounts from this IP address"),
    BLOCK_BOT_SURGE(false, "Connection rejected during active bot surge"),
    BLOCK_FAIL_CLOSED(false, "Blocked due to fail-closed policy during provider outage");

    private final boolean allowed;
    private final String defaultDescription;

    CheckAction(boolean allowed, String defaultDescription) {
        this.allowed = allowed;
        this.defaultDescription = defaultDescription;
    }

    public boolean isAllowed() {
        return allowed;
    }

    public String defaultDescription() {
        return defaultDescription;
    }
}
