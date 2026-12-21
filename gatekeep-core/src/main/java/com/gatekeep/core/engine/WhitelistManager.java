package com.gatekeep.core.engine;

import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.model.WhitelistEntry;
import com.gatekeep.core.model.WhitelistEntry.EntryType;
import com.gatekeep.core.storage.GatekeepStorage;
import com.gatekeep.core.util.CidrMatcher;
import com.gatekeep.core.util.IpAddressUtil;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Thread-safe manager combining static configuration whitelists and persistent SQLite whitelist entries.
 * Supports player usernames (for both online and offline mode), UUIDs, exact IPv4/IPv6 addresses,
 * IPv4/IPv6 CIDR blocks, and ASNs.
 */
public final class WhitelistManager {

    private record Snapshot(
            Set<String> playersLower,
            Set<UUID> uuids,
            Set<String> ips,
            List<CidrMatcher> cidrs,
            Set<String> asns
    ) {
        static final Snapshot EMPTY = new Snapshot(Set.of(), Set.of(), Set.of(), List.of(), Set.of());
    }

    private final GatekeepStorage storage;
    private volatile GatekeepConfig config;
    private final AtomicReference<Snapshot> snapshot = new AtomicReference<>(Snapshot.EMPTY);

    public WhitelistManager(GatekeepStorage storage, GatekeepConfig config) {
        this.storage = storage;
        this.config = config;
        reload(config);
    }

    public void reload(GatekeepConfig newConfig) {
        this.config = newConfig;
        Set<String> players = new HashSet<>();
        Set<UUID> uuids = new HashSet<>();
        Set<String> ips = new HashSet<>();
        List<CidrMatcher> cidrs = new ArrayList<>();
        Set<String> asns = new HashSet<>();

        for (String p : newConfig.whitelistedPlayers()) {
            if (p != null && !p.isBlank()) {
                players.add(p.trim().toLowerCase(Locale.ROOT));
            }
        }
        for (String u : newConfig.whitelistedUuids()) {
            parseUuid(u).ifPresent(uuids::add);
        }
        for (String ipOrCidr : newConfig.whitelistedIps()) {
            if (ipOrCidr == null || ipOrCidr.isBlank()) continue;
            if (ipOrCidr.contains("/")) {
                CidrMatcher.parse(ipOrCidr).ifPresent(cidrs::add);
            } else {
                IpAddressUtil.normalize(ipOrCidr).ifPresent(ips::add);
            }
        }
        for (String asn : newConfig.trustedAsns()) {
            IpAddressUtil.normalizeAsn(asn).ifPresent(asns::add);
        }

        for (WhitelistEntry entry : storage.getAllWhitelistEntries()) {
            switch (entry.entryType()) {
                case PLAYER_NAME -> players.add(entry.value().toLowerCase(Locale.ROOT));
                case UUID -> parseUuid(entry.value()).ifPresent(uuids::add);
                case IP -> IpAddressUtil.normalize(entry.value()).ifPresent(ips::add);
                case CIDR -> CidrMatcher.parse(entry.value()).ifPresent(cidrs::add);
                case ASN -> IpAddressUtil.normalizeAsn(entry.value()).ifPresent(asns::add);
            }
        }

        snapshot.set(new Snapshot(
                Set.copyOf(players),
                Set.copyOf(uuids),
                Set.copyOf(ips),
                List.copyOf(cidrs),
                Set.copyOf(asns)
        ));
    }

    public boolean isPlayerWhitelisted(String playerName) {
        if (playerName == null || playerName.isBlank()) {
            return false;
        }
        return snapshot.get().playersLower().contains(playerName.trim().toLowerCase(Locale.ROOT));
    }

    public boolean isUuidWhitelisted(UUID uuid) {
        if (uuid == null) {
            return false;
        }
        return snapshot.get().uuids().contains(uuid);
    }

    public boolean isIpWhitelisted(String normalizedIp) {
        if (normalizedIp == null) {
            return false;
        }
        Snapshot s = snapshot.get();
        if (s.ips().contains(normalizedIp)) {
            return true;
        }
        for (CidrMatcher cidr : s.cidrs()) {
            if (cidr.matches(normalizedIp)) {
                return true;
            }
        }
        return false;
    }

    public boolean isAsnWhitelisted(String asn) {
        if (asn == null || asn.isBlank()) {
            return false;
        }
        return IpAddressUtil.normalizeAsn(asn)
                .map(norm -> snapshot.get().asns().contains(norm))
                .orElse(false);
    }

    /**
     * Parses a user-supplied target (username, UUID, IP, CIDR, or AS-number) and adds it to SQLite.
     */
    public WhitelistEntry addTarget(String rawTarget, String addedBy, String reason) {
        WhitelistEntry parsed = parseTarget(rawTarget, addedBy, reason);
        storage.addWhitelistEntry(parsed);
        reload(config);
        return parsed;
    }

    /**
     * Removes a target from SQLite whitelist. Returns {@code true} if removed from persistent storage.
     */
    public Optional<WhitelistEntry> removeTarget(String rawTarget) {
        WhitelistEntry parsed = parseTarget(rawTarget, "SYSTEM", "");
        boolean removed = storage.removeWhitelistEntry(parsed.entryType(), parsed.value());
        reload(config);
        return removed ? Optional.of(parsed) : Optional.empty();
    }

    public List<WhitelistEntry> listPersistentEntries() {
        return storage.getAllWhitelistEntries();
    }

    public static WhitelistEntry parseTarget(String rawTarget, String addedBy, String reason) {
        if (rawTarget == null || rawTarget.isBlank()) {
            throw new IllegalArgumentException("Whitelist target must not be blank");
        }
        String trimmed = rawTarget.trim();

        Optional<UUID> uuidOpt = parseUuid(trimmed);
        if (uuidOpt.isPresent()) {
            return new WhitelistEntry(EntryType.UUID, uuidOpt.get().toString(), addedBy, reason, Instant.now());
        }
        if (trimmed.contains("/")) {
            Optional<CidrMatcher> cidrOpt = CidrMatcher.parse(trimmed);
            if (cidrOpt.isPresent()) {
                return new WhitelistEntry(EntryType.CIDR, cidrOpt.get().canonicalCidr(), addedBy, reason, Instant.now());
            }
        }
        Optional<String> ipOpt = IpAddressUtil.normalize(trimmed);
        if (ipOpt.isPresent()) {
            return new WhitelistEntry(EntryType.IP, ipOpt.get(), addedBy, reason, Instant.now());
        }
        if (trimmed.toUpperCase(Locale.ROOT).startsWith("AS") && trimmed.length() > 2) {
            Optional<String> asnOpt = IpAddressUtil.normalizeAsn(trimmed);
            if (asnOpt.isPresent()) {
                return new WhitelistEntry(EntryType.ASN, asnOpt.get(), addedBy, reason, Instant.now());
            }
        }
        return new WhitelistEntry(EntryType.PLAYER_NAME, trimmed, addedBy, reason, Instant.now());
    }

    private static Optional<UUID> parseUuid(String raw) {
        if (raw == null || raw.isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.of(UUID.fromString(raw.trim()));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
