package com.gatekeep.core.engine;

import com.gatekeep.core.util.CidrMatcher;
import com.gatekeep.core.util.IpAddressUtil;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Thread-safe local IPv4/IPv6 and CIDR blocklist matcher checked before external API calls.
 */
public final class IpBlocklistManager {

    private record Snapshot(Set<String> exactIps, List<CidrMatcher> cidrs) {
        static final Snapshot EMPTY = new Snapshot(Set.of(), List.of());
    }

    private final AtomicReference<Snapshot> snapshot = new AtomicReference<>(Snapshot.EMPTY);

    public IpBlocklistManager(Set<String> blockedIpsAndCidrs) {
        reload(blockedIpsAndCidrs);
    }

    public void reload(Set<String> blockedIpsAndCidrs) {
        if (blockedIpsAndCidrs == null || blockedIpsAndCidrs.isEmpty()) {
            snapshot.set(Snapshot.EMPTY);
            return;
        }
        Set<String> ips = new HashSet<>();
        List<CidrMatcher> cidrs = new ArrayList<>();
        for (String entry : blockedIpsAndCidrs) {
            if (entry == null || entry.isBlank()) {
                continue;
            }
            if (entry.contains("/")) {
                CidrMatcher.parse(entry).ifPresent(cidrs::add);
            } else {
                IpAddressUtil.normalize(entry).ifPresent(ips::add);
            }
        }
        snapshot.set(new Snapshot(Set.copyOf(ips), List.copyOf(cidrs)));
    }

    public boolean isBlocked(String normalizedIp) {
        if (normalizedIp == null) {
            return false;
        }
        Snapshot s = snapshot.get();
        if (s.exactIps().contains(normalizedIp)) {
            return true;
        }
        for (CidrMatcher cidr : s.cidrs()) {
            if (cidr.matches(normalizedIp)) {
                return true;
            }
        }
        return false;
    }

    public int entryCount() {
        Snapshot s = snapshot.get();
        return s.exactIps().size() + s.cidrs().size();
    }
}
