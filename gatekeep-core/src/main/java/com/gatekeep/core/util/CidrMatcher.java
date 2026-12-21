package com.gatekeep.core.util;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable IPv4 and IPv6 CIDR matcher supporting prefix matching without DNS lookups.
 */
public final class CidrMatcher {

    private final byte[] networkBytes;
    private final int prefixLength;
    private final String canonicalCidr;

    private CidrMatcher(byte[] networkBytes, int prefixLength, String canonicalCidr) {
        this.networkBytes = networkBytes;
        this.prefixLength = prefixLength;
        this.canonicalCidr = canonicalCidr;
    }

    /**
     * Parses a CIDR string (e.g. {@code 192.0.2.0/24} or {@code 2001:db8::/32}).
     */
    public static Optional<CidrMatcher> parse(String cidr) {
        if (cidr == null || cidr.isBlank()) {
            return Optional.empty();
        }
        String trimmed = cidr.trim();
        int slashIdx = trimmed.indexOf('/');
        if (slashIdx <= 0 || slashIdx == trimmed.length() - 1) {
            return Optional.empty();
        }
        String ipPart = trimmed.substring(0, slashIdx);
        String prefixPart = trimmed.substring(slashIdx + 1);
        Optional<InetAddress> addrOpt = IpAddressUtil.parseIp(ipPart);
        if (addrOpt.isEmpty()) {
            return Optional.empty();
        }
        InetAddress addr = addrOpt.get();
        byte[] rawBytes = addr.getAddress();
        int maxPrefix = rawBytes.length * 8;
        int prefix;
        try {
            prefix = Integer.parseInt(prefixPart);
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
        if (prefix < 0 || prefix > maxPrefix) {
            return Optional.empty();
        }
        byte[] masked = applyMask(rawBytes, prefix);
        try {
            String normalizedNet = InetAddress.getByAddress(masked).getHostAddress();
            return Optional.of(new CidrMatcher(masked, prefix, normalizedNet + "/" + prefix));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    public boolean matches(String rawIp) {
        return IpAddressUtil.parseIp(rawIp).map(this::matches).orElse(false);
    }

    public boolean matches(InetAddress address) {
        if (address == null) {
            return false;
        }
        byte[] target = address.getAddress();
        if (target.length != networkBytes.length) {
            return false;
        }
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        for (int i = 0; i < fullBytes; i++) {
            if (target[i] != networkBytes[i]) {
                return false;
            }
        }
        if (remainingBits > 0) {
            int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            return (target[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
        }
        return true;
    }

    public String canonicalCidr() {
        return canonicalCidr;
    }

    private static byte[] applyMask(byte[] bytes, int prefixLength) {
        byte[] result = Arrays.copyOf(bytes, bytes.length);
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        if (fullBytes < result.length) {
            if (remainingBits > 0) {
                int mask = (0xFF << (8 - remainingBits)) & 0xFF;
                result[fullBytes] = (byte) (result[fullBytes] & mask);
                Arrays.fill(result, fullBytes + 1, result.length, (byte) 0);
            } else {
                Arrays.fill(result, fullBytes, result.length, (byte) 0);
            }
        }
        return result;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof CidrMatcher that)) return false;
        return prefixLength == that.prefixLength && Arrays.equals(networkBytes, that.networkBytes);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(prefixLength);
        result = 31 * result + Arrays.hashCode(networkBytes);
        return result;
    }

    @Override
    public String toString() {
        return canonicalCidr;
    }
}
