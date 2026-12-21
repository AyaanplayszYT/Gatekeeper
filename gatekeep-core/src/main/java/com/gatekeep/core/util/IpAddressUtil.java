package com.gatekeep.core.util;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Optional;

/**
 * Utility methods for validating, normalizing, classifying, and anonymizing IPv4 and IPv6 addresses.
 */
public final class IpAddressUtil {

    private IpAddressUtil() {
    }

    /**
     * Parses an IP address string without triggering DNS resolution.
     * Strips optional surrounding brackets (e.g. {@code [::1]}) and IPv6 zone IDs (e.g. {@code %eth0}).
     */
    public static Optional<InetAddress> parseIp(String rawIp) {
        if (rawIp == null || rawIp.isBlank()) {
            return Optional.empty();
        }
        String trimmed = rawIp.trim();
        if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length() > 2) {
            trimmed = trimmed.substring(1, trimmed.length() - 1);
        }
        int zoneIdx = trimmed.indexOf('%');
        if (zoneIdx > 0) {
            trimmed = trimmed.substring(0, zoneIdx);
        }
        // Validate numeric literal strictly via InetAddress.ofLiteral (Java 22+)
        try {
            return Optional.of(InetAddress.ofLiteral(trimmed));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /**
     * Returns the canonical normalized IP string (e.g. unwrapping IPv4-mapped IPv6 addresses like
     * {@code ::ffff:192.0.2.1} to {@code 192.0.2.1} and formatting IPv6 consistently).
     */
    public static Optional<String> normalize(String rawIp) {
        return parseIp(rawIp).map(InetAddress::getHostAddress);
    }

    /**
     * Normalizes an {@link InetAddress} into a canonical string without DNS lookups.
     */
    public static String normalize(InetAddress address) {
        if (address == null) {
            throw new IllegalArgumentException("address must not be null");
        }
        // If Inet6Address wraps an IPv4-mapped address, InetAddress.ofLiteral / getByAddress unwraps when constructed from bytes,
        // but getHostAddress() on Inet6Address may keep ::ffff: only if created that way. Ensure consistent unwrapping:
        byte[] bytes = address.getAddress();
        if (bytes.length == 16 && isIpv4MappedIpv6(bytes)) {
            byte[] v4 = new byte[4];
            System.arraycopy(bytes, 12, v4, 0, 4);
            try {
                return InetAddress.getByAddress(v4).getHostAddress();
            } catch (UnknownHostException ignored) {
                // unreachable for 4-byte array
            }
        }
        return address.getHostAddress();
    }

    /**
     * Returns {@code true} if the address is loopback, private (RFC1918), link-local,
     * carrier-grade NAT (100.64.0.0/10), unique local IPv6 (fc00::/7), multicast, or unspecified.
     */
    public static boolean isLocalOrPrivate(InetAddress address) {
        if (address == null) {
            return false;
        }
        if (address.isAnyLocalAddress()
                || address.isLoopbackAddress()
                || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()
                || address.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = address.getAddress();
        if (bytes.length == 4) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            // 100.64.0.0/10 (CGNAT / RFC 6598)
            if (b0 == 100 && (b1 >= 64 && b1 <= 127)) {
                return true;
            }
            // 127.0.0.0/8 (redundant with isLoopbackAddress, kept explicit)
            if (b0 == 127) {
                return true;
            }
            // 0.0.0.0/8
            return b0 == 0;
        }
        if (bytes.length == 16) {
            if (isIpv4MappedIpv6(bytes)) {
                byte[] v4 = new byte[4];
                System.arraycopy(bytes, 12, v4, 0, 4);
                try {
                    return isLocalOrPrivate(InetAddress.getByAddress(v4));
                } catch (UnknownHostException ignored) {
                    return false;
                }
            }
            int firstByte = bytes[0] & 0xFF;
            // fc00::/7 (Unique Local Addresses)
            return (firstByte & 0xFE) == 0xFC;
        }
        return false;
    }

    public static boolean isLocalOrPrivate(String rawIp) {
        return parseIp(rawIp).map(IpAddressUtil::isLocalOrPrivate).orElse(false);
    }

    /**
     * Anonymizes an IP address for privacy-conscious logging by masking the host portion
     * (/24 for IPv4, /48 for IPv6).
     */
    public static String anonymize(String rawIp) {
        Optional<InetAddress> parsed = parseIp(rawIp);
        if (parsed.isEmpty()) {
            return "invalid-ip";
        }
        InetAddress addr = parsed.get();
        if (addr instanceof Inet4Address) {
            byte[] b = addr.getAddress();
            return (b[0] & 0xFF) + "." + (b[1] & 0xFF) + "." + (b[2] & 0xFF) + ".0";
        }
        if (addr instanceof Inet6Address) {
            byte[] b = addr.getAddress();
            if (isIpv4MappedIpv6(b)) {
                return (b[12] & 0xFF) + "." + (b[13] & 0xFF) + "." + (b[14] & 0xFF) + ".0";
            }
            byte[] masked = new byte[16];
            System.arraycopy(b, 0, masked, 0, 6); // keep /48 prefix
            try {
                return InetAddress.getByAddress(masked).getHostAddress();
            } catch (UnknownHostException e) {
                return "::";
            }
        }
        return "unknown";
    }

    /**
     * Normalizes an ASN string into canonical {@code AS<number>} form (e.g. {@code "13335"} or {@code "as13335"} -> {@code "AS13335"}).
     */
    public static Optional<String> normalizeAsn(String rawAsn) {
        if (rawAsn == null || rawAsn.isBlank()) {
            return Optional.empty();
        }
        String trimmed = rawAsn.trim().toUpperCase();
        // Handle formats like "AS13335 Cloudflare, Inc." or "13335"
        int spaceIdx = trimmed.indexOf(' ');
        if (spaceIdx > 0) {
            trimmed = trimmed.substring(0, spaceIdx);
        }
        if (trimmed.startsWith("AS")) {
            trimmed = trimmed.substring(2);
        }
        if (trimmed.isEmpty()) {
            return Optional.empty();
        }
        for (int i = 0; i < trimmed.length(); i++) {
            if (!Character.isDigit(trimmed.charAt(i))) {
                return Optional.empty();
            }
        }
        try {
            long num = Long.parseLong(trimmed);
            if (num <= 0 || num > 4_294_967_295L) {
                return Optional.empty();
            }
            return Optional.of("AS" + num);
        } catch (NumberFormatException e) {
            return Optional.empty();
        }
    }

    private static boolean isIpv4MappedIpv6(byte[] bytes) {
        if (bytes.length != 16) {
            return false;
        }
        for (int i = 0; i < 10; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF;
    }
}
