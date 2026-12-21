package com.gatekeep.core.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class IpAddressUtilAndCidrTest {

    @Test
    void normalizesIpv4AndIpv6() {
        assertEquals("192.0.2.1", IpAddressUtil.normalize(" 192.0.2.1 ").orElseThrow());
        assertEquals("192.0.2.1", IpAddressUtil.normalize("[192.0.2.1]").orElseThrow());
        assertEquals("2001:db8:0:0:0:0:0:1", IpAddressUtil.normalize("[2001:0db8::1]").orElseThrow());
        assertEquals("fe80:0:0:0:0:0:0:1", IpAddressUtil.normalize("fe80::1%eth0").orElseThrow());
        assertTrue(IpAddressUtil.normalize("not.an.ip").isEmpty());
        assertTrue(IpAddressUtil.normalize("").isEmpty());
    }

    @Test
    void detectsLocalAndPrivateAddresses() {
        assertTrue(IpAddressUtil.isLocalOrPrivate("127.0.0.1"));
        assertTrue(IpAddressUtil.isLocalOrPrivate("::1"));
        assertTrue(IpAddressUtil.isLocalOrPrivate("10.0.0.5"));
        assertTrue(IpAddressUtil.isLocalOrPrivate("172.16.4.2"));
        assertTrue(IpAddressUtil.isLocalOrPrivate("192.168.1.50"));
        assertTrue(IpAddressUtil.isLocalOrPrivate("100.64.12.8"));
        assertTrue(IpAddressUtil.isLocalOrPrivate("169.254.1.1"));
        assertTrue(IpAddressUtil.isLocalOrPrivate("fd12:3456:789a::1"));

        assertFalse(IpAddressUtil.isLocalOrPrivate("8.8.8.8"));
        assertFalse(IpAddressUtil.isLocalOrPrivate("198.51.100.42"));
        assertFalse(IpAddressUtil.isLocalOrPrivate("2606:4700:4700::1111"));
    }

    @Test
    void anonymizesIpv4AndIpv6() {
        assertEquals("198.51.100.0", IpAddressUtil.anonymize("198.51.100.42"));
        assertEquals("2001:db8:1234:0:0:0:0:0", IpAddressUtil.anonymize("2001:db8:1234:5678::99"));
    }

    @Test
    void matchesIpv4AndIpv6Cidrs() {
        CidrMatcher v4 = CidrMatcher.parse("198.51.100.0/24").orElseThrow();
        assertTrue(v4.matches("198.51.100.1"));
        assertTrue(v4.matches("198.51.100.254"));
        assertFalse(v4.matches("198.51.101.1"));
        assertFalse(v4.matches("2001:db8::1"));

        CidrMatcher v6 = CidrMatcher.parse("2001:db8:abcd::/48").orElseThrow();
        assertTrue(v6.matches("2001:db8:abcd:0001::55"));
        assertFalse(v6.matches("2001:db8:abce::1"));

        assertTrue(CidrMatcher.parse("192.0.2.1/33").isEmpty());
        assertTrue(CidrMatcher.parse("invalid/24").isEmpty());
    }

    @Test
    void normalizesAsns() {
        assertEquals("AS13335", IpAddressUtil.normalizeAsn("13335").orElseThrow());
        assertEquals("AS13335", IpAddressUtil.normalizeAsn("as13335").orElseThrow());
        assertEquals("AS15169", IpAddressUtil.normalizeAsn("AS15169 Google LLC").orElseThrow());
        assertTrue(IpAddressUtil.normalizeAsn("AS0").isEmpty());
        assertTrue(IpAddressUtil.normalizeAsn("invalid").isEmpty());
    }
}
