package com.gatekeep.core.provider;

import com.gatekeep.core.config.GatekeepConfig.ProviderSettings;
import com.gatekeep.core.model.ProviderResult;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class HttpProvidersTest {

    private HttpServer server;
    private HttpClient client;
    private String baseUrl;

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        client = HttpClient.newHttpClient();
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
    }

    @Test
    void proxyCheckParsesVpnAndHandlesRateLimit() {
        server.createContext("/v2/198.51.100.1", ex -> respond(ex, 200, """
                {
                  "status": "ok",
                  "198.51.100.1": {
                    "proxy": "yes",
                    "type": "VPN",
                    "asn": "AS9009",
                    "provider": "M247 Europe SRL",
                    "isocode": "NL",
                    "risk": 90
                  }
                }
                """));
        server.createContext("/v2/198.51.100.2", ex -> {
            ex.getResponseHeaders().add("Retry-After", "15");
            respond(ex, 429, "rate limited");
        });

        ProxyCheckProvider provider = new ProxyCheckProvider(
                new ProviderSettings(true, "test-key", 1, 60, baseUrl + "/v2"),
                2000, client, Clock.systemUTC());

        ProviderResult ok = provider.checkIp("198.51.100.1").join();
        assertInstanceOf(ProviderResult.Success.class, ok);
        var c = ((ProviderResult.Success) ok).classification();
        assertTrue(c.vpn());
        assertEquals("AS9009", c.asn());
        assertEquals("NL", c.countryCode());
        assertEquals(90, c.riskScore());

        ProviderResult rl = provider.checkIp("198.51.100.2").join();
        assertInstanceOf(ProviderResult.RateLimited.class, rl);
        assertTrue(provider.isOnCooldown());
    }

    @Test
    void ipApiParsesMobileCarrierCorrectly() {
        server.createContext("/json/198.51.100.5", ex -> respond(ex, 200, """
                {
                  "status": "success",
                  "countryCode": "US",
                  "isp": "T-Mobile USA",
                  "org": "T-Mobile Wireless",
                  "as": "AS21928 T-Mobile USA, Inc.",
                  "mobile": true,
                  "proxy": false,
                  "hosting": true
                }
                """));

        IpApiProvider provider = new IpApiProvider(
                new ProviderSettings(true, "", 2, 60, baseUrl + "/json"),
                2000, client, Clock.systemUTC());

        ProviderResult res = provider.checkIp("198.51.100.5").join();
        assertInstanceOf(ProviderResult.Success.class, res);
        var c = ((ProviderResult.Success) res).classification();
        assertTrue(c.mobile());
        assertTrue(c.datacenter());
        assertFalse(c.vpn());
        assertEquals("AS21928", c.asn());
    }

    @Test
    void ipHubHandlesMixedNetworkAndMissingKey() {
        IpHubProvider noKey = new IpHubProvider(
                new ProviderSettings(true, "", 3, 60, baseUrl + "/ip"),
                2000, client, Clock.systemUTC());
        assertFalse(noKey.isAvailable());

        server.createContext("/ip/203.0.113.8", ex -> respond(ex, 200, """
                {
                  "ip": "203.0.113.8",
                  "countryCode": "GB",
                  "asn": 24940,
                  "isp": "Hetzner / Mixed",
                  "block": 2
                }
                """));

        IpHubProvider withKey = new IpHubProvider(
                new ProviderSettings(true, "secret", 3, 60, baseUrl + "/ip"),
                2000, client, Clock.systemUTC());
        ProviderResult res = withKey.checkIp("203.0.113.8").join();
        assertInstanceOf(ProviderResult.Success.class, res);
        var c = ((ProviderResult.Success) res).classification();
        assertTrue(c.mixedNetwork());
        assertTrue(c.uncertain());
        assertEquals("AS24940", c.asn());
    }

    @Test
    void vpnApiIoParsesSecurityFlags() {
        server.createContext("/api/2606:4700:4700:0:0:0:0:1111", ex -> respond(ex, 200, """
                {
                  "security": { "vpn": false, "proxy": false, "tor": true, "relay": false },
                  "location": { "country_code": "US" },
                  "network": { "autonomous_system_number": "AS13335", "autonomous_system_organization": "Cloudflare" }
                }
                """));

        VpnApiIoProvider provider = new VpnApiIoProvider(
                new ProviderSettings(true, "api-key", 4, 60, baseUrl + "/api"),
                2000, client, Clock.systemUTC());
        ProviderResult res = provider.checkIp("2606:4700:4700:0:0:0:0:1111").join();
        assertInstanceOf(ProviderResult.Success.class, res);
        var c = ((ProviderResult.Success) res).classification();
        assertTrue(c.tor());
        assertFalse(c.vpn());
        assertEquals("AS13335", c.asn());
    }

    @Test
    void vpnDetectionParsesKeylessFlagsAndSendsKey() {
        AtomicReference<String> auth = new AtomicReference<>();
        server.createContext("/203.0.113.10", ex -> {
            auth.set(ex.getRequestHeaders().getFirst("Authorization"));
            respond(ex, 200, """
                    {
                      "ip": "203.0.113.10",
                      "is_vpn": true,
                      "is_relay": false,
                      "is_tor": false,
                      "location": { "country": "AT" },
                      "asn": { "asn": 9009, "name": "M247 Europe SRL" }
                    }
                    """);
        });

        VpnDetectionProvider keyless = new VpnDetectionProvider(
                new ProviderSettings(true, "", 5, 60, baseUrl), 2000, client, Clock.systemUTC());
        assertTrue(keyless.isAvailable());
        ProviderResult res = keyless.checkIp("203.0.113.10").join();
        assertInstanceOf(ProviderResult.Success.class, res);
        var c = ((ProviderResult.Success) res).classification();
        assertTrue(c.vpn());
        assertFalse(c.tor());
        assertEquals("AS9009", c.asn());
        assertEquals("AT", c.countryCode());
        assertNull(auth.get());

        VpnDetectionProvider keyed = new VpnDetectionProvider(
                new ProviderSettings(true, "free-key", 5, 60, baseUrl + "/"), 2000, client, Clock.systemUTC());
        assertInstanceOf(ProviderResult.Success.class, keyed.checkIp("203.0.113.10").join());
        assertEquals("Bearer free-key", auth.get());
    }

    @Test
    void vpnDetectionTreatsMissingVpnFlagAsUnknownAndReadsPaidFlags() {
        server.createContext("/203.0.113.20", ex -> respond(ex, 200, """
                { "ip": "203.0.113.20", "is_relay": false, "is_tor": false, "asn": { "asn": 20712 } }
                """));
        server.createContext("/203.0.113.30", ex -> respond(ex, 200, """
                { "ip": "203.0.113.30", "is_relay": false, "is_tor": true, "asn": { "asn": 60729 } }
                """));
        server.createContext("/203.0.113.40", ex -> respond(ex, 200, """
                { "ip": "203.0.113.40", "is_vpn": false, "is_tor": false, "is_resproxy": true, "is_hosting": true }
                """));
        server.createContext("/203.0.113.50", ex -> respond(ex, 401, """
                { "error": "invalid API key" }
                """));

        VpnDetectionProvider provider = new VpnDetectionProvider(
                new ProviderSettings(true, "", 5, 60, baseUrl), 2000, client, Clock.systemUTC());

        assertInstanceOf(ProviderResult.Unavailable.class, provider.checkIp("203.0.113.20").join());

        ProviderResult tor = provider.checkIp("203.0.113.30").join();
        assertInstanceOf(ProviderResult.Success.class, tor);
        assertTrue(((ProviderResult.Success) tor).classification().tor());

        ProviderResult paid = provider.checkIp("203.0.113.40").join();
        assertInstanceOf(ProviderResult.Success.class, paid);
        var c = ((ProviderResult.Success) paid).classification();
        assertTrue(c.proxy());
        assertTrue(c.datacenter());
        assertFalse(c.vpn());

        ProviderResult bad = provider.checkIp("203.0.113.50").join();
        assertInstanceOf(ProviderResult.Failure.class, bad);
        assertEquals("invalid API key", ((ProviderResult.Failure) bad).error());
    }

    @Test
    void torExitListRefreshesAndKeepsLastGoodOnError() {
        AtomicInteger code = new AtomicInteger(200);
        server.createContext("/tor", ex -> {
            if (code.get() == 200) {
                respond(ex, 200, "# comment\n198.51.100.77\n2001:db8::99\n");
            } else {
                respond(ex, 500, "error");
            }
        });

        TorExitListProvider tor = new TorExitListProvider(client, true, baseUrl + "/tor", 2000);
        assertEquals(2, tor.refreshAsync().join());
        assertTrue(tor.isTorExitNode("198.51.100.77"));
        assertTrue(tor.isTorExitNode("2001:db8:0:0:0:0:0:99"));
        assertFalse(tor.isTorExitNode("8.8.8.8"));

        code.set(500);
        assertEquals(2, tor.refreshAsync().join());
        assertTrue(tor.isTorExitNode("198.51.100.77"));
    }

    private static void respond(com.sun.net.httpserver.HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }
}
