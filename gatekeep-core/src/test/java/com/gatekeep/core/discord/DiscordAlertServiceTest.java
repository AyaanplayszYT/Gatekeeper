package com.gatekeep.core.discord;

import com.gatekeep.core.discord.DiscordAlertConfig.DeliveryMode;
import com.gatekeep.core.model.CheckAction;
import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.NetworkClassification;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class DiscordAlertServiceTest {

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
    void provisionsPrivateChannelUnderCategoryAndSendsEmbed() throws Exception {
        AtomicReference<String> createdPayload = new AtomicReference<>();
        AtomicReference<String> sentMessagePayload = new AtomicReference<>();
        AtomicReference<String> authHeader = new AtomicReference<>();

        server.createContext("/channels/999000", ex -> respond(ex, 200, """
                { "id": "999000", "type": 4, "guild_id": "111222" }
                """));
        server.createContext("/guilds/111222/channels", ex -> {
            if ("GET".equalsIgnoreCase(ex.getRequestMethod())) {
                respond(ex, 200, "[]");
                return;
            }
            createdPayload.set(readBody(ex));
            respond(ex, 201, """
                    { "id": "777888", "name": "gatekeep-alerts", "type": 0, "parent_id": "999000" }
                    """);
        });
        server.createContext("/users/@me", ex -> respond(ex, 200, """
                { "id": "555666", "username": "CrossChatBot" }
                """));
        server.createContext("/channels/777888/messages", ex -> {
            authHeader.set(ex.getRequestHeaders().getFirst("Authorization"));
            sentMessagePayload.set(readBody(ex));
            respond(ex, 200, """
                    { "id": "12345" }
                    """);
        });

        CopyOnWriteArrayList<String> persisted = new CopyOnWriteArrayList<>();
        try (DiscordAlertService service = new DiscordAlertService(client, persisted::add)) {
            DiscordAlertConfig cfg = new DiscordAlertConfig(
                    true, DeliveryMode.BOT_TOKEN, "", "secret-bot-token",
                    "", "999000", "gatekeep-alerts", true, List.of("333444"),
                    baseUrl, 0, "TestSMP");

            String resolved = service.configureAndInitialize(cfg).join();
            assertEquals("777888", resolved);
            assertEquals(List.of("777888"), persisted);

            JsonObject createJson = JsonParser.parseString(createdPayload.get()).getAsJsonObject();
            assertEquals("999000", createJson.get("parent_id").getAsString());
            JsonArray overwrites = createJson.getAsJsonArray("permission_overwrites");
            assertEquals(3, overwrites.size()); // @everyone deny, bot allow, role 333444 allow
            assertEquals("111222", overwrites.get(0).getAsJsonObject().get("id").getAsString());
            assertEquals("1024", overwrites.get(0).getAsJsonObject().get("deny").getAsString());

            NetworkClassification c = NetworkClassification.builder("198.51.100.1", "proxycheck")
                    .vpn(true).asn("AS9009").isp("M247").countryCode("NL").build();
            CheckDecision decision = new CheckDecision(false, CheckAction.BLOCK_VPN, "VPN detected", c, false, 15);
            assertTrue(service.enqueueBlockedAlert("BadBot", "198.51.100.1", decision));

            // Wait briefly for worker thread to post HTTP request
            for (int i = 0; i < 40 && sentMessagePayload.get() == null; i++) {
                Thread.sleep(25);
            }
            assertEquals("Bot secret-bot-token", authHeader.get());
            assertNotNull(sentMessagePayload.get());
            assertTrue(sentMessagePayload.get().contains("BadBot"));
            assertTrue(sentMessagePayload.get().contains("BLOCK_VPN"));
        }
    }

    @Test
    void reusesExistingPrivateChannelUnderCategory() {
        server.createContext("/channels/999000", ex -> respond(ex, 200, """
                { "id": "999000", "type": 4, "guild_id": "111222" }
                """));
        server.createContext("/guilds/111222/channels", ex -> {
            if ("POST".equalsIgnoreCase(ex.getRequestMethod())) {
                fail("Should not create duplicate channel when one already exists");
            }
            respond(ex, 200, """
                    [
                      { "id": "444555", "name": "gatekeep-alerts", "type": 0, "parent_id": "999000" }
                    ]
                    """);
        });

        try (DiscordAlertService service = new DiscordAlertService(client, null)) {
            DiscordAlertConfig cfg = new DiscordAlertConfig(
                    true, DeliveryMode.BOT_TOKEN, "", "secret-bot-token",
                    "", "999000", "gatekeep-alerts", true, List.of(),
                    baseUrl, 0, "TestSMP");
            assertEquals("444555", service.configureAndInitialize(cfg).join());
        }
    }

    @Test
    void deliversViaWebhookMode() throws Exception {
        AtomicReference<String> webhookBody = new AtomicReference<>();
        server.createContext("/webhook/abc", ex -> {
            webhookBody.set(readBody(ex));
            respond(ex, 204, "");
        });

        try (DiscordAlertService service = new DiscordAlertService(client, null)) {
            DiscordAlertConfig cfg = new DiscordAlertConfig(
                    true, DeliveryMode.WEBHOOK, baseUrl + "/webhook/abc", "",
                    "", "", "gatekeep-alerts", true, List.of(),
                    baseUrl, 0, "TestSMP");
            service.configureAndInitialize(cfg).join();

            CheckDecision decision = new CheckDecision(false, CheckAction.BLOCK_TOR, "Tor exit node", null, false, 1);
            service.enqueueBlockedAlert("TorUser", "198.51.100.77", decision);

            for (int i = 0; i < 40 && webhookBody.get() == null; i++) {
                Thread.sleep(25);
            }
            assertNotNull(webhookBody.get());
            assertTrue(webhookBody.get().contains("TorUser"));
        }
    }

    @Test
    void testAlertReturnsDetailedDiagnosticsAndStripsBotPrefix() {
        AtomicReference<String> auth = new AtomicReference<>();
        server.createContext("/channels/12345/messages", ex -> {
            auth.set(ex.getRequestHeaders().getFirst("Authorization"));
            respond(ex, 200, "{ \"id\": \"99\" }");
        });
        server.createContext("/channels/54321/messages", ex ->
                respond(ex, 403, "{ \"message\": \"Missing Access\", \"code\": 50001 }"));

        try (DiscordAlertService service = new DiscordAlertService(client, null)) {
            DiscordAlertConfig okCfg = new DiscordAlertConfig(
                    true, DeliveryMode.BOT_TOKEN, "", "Bot my-raw-token",
                    "12345", "", "gatekeep-alerts", true, List.of(),
                    baseUrl, 0, "TestSMP");
            service.configureAndInitialize(okCfg).join();

            DiscordAlertService.TestResult ok = service.sendTestAlertAsync().join();
            assertTrue(ok.success());
            assertEquals("Bot my-raw-token", auth.get());

            DiscordAlertConfig forbiddenCfg = new DiscordAlertConfig(
                    true, DeliveryMode.BOT_TOKEN, "", "my-raw-token",
                    "54321", "", "gatekeep-alerts", true, List.of(),
                    baseUrl, 0, "TestSMP");
            service.configureAndInitialize(forbiddenCfg).join();

            DiscordAlertService.TestResult fail = service.sendTestAlertAsync().join();
            assertFalse(fail.success());
            assertTrue(fail.message().contains("HTTP 403"));
            assertTrue(fail.message().contains("Missing Access"));
        }
    }

    private static String readBody(HttpExchange exchange) throws IOException {
        return new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        } else {
            exchange.close();
        }
    }
}
