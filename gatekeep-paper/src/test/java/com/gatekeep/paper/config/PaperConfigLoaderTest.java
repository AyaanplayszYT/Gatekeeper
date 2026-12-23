package com.gatekeep.paper.config;

import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.discord.DiscordAlertConfig;
import com.gatekeep.core.model.CheckAction;
import org.bukkit.configuration.file.YamlConfiguration;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class PaperConfigLoaderTest {

    @Test
    void loadsDefaultConfigYmlCleanly() {
        InputStream stream = getClass().getClassLoader().getResourceAsStream("config.yml");
        assertNotNull(stream, "config.yml resource must exist");

        YamlConfiguration yaml = YamlConfiguration.loadConfiguration(
                new InputStreamReader(stream, StandardCharsets.UTF_8));
        PaperConfigLoader.LoadedConfig loaded = PaperConfigLoader.load(yaml);
        GatekeepConfig core = loaded.coreConfig();

        assertTrue(loaded.startupBanner());
        assertTrue(core.enabled());
        assertTrue(core.detectVpn());
        assertTrue(core.detectProxy());
        assertTrue(core.detectTor());
        assertFalse(core.detectDatacenter());
        assertEquals(GatekeepConfig.Strictness.BALANCED, core.strictness());
        assertEquals(GatekeepConfig.FailMode.FAIL_OPEN, core.failMode());
        assertEquals(GatekeepConfig.DetectionStrategy.FIRST_AVAILABLE, core.strategy());
        assertEquals(3000, core.connectionTimeoutMs());
        assertEquals(-1, core.maxRiskScore());
        assertEquals(GatekeepConfig.GeoMode.DISABLED, core.geoMode());
        assertEquals(360, core.cacheDurationMinutes());
        assertTrue(core.persistCacheToSqlite());
        assertTrue(core.proxyCheck().enabled());
        assertTrue(core.ipApi().enabled());
        assertFalse(core.ipHub().enabled());
        assertTrue(core.allowMobileNetworks());
        assertTrue(core.ignoreUncertain());
        assertFalse(loaded.discordConfig().enabled());
        assertNotNull(loaded.messages().templateFor(CheckAction.BLOCK_VPN));
        assertNotNull(loaded.messages().templateFor(CheckAction.BLOCK_GEO));
        assertNotNull(loaded.messages().templateFor(CheckAction.BLOCK_MULTI_ACCOUNT));
    }

    @Test
    void secretsYmlOverridesConfigCredentials() {
        InputStream cfgStream = getClass().getClassLoader().getResourceAsStream("config.yml");
        assertNotNull(cfgStream);
        YamlConfiguration cfg = YamlConfiguration.loadConfiguration(
                new InputStreamReader(cfgStream, StandardCharsets.UTF_8));
        cfg.set("discord.enabled", true);

        YamlConfiguration secrets = new YamlConfiguration();
        secrets.set("providers.iphub-api-key", "secret-iphub-key");
        secrets.set("discord.bot-token", "shared-bot-token");
        secrets.set("discord.category-id", "1234567890");
        secrets.set("discord.allowed-role-ids", java.util.List.of("987654321"));

        PaperConfigLoader.LoadedConfig loaded = PaperConfigLoader.load(cfg, secrets);
        assertEquals("secret-iphub-key", loaded.coreConfig().ipHub().apiKey());

        DiscordAlertConfig discord = loaded.discordConfig();
        assertTrue(discord.enabled());
        assertEquals("shared-bot-token", discord.botToken());
        assertEquals("1234567890", discord.categoryId());
        assertEquals(java.util.List.of("987654321"), discord.allowedRoleIds());
    }
}
