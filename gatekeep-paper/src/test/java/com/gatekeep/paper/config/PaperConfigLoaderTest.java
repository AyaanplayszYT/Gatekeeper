package com.gatekeep.paper.config;

import com.gatekeep.core.config.GatekeepConfig;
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
        assertEquals(360, core.cacheDurationMinutes());
        assertTrue(core.persistCacheToSqlite());
        assertTrue(core.proxyCheck().enabled());
        assertTrue(core.ipApi().enabled());
        assertFalse(core.ipHub().enabled());
        assertTrue(core.allowMobileNetworks());
        assertTrue(core.ignoreUncertain());
        assertNotNull(loaded.messages().templateFor(CheckAction.BLOCK_VPN));
    }
}
