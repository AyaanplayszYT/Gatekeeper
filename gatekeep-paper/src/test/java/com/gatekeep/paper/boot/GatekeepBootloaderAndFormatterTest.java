package com.gatekeep.paper.boot;

import com.gatekeep.core.model.CheckAction;
import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.paper.util.LegacyTextFormatter;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class GatekeepBootloaderAndFormatterTest {

    @Test
    void loadsGatekeeperBannerResource() {
        List<String> lines = GatekeepBootloader.loadBannerLines(getClass().getClassLoader());
        assertFalse(lines.isEmpty());
        assertTrue(lines.size() >= 10, "Expected full GATEKEEPER ASCII art lines");
        assertTrue(lines.getFirst().contains("________"), "Expected ASCII art header from gatekeeper.txt");
    }

    @Test
    void convertsMiniMessageAndPlaceholdersToLegacySectionString() {
        NetworkClassification classification = NetworkClassification.builder("198.51.100.10", "proxycheck")
                .vpn(true)
                .asn("AS9009")
                .isp("M247")
                .build();
        CheckDecision decision = new CheckDecision(
                false, CheckAction.BLOCK_VPN, "VPN detected", classification, false, 12);

        String template = "<red><bold>Blocked</bold><newline><gray>Network: {asn} ({provider})";
        String populated = LegacyTextFormatter.formatPlaceholders(template, "Alex", decision);
        String legacy = LegacyTextFormatter.toLegacySectionString(populated);

        assertEquals("§c§lBlocked\n§7Network: AS9009 (proxycheck)", legacy);
        assertFalse(legacy.contains("<red>"));
        assertFalse(legacy.contains("</bold>"));
    }
}
