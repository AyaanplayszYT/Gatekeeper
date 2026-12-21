package com.gatekeep.paper.util;

import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.NetworkClassification;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.text.serializer.legacy.LegacyComponentSerializer;

/**
 * Formats Adventure {@link Component} messages supporting both MiniMessage tags and legacy {@code &} color codes.
 */
public final class MessageFormatter {

    private static final MiniMessage MINI_MESSAGE = MiniMessage.miniMessage();
    private static final LegacyComponentSerializer LEGACY = LegacyComponentSerializer.legacyAmpersand();

    private MessageFormatter() {
    }

    public static Component parse(String raw) {
        if (raw == null || raw.isEmpty()) {
            return Component.empty();
        }
        if (raw.indexOf('&') >= 0 && raw.indexOf('<') < 0) {
            return LEGACY.deserialize(raw.replace("\\n", "\n"));
        }
        return MINI_MESSAGE.deserialize(raw.replace("\\n", "<newline>"));
    }

    public static Component formatKickMessage(String template, String playerName, CheckDecision decision) {
        NetworkClassification c = decision.classification();
        String asn = c != null && c.asn() != null ? c.asn() : "Unknown";
        String isp = c != null && c.isp() != null ? c.isp() : "Unknown";

        String populated = template
                .replace("{player}", safe(playerName))
                .replace("{reason}", safe(decision.reason()))
                .replace("{action}", decision.action().name())
                .replace("{provider}", safe(decision.providerName()))
                .replace("{asn}", asn)
                .replace("{isp}", isp);

        return parse(populated);
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }
}
