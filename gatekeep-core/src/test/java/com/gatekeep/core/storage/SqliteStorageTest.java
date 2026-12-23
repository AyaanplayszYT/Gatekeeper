package com.gatekeep.core.storage;

import com.gatekeep.core.model.BlockedConnectionLog;
import com.gatekeep.core.model.CheckAction;
import com.gatekeep.core.model.DetectionStatsSnapshot;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.model.WhitelistEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SqliteStorageTest {

    @TempDir
    Path tempDir;

    @Test
    void persistsCacheWhitelistLogsAndStats() {
        Path dbFile = tempDir.resolve("gatekeep.db");
        Instant now = Instant.parse("2026-12-20T12:00:00Z");

        try (SqliteStorage storage = new SqliteStorage(dbFile)) {
            storage.initialize();

            NetworkClassification c = NetworkClassification.builder("203.0.113.25", "proxycheck")
                    .vpn(true)
                    .asn("AS9009")
                    .isp("M247")
                    .countryCode("DE")
                    .riskScore(88)
                    .classifiedAt(now)
                    .build();
            storage.putCachedIp(c, now.plus(1, ChronoUnit.HOURS));

            assertTrue(storage.getCachedIp("203.0.113.25", now.plus(10, ChronoUnit.MINUTES)).isPresent());
            assertTrue(storage.getCachedIp("203.0.113.25", now.plus(2, ChronoUnit.HOURS)).isEmpty());

            WhitelistEntry wl = new WhitelistEntry(
                    WhitelistEntry.EntryType.PLAYER_NAME, "TrustedPlayer", "Admin", "Friend", now);
            assertTrue(storage.addWhitelistEntry(wl));
            assertEquals(1, storage.getAllWhitelistEntries().size());
            assertTrue(storage.removeWhitelistEntry(WhitelistEntry.EntryType.PLAYER_NAME, "TrustedPlayer"));
            assertTrue(storage.getAllWhitelistEntries().isEmpty());

            storage.recordCheckLog(new BlockedConnectionLog(
                    0, "Bot1", null, "203.0.113.25", CheckAction.BLOCK_VPN, false,
                    "VPN detected", "proxycheck", "VPN [AS9009 M247]", now));
            List<BlockedConnectionLog> logs = storage.getRecentLogs(10);
            assertEquals(1, logs.size());
            assertEquals("Bot1", logs.getFirst().playerName());
            assertEquals(CheckAction.BLOCK_VPN, logs.getFirst().action());

            assertEquals(1, storage.getLogsForPlayer("bot1", 10).size());
            assertTrue(storage.getLogsForPlayer("OtherPlayer", 10).isEmpty());

            DetectionStatsSnapshot stats = new DetectionStatsSnapshot(100, 90, 10, 5, 2, 1, 2, 0, 80, 20, 1);
            storage.saveStats(stats);
        }

        // Re-open from disk to ensure persistence across restarts
        try (SqliteStorage reopened = new SqliteStorage(dbFile)) {
            reopened.initialize();
            DetectionStatsSnapshot loaded = reopened.loadStats();
            assertEquals(100, loaded.totalChecks());
            assertEquals(10, loaded.blockedConnections());
            assertEquals(5, loaded.blockedVpn());
            assertEquals(1, reopened.purgeExpiredCache(now.plus(2, ChronoUnit.HOURS)));
        }
    }
}
