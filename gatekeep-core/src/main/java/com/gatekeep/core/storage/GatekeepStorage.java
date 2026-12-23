package com.gatekeep.core.storage;

import com.gatekeep.core.model.BlockedConnectionLog;
import com.gatekeep.core.model.DetectionStatsSnapshot;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.model.WhitelistEntry;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Persistent storage contract for Gatekeep IP cache, whitelist entries, check logs, and statistics.
 */
public interface GatekeepStorage extends AutoCloseable {

    void initialize();

    Optional<NetworkClassification> getCachedIp(String normalizedIp, Instant now);

    void putCachedIp(NetworkClassification classification, Instant expiresAt);

    void clearIpCache();

    int purgeExpiredCache(Instant now);

    int purgeOldLogs(Instant olderThan);

    boolean addWhitelistEntry(WhitelistEntry entry);

    boolean removeWhitelistEntry(WhitelistEntry.EntryType entryType, String normalizedValue);

    List<WhitelistEntry> getAllWhitelistEntries();

    void recordCheckLog(BlockedConnectionLog log);

    List<BlockedConnectionLog> getRecentLogs(int limit);

    List<BlockedConnectionLog> getLogsForPlayer(String playerName, int limit);

    DetectionStatsSnapshot loadStats();

    void saveStats(DetectionStatsSnapshot snapshot);

    @Override
    void close();
}
