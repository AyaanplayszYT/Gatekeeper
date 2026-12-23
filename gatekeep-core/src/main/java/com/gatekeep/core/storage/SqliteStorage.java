package com.gatekeep.core.storage;

import com.gatekeep.core.model.BlockedConnectionLog;
import com.gatekeep.core.model.CheckAction;
import com.gatekeep.core.model.DetectionStatsSnapshot;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.model.WhitelistEntry;
import com.gatekeep.core.model.WhitelistEntry.EntryType;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

/**
 * SQLite-backed implementation of {@link GatekeepStorage} using serialized connection locking
 * and WAL journaling for reliable concurrent plugin access.
 */
public final class SqliteStorage implements GatekeepStorage {

    private final String jdbcUrl;
    private final Path databaseFile;
    private final ReentrantLock lock = new ReentrantLock();
    private Connection connection;

    public SqliteStorage(Path databaseFile) {
        this.databaseFile = databaseFile;
        this.jdbcUrl = "jdbc:sqlite:" + databaseFile.toAbsolutePath();
    }

    /**
     * Creates an in-memory SQLite storage instance (primarily for unit tests).
     */
    public static SqliteStorage inMemory() {
        return new SqliteStorage();
    }

    private SqliteStorage() {
        this.databaseFile = null;
        this.jdbcUrl = "jdbc:sqlite::memory:";
    }

    @Override
    public void initialize() {
        lock.lock();
        try {
            if (databaseFile != null && databaseFile.getParent() != null) {
                Files.createDirectories(databaseFile.getParent());
            }
            try {
                Class.forName("org.sqlite.JDBC");
            } catch (ClassNotFoundException ignored) {
                // DriverManager may still discover registered drivers via ServiceLoader
            }
            connection = DriverManager.getConnection(jdbcUrl);
            try (Statement stmt = connection.createStatement()) {
                if (databaseFile != null) {
                    stmt.execute("PRAGMA journal_mode=WAL;");
                }
                stmt.execute("PRAGMA synchronous=NORMAL;");
                stmt.execute("PRAGMA busy_timeout=5000;");

                stmt.execute("""
                        CREATE TABLE IF NOT EXISTS gatekeep_whitelist (
                            entry_type TEXT NOT NULL,
                            entry_value TEXT NOT NULL,
                            added_by TEXT NOT NULL,
                            reason TEXT NOT NULL,
                            created_at INTEGER NOT NULL,
                            PRIMARY KEY (entry_type, entry_value)
                        );
                        """);

                stmt.execute("""
                        CREATE TABLE IF NOT EXISTS gatekeep_ip_cache (
                            ip TEXT PRIMARY KEY,
                            vpn INTEGER NOT NULL,
                            proxy INTEGER NOT NULL,
                            tor INTEGER NOT NULL,
                            datacenter INTEGER NOT NULL,
                            mobile INTEGER NOT NULL,
                            mixed_network INTEGER NOT NULL,
                            uncertain INTEGER NOT NULL,
                            asn TEXT,
                            isp TEXT,
                            organization TEXT,
                            country_code TEXT,
                            risk_score INTEGER NOT NULL,
                            confidence REAL NOT NULL,
                            provider TEXT NOT NULL,
                            classified_at INTEGER NOT NULL,
                            expires_at INTEGER NOT NULL
                        );
                        """);

                stmt.execute("CREATE INDEX IF NOT EXISTS idx_ip_cache_expires ON gatekeep_ip_cache(expires_at);");

                stmt.execute("""
                        CREATE TABLE IF NOT EXISTS gatekeep_check_logs (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            player_name TEXT,
                            player_uuid TEXT,
                            ip_address TEXT NOT NULL,
                            action TEXT NOT NULL,
                            allowed INTEGER NOT NULL,
                            reason TEXT NOT NULL,
                            provider TEXT NOT NULL,
                            classification_summary TEXT NOT NULL,
                            created_at INTEGER NOT NULL
                        );
                        """);

                stmt.execute("CREATE INDEX IF NOT EXISTS idx_check_logs_created ON gatekeep_check_logs(created_at DESC);");

                stmt.execute("""
                        CREATE TABLE IF NOT EXISTS gatekeep_stats (
                            id INTEGER PRIMARY KEY CHECK (id = 1),
                            total_checks INTEGER NOT NULL DEFAULT 0,
                            allowed_connections INTEGER NOT NULL DEFAULT 0,
                            blocked_connections INTEGER NOT NULL DEFAULT 0,
                            blocked_vpn INTEGER NOT NULL DEFAULT 0,
                            blocked_proxy INTEGER NOT NULL DEFAULT 0,
                            blocked_tor INTEGER NOT NULL DEFAULT 0,
                            blocked_datacenter INTEGER NOT NULL DEFAULT 0,
                            blocked_fail_closed INTEGER NOT NULL DEFAULT 0,
                            cache_hits INTEGER NOT NULL DEFAULT 0,
                            cache_misses INTEGER NOT NULL DEFAULT 0,
                            api_errors INTEGER NOT NULL DEFAULT 0
                        );
                        """);

                stmt.execute("""
                        INSERT OR IGNORE INTO gatekeep_stats (id) VALUES (1);
                        """);
            }
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize SQLite storage at " + jdbcUrl, e);
        } finally {
            lock.unlock();
        }
    }

    private Connection requireConnection() throws SQLException {
        if (connection == null || connection.isClosed()) {
            throw new SQLException("SQLite connection is not initialized or already closed");
        }
        return connection;
    }

    @Override
    public Optional<NetworkClassification> getCachedIp(String normalizedIp, Instant now) {
        lock.lock();
        try {
            String sql = """
                    SELECT ip, vpn, proxy, tor, datacenter, mobile, mixed_network, uncertain,
                           asn, isp, organization, country_code, risk_score, confidence,
                           provider, classified_at, expires_at
                    FROM gatekeep_ip_cache
                    WHERE ip = ? AND expires_at > ?
                    """;
            try (PreparedStatement ps = requireConnection().prepareStatement(sql)) {
                ps.setString(1, normalizedIp);
                ps.setLong(2, now.toEpochMilli());
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        return Optional.empty();
                    }
                    NetworkClassification classification = new NetworkClassification(
                            rs.getString("ip"),
                            rs.getInt("vpn") != 0,
                            rs.getInt("proxy") != 0,
                            rs.getInt("tor") != 0,
                            rs.getInt("datacenter") != 0,
                            rs.getInt("mobile") != 0,
                            rs.getInt("mixed_network") != 0,
                            rs.getInt("uncertain") != 0,
                            rs.getString("asn"),
                            rs.getString("isp"),
                            rs.getString("organization"),
                            rs.getString("country_code"),
                            rs.getInt("risk_score"),
                            rs.getDouble("confidence"),
                            rs.getString("provider"),
                            Instant.ofEpochMilli(rs.getLong("classified_at"))
                    );
                    return Optional.of(classification);
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to read IP cache from SQLite", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void putCachedIp(NetworkClassification c, Instant expiresAt) {
        lock.lock();
        try {
            String sql = """
                    INSERT INTO gatekeep_ip_cache (
                        ip, vpn, proxy, tor, datacenter, mobile, mixed_network, uncertain,
                        asn, isp, organization, country_code, risk_score, confidence,
                        provider, classified_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET
                        vpn = excluded.vpn,
                        proxy = excluded.proxy,
                        tor = excluded.tor,
                        datacenter = excluded.datacenter,
                        mobile = excluded.mobile,
                        mixed_network = excluded.mixed_network,
                        uncertain = excluded.uncertain,
                        asn = excluded.asn,
                        isp = excluded.isp,
                        organization = excluded.organization,
                        country_code = excluded.country_code,
                        risk_score = excluded.risk_score,
                        confidence = excluded.confidence,
                        provider = excluded.provider,
                        classified_at = excluded.classified_at,
                        expires_at = excluded.expires_at
                    """;
            try (PreparedStatement ps = requireConnection().prepareStatement(sql)) {
                ps.setString(1, c.ip());
                ps.setInt(2, c.vpn() ? 1 : 0);
                ps.setInt(3, c.proxy() ? 1 : 0);
                ps.setInt(4, c.tor() ? 1 : 0);
                ps.setInt(5, c.datacenter() ? 1 : 0);
                ps.setInt(6, c.mobile() ? 1 : 0);
                ps.setInt(7, c.mixedNetwork() ? 1 : 0);
                ps.setInt(8, c.uncertain() ? 1 : 0);
                ps.setString(9, c.asn());
                ps.setString(10, c.isp());
                ps.setString(11, c.organization());
                ps.setString(12, c.countryCode());
                ps.setInt(13, c.riskScore());
                ps.setDouble(14, c.confidence());
                ps.setString(15, c.provider());
                ps.setLong(16, c.classifiedAt().toEpochMilli());
                ps.setLong(17, expiresAt.toEpochMilli());
                ps.executeUpdate();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to write IP cache to SQLite", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void clearIpCache() {
        lock.lock();
        try (Statement stmt = requireConnection().createStatement()) {
            stmt.executeUpdate("DELETE FROM gatekeep_ip_cache");
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to clear IP cache", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public int purgeExpiredCache(Instant now) {
        lock.lock();
        try (PreparedStatement ps = requireConnection().prepareStatement(
                "DELETE FROM gatekeep_ip_cache WHERE expires_at <= ?")) {
            ps.setLong(1, now.toEpochMilli());
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to purge expired IP cache", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public int purgeOldLogs(Instant olderThan) {
        lock.lock();
        try (PreparedStatement ps = requireConnection().prepareStatement(
                "DELETE FROM gatekeep_check_logs WHERE created_at < ?")) {
            ps.setLong(1, olderThan.toEpochMilli());
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to purge old connection logs", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public boolean addWhitelistEntry(WhitelistEntry entry) {
        lock.lock();
        try (PreparedStatement ps = requireConnection().prepareStatement("""
                INSERT INTO gatekeep_whitelist (entry_type, entry_value, added_by, reason, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(entry_type, entry_value) DO UPDATE SET
                    added_by = excluded.added_by,
                    reason = excluded.reason,
                    created_at = excluded.created_at
                """)) {
            ps.setString(1, entry.entryType().name());
            ps.setString(2, entry.value());
            ps.setString(3, entry.addedBy() != null ? entry.addedBy() : "CONSOLE");
            ps.setString(4, entry.reason() != null ? entry.reason() : "");
            ps.setLong(5, entry.createdAt().toEpochMilli());
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to add whitelist entry", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public boolean removeWhitelistEntry(EntryType entryType, String normalizedValue) {
        lock.lock();
        try (PreparedStatement ps = requireConnection().prepareStatement(
                "DELETE FROM gatekeep_whitelist WHERE entry_type = ? AND entry_value = ?")) {
            ps.setString(1, entryType.name());
            ps.setString(2, normalizedValue);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to remove whitelist entry", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public List<WhitelistEntry> getAllWhitelistEntries() {
        lock.lock();
        try (PreparedStatement ps = requireConnection().prepareStatement(
                "SELECT entry_type, entry_value, added_by, reason, created_at FROM gatekeep_whitelist ORDER BY created_at ASC");
             ResultSet rs = ps.executeQuery()) {
            List<WhitelistEntry> entries = new ArrayList<>();
            while (rs.next()) {
                entries.add(new WhitelistEntry(
                        EntryType.valueOf(rs.getString("entry_type")),
                        rs.getString("entry_value"),
                        rs.getString("added_by"),
                        rs.getString("reason"),
                        Instant.ofEpochMilli(rs.getLong("created_at"))
                ));
            }
            return entries;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to load whitelist entries", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void recordCheckLog(BlockedConnectionLog log) {
        lock.lock();
        try (PreparedStatement ps = requireConnection().prepareStatement("""
                INSERT INTO gatekeep_check_logs (
                    player_name, player_uuid, ip_address, action, allowed,
                    reason, provider, classification_summary, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """)) {
            ps.setString(1, log.playerName());
            ps.setString(2, log.playerUuid());
            ps.setString(3, log.ipAddress());
            ps.setString(4, log.action().name());
            ps.setInt(5, log.allowed() ? 1 : 0);
            ps.setString(6, log.reason());
            ps.setString(7, log.provider());
            ps.setString(8, log.classificationSummary());
            ps.setLong(9, log.createdAt().toEpochMilli());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to record check log", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public List<BlockedConnectionLog> getRecentLogs(int limit) {
        return queryLogs("""
                SELECT id, player_name, player_uuid, ip_address, action, allowed,
                       reason, provider, classification_summary, created_at
                FROM gatekeep_check_logs
                ORDER BY id DESC
                LIMIT ?
                """, ps -> ps.setInt(1, Math.max(1, limit)));
    }

    @Override
    public List<BlockedConnectionLog> getLogsForPlayer(String playerName, int limit) {
        if (playerName == null || playerName.isBlank()) {
            return List.of();
        }
        return queryLogs("""
                SELECT id, player_name, player_uuid, ip_address, action, allowed,
                       reason, provider, classification_summary, created_at
                FROM gatekeep_check_logs
                WHERE LOWER(player_name) = LOWER(?)
                ORDER BY id DESC
                LIMIT ?
                """, ps -> {
            ps.setString(1, playerName.trim());
            ps.setInt(2, Math.max(1, limit));
        });
    }

    @FunctionalInterface
    private interface StatementBinder {
        void bind(PreparedStatement ps) throws SQLException;
    }

    private List<BlockedConnectionLog> queryLogs(String sql, StatementBinder binder) {
        lock.lock();
        try (PreparedStatement ps = requireConnection().prepareStatement(sql)) {
            binder.bind(ps);
            try (ResultSet rs = ps.executeQuery()) {
                List<BlockedConnectionLog> logs = new ArrayList<>();
                while (rs.next()) {
                    logs.add(new BlockedConnectionLog(
                            rs.getLong("id"),
                            rs.getString("player_name"),
                            rs.getString("player_uuid"),
                            rs.getString("ip_address"),
                            CheckAction.valueOf(rs.getString("action")),
                            rs.getInt("allowed") != 0,
                            rs.getString("reason"),
                            rs.getString("provider"),
                            rs.getString("classification_summary"),
                            Instant.ofEpochMilli(rs.getLong("created_at"))
                    ));
                }
                return logs;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to query connection logs", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public DetectionStatsSnapshot loadStats() {
        lock.lock();
        try (PreparedStatement ps = requireConnection().prepareStatement("""
                SELECT total_checks, allowed_connections, blocked_connections,
                       blocked_vpn, blocked_proxy, blocked_tor, blocked_datacenter,
                       blocked_fail_closed, cache_hits, cache_misses, api_errors
                FROM gatekeep_stats WHERE id = 1
                """);
             ResultSet rs = ps.executeQuery()) {
            if (!rs.next()) {
                return new DetectionStatsSnapshot(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
            }
            return new DetectionStatsSnapshot(
                    rs.getLong("total_checks"),
                    rs.getLong("allowed_connections"),
                    rs.getLong("blocked_connections"),
                    rs.getLong("blocked_vpn"),
                    rs.getLong("blocked_proxy"),
                    rs.getLong("blocked_tor"),
                    rs.getLong("blocked_datacenter"),
                    rs.getLong("blocked_fail_closed"),
                    rs.getLong("cache_hits"),
                    rs.getLong("cache_misses"),
                    rs.getLong("api_errors")
            );
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to load stats from SQLite", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void saveStats(DetectionStatsSnapshot s) {
        lock.lock();
        try (PreparedStatement ps = requireConnection().prepareStatement("""
                UPDATE gatekeep_stats SET
                    total_checks = ?,
                    allowed_connections = ?,
                    blocked_connections = ?,
                    blocked_vpn = ?,
                    blocked_proxy = ?,
                    blocked_tor = ?,
                    blocked_datacenter = ?,
                    blocked_fail_closed = ?,
                    cache_hits = ?,
                    cache_misses = ?,
                    api_errors = ?
                WHERE id = 1
                """)) {
            ps.setLong(1, s.totalChecks());
            ps.setLong(2, s.allowedConnections());
            ps.setLong(3, s.blockedConnections());
            ps.setLong(4, s.blockedVpn());
            ps.setLong(5, s.blockedProxy());
            ps.setLong(6, s.blockedTor());
            ps.setLong(7, s.blockedDatacenter());
            ps.setLong(8, s.blockedFailClosed());
            ps.setLong(9, s.cacheHits());
            ps.setLong(10, s.cacheMisses());
            ps.setLong(11, s.apiErrors());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to save stats to SQLite", e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void close() {
        lock.lock();
        try {
            if (connection != null && !connection.isClosed()) {
                connection.close();
            }
        } catch (SQLException ignored) {
        } finally {
            lock.unlock();
        }
    }
}
