<div align="center">

<img src="assets/gatekeeper.png" alt="Gatekeep" width="540" />

**Lightweight, asynchronous VPN, Proxy, Tor, and Datacenter protection for Minecraft Java servers.**

[![Server Compatibility](https://img.shields.io/badge/Paper%20%7C%20Purpur%20%7C%20Folia%20%7C%20Spigot%20%7C%20Bukkit-supported-00b4d8?style=for-the-badge&logo=minecraft&logoColor=white)](#compatibility)
[![Minecraft Versions](https://img.shields.io/badge/Minecraft-26.3%20%E2%80%93%2026.4.1-2ea44f?style=for-the-badge)](#compatibility)
[![Java 25](https://img.shields.io/badge/Java-25%20LTS-ed8b00?style=for-the-badge&logo=openjdk&logoColor=white)](#building-from-source)
[![Storage SQLite](https://img.shields.io/badge/Storage-SQLite-003b57?style=for-the-badge&logo=sqlite&logoColor=white)](#architecture)
[![Version](https://img.shields.io/badge/Version-1.0.0-6f42c1?style=for-the-badge)](#installation)
[![License MIT](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)

[Features](#features) • [How It Works](#how-it-works) • [Compatibility](#compatibility) • [Installation](#installation) • [Commands](#commands--permissions) • [Configuration](#configuration-overview) • [Building](#building-from-source)

</div>

---

## Why Gatekeep?

Gatekeep blocks unwanted connections from commercial VPNs, proxies, Tor exit nodes, and hosting/datacenter networks **before a player ever finishes logging in**—without touching or stalling the main server thread.

- **Zero Main-Thread Blocking** — Runs entirely off-thread during `AsyncPlayerPreLoginEvent` using Java 25 virtual threads and `java.net.http.HttpClient`.
- **Single-JAR Cross-Platform Bootloader** — Built primarily for **Paper, Purpur, and Folia** (native Brigadier commands, MiniMessage formatting, `GlobalRegionScheduler`), with automatic fallback to **Spigot and CraftBukkit**.
- **Online & Offline Mode Ready** — Works independently of Mojang/Microsoft authentication via username, UUID, IPv4/IPv6, CIDR, and ASN whitelists.
- **Fair by Default** — Protects mobile carriers, mixed residential ISPs, and uncertain classifications so legitimate players are not falsely kicked.

---

## Features

### Multi-Provider Network Detection
- Detects **commercial VPNs**, **public & residential proxies**, **Tor exit nodes**, and **datacenter/hosting IPs**.
- Supports **IPv4 and IPv6** normalization, IPv4-mapped IPv6 unwrapping, and CIDR prefix matching.
- Uses **ASN**, **ISP**, **organization**, and **mobile-carrier** metadata for smarter classification.

| Provider | Cost / Key | Capabilities |
| --- | --- | --- |
| **Tor Bulk Exit List** | Free (No key) | Instant in-memory $O(1)$ Tor exit-node matching, refreshed asynchronously |
| **proxycheck.io** | Free tier or API key | VPN, Proxy, Tor, Hosting, ASN, ISP, Risk Score |
| **ip-api.com** | Free HTTP or Pro key | Proxy/VPN, Hosting/Datacenter, Mobile Carrier, ASN, ISP |
| **iphub.info** | API key | Residential (`0`), Non-residential (`1`), Mixed (`2`), ASN, ISP |
| **vpnapi.io** | API key | Explicit VPN, Proxy, Tor, Relay flags, ASN, Org |

### Resilient Detection Engine
- **Single-Flight Request Coalescing** — Concurrent logins from the same IP share a single external API request.
- **Two-Tier Caching** — Bounded L1 in-memory TTL cache + persistent L2 **SQLite** cache (`gatekeep.db`).
- **Circuit-Breaker Cooldowns** — Automatically backs off on HTTP `429` (`Retry-After`) or consecutive errors and fails over to backup providers.
- **Configurable Strategies & Fallbacks** — Choose `FIRST_AVAILABLE` (low latency/quota) or `AGGREGATE` (multi-provider merge), plus `FAIL_OPEN` or `FAIL_CLOSED` during total API outages.

### Fair Overrides, Anti-Bot, Discord Alerts & Audit Logs
- **Strictness Levels** — `LENIENT`, `BALANCED` (default), or `STRICT`.
- **GeoIP & Risk Score Filtering** — Allow or block countries (`geo.mode`: `ALLOW_LIST` / `BLOCK_LIST`), block local IP/CIDR lists (`blocklist.ips`), and enforce optional provider `max-risk-score` thresholds.
- **Anti-Bot & Multi-Account Shield** — Limit distinct accounts per IP in a sliding window and automatically tighten enforcement during connection surges.
- **REST-Only Discord Alerts & Private Channel Auto-Setup** — Reuses your existing Discord bot token safely (no Gateway/WebSocket conflict) or uses a Webhook URL. Put `bot-token`, `category-id`, and API keys in `plugins/Gatekeep/secrets.yml`, and Gatekeep automatically creates a private `#gatekeep-alerts` channel inside your category.
- **Legitimate Player Safeguards** — `allow-mobile-networks`, `allow-mixed-residential`, `ignore-uncertain`, `trusted-asns`, and `trusted-isp-keywords` (e.g., Starlink, mobile CGNAT).
- **Custom Kick Messages** — MiniMessage tags and legacy `&` color codes with `{player}`, `{reason}`, `{action}`, `{provider}`, `{asn}`, and `{isp}` placeholders.
- **SQLite Audit Logs & Metrics** — Tracks checks, allow/block counts, block reasons, cache hit rate, and API errors, with optional IP anonymization (`/24` IPv4, `/48` IPv6) and log retention pruning.

---

## How It Works

```text
Incoming Login (AsyncPlayerPreLoginEvent)
  ├─► Local / Private / CGNAT IP? ──────────────► ALLOW (0 API calls)
  ├─► Player / UUID / IP / CIDR Whitelisted? ───► ALLOW (0 API calls)
  ├─► Known Tor Exit Node (In-Memory Feed)? ────► BLOCK_TOR (0 API calls)
  ├─► L1 Memory Cache / L2 SQLite Cache Hit? ───► Evaluate Policy Immediately
  └─► Single-Flight Async Provider Query ───────► Cache + Evaluate Policy
        └─► All Providers Down? ────────────────► FAIL_OPEN or FAIL_CLOSED
```

---

## Compatibility

| Requirement | Supported Versions |
| --- | --- |
| **Minecraft Server** | **Paper 26.3, 26.4, 26.4.1** (primary), **Purpur**, **Folia**, **Spigot**, **CraftBukkit** |
| **Java Runtime** | **Java 25** (LTS) |

<details>
<summary><strong>Cross-Platform Bootloader Details</strong></summary>

On startup, `GatekeepBootloader` prints the `gatekeeper.txt` ASCII banner (toggleable via `startup-banner: true`), detects the server software, and binds the matching adapter:
- **Paper / Purpur / Folia**: Registers native Brigadier commands via `LifecycleEvents.COMMANDS`, sends Adventure `MiniMessage` components, and uses `GlobalRegionScheduler` on Folia (`folia-supported: true`).
- **Spigot / CraftBukkit / Bukkit**: Registers `/gatekeep` and `/gk` via Bukkit's `CommandMap` with tab completion and automatically converts `config.yml` templates to legacy `§` formatting without linking Paper-only classes.

</details>

---

## Installation

1. Download `Gatekeep-1.0.0.jar` from Releases or [build from source](#building-from-source).
2. Place the JAR into your server's `plugins/` directory.
3. Start the server to generate `plugins/Gatekeep/config.yml`, `plugins/Gatekeep/secrets.yml`, and `plugins/Gatekeep/gatekeep.db`.
4. *(Optional)* Add provider API keys or your Discord `bot-token` + `category-id` in `plugins/Gatekeep/secrets.yml`, adjust rules in `config.yml`, and run `/gatekeep reload`.

---

## Commands & Permissions

Primary command: `/gatekeep` (alias: `/gk`)

| Command | Description | Permission |
| --- | --- | --- |
| `/gatekeep check <player\|ip>` | Inspect an online player's or IP's network classification | `gatekeep.command.check` |
| `/gatekeep stats` | View total checks, blocks by category, cache hit rate, and API errors | `gatekeep.command.stats` |
| `/gatekeep logs [limit]` | View recent connection check logs stored in SQLite | `gatekeep.command.logs` |
| `/gatekeep history <player>` | View check/block history for a specific player | `gatekeep.command.logs` |
| `/gatekeep whitelist [target] [reason]` | List entries or trust a player, UUID, IP, CIDR, or ASN | `gatekeep.command.whitelist` |
| `/gatekeep unwhitelist <target>` | Remove a persistent entry from the SQLite whitelist | `gatekeep.command.whitelist` |
| `/gatekeep cache <status\|clear>` | Inspect or clear L1 memory and L2 SQLite IP caches | `gatekeep.command.cache` |
| `/gatekeep discord <status\|test>` | Check Discord config or send a test alert embed | `gatekeep.command.discord` |
| `/gatekeep reload` | Reload `config.yml`, `secrets.yml`, providers, and whitelists | `gatekeep.command.reload` |
| `/gatekeep info` | Display platform, active providers, Tor feed size, Discord & cache status | `gatekeep.command.info` |

**Additional Permissions:**
- `gatekeep.admin` — Grants all `gatekeep.command.*` permissions and `gatekeep.notify` (default: `op`).
- `gatekeep.notify` — Receives live in-game notifications when Gatekeep blocks a connection (default: `op`).

---

## Architecture

Gatekeep separates pure detection logic from Minecraft server bindings across two Gradle modules:

```text
Gatekeeper/
├── gatekeep-core/      # Pure Java 25 engine, HTTP providers, Tor feed, L1 cache, SQLite storage, tests
└── gatekeep-paper/     # Bootloader, Paper/Bukkit adapters, AsyncPlayerPreLoginEvent listener, commands
```

---

## Configuration Overview

See [`gatekeep-paper/src/main/resources/config.yml`](gatekeep-paper/src/main/resources/config.yml) for the full documented configuration covering:
- `enabled` & `startup-banner`
- `detection`: `vpn`, `proxy`, `tor`, `datacenter`, `strictness`, `strategy`, `fail-mode`, `connection-timeout-ms`
- `cache`: `duration-minutes`, `max-entries`, `persist-to-sqlite`
- `tor-exit-list`: `enabled`, `url`, `refresh-minutes`
- `providers`: `proxycheck`, `ip-api`, `iphub`, `vpnapi-io`
- `overrides`: `allow-mobile-networks`, `allow-mixed-residential`, `ignore-uncertain`, `trusted-asns`, `trusted-isp-keywords`, `blocked-asns`
- `whitelist`: `players`, `uuids`, `ips`
- `logging`: `log-blocked`, `log-allowed`, `console-alerts`, `notify-staff`, `anonymize-ips`, `retention-days`
- `messages`: `prefix` and per-reason `kick` templates

---

## Building from Source

Requires **JDK 25**.

```bash
./gradlew build
```

The ready-to-install plugin JAR is generated at:
```text
gatekeep-paper/build/libs/Gatekeep-1.0.0.jar
```

To compile and run the test suite against a specific Paper API build:
```bash
./gradlew build -PpaperVersion=26.4.1.build.81-alpha
```
