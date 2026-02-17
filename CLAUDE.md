# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**wifiscan** is a Rust-based wireless network scanner with a ratatui TUI. It captures WiFi access points, clients, and WPA/WPA2/WPA3 handshakes via monitor mode. Requires root privileges and a WiFi adapter capable of monitor mode. Linux only.

## Build Commands

```bash
cargo build --release    # Production build (LTO enabled, stripped)
cargo build              # Debug build
cargo run -- -i wlan0    # Run with interface (requires root)
```

No test suite exists. No linter configuration beyond standard `cargo clippy`.

## Architecture

Multi-threaded design with three background threads (channel hopper, packet capture, deauth handler) and a main thread running the TUI event loop.

### Module Responsibilities

- **main.rs** — CLI parsing (clap), monitor mode setup/teardown, thread spawning, TUI event loop, graceful shutdown
- **types.rs** — Core data structures (`AccessPoint`, `ClientInfo`, `HandshakeState`, `EncryptionInfo`), CLI args, shared state type aliases (`ApMap = Arc<Mutex<HashMap<...>>>`)
- **ui.rs** — Largest module (~900 lines). `App` struct holds all UI state. Three view modes: APs, Probes, ChannelGraph. Key bindings, filtering, sorting, pagination
- **capture.rs** — `process_packet()` pipeline: radiotap header → libwifi parsing → beacon/data/probe handling → EAPOL detection with fallback
- **deauth.rs** — Raw socket packet injection via libc. Broadcast and targeted (single client) deauth. Background thread with atomic progress counters
- **eapol.rs** — EAPOL-Key frame parsing, M1-M4 identification, replay counter extraction, PMKID extraction from KDE
- **channel.rs** — Channel hopper using `iw` commands. Per-band dwell times (2G: 200ms, 5G: 350ms, 6G: 400ms)
- **export.rs** — Five export formats: CSV, JSON, Probes CSV, PMKID (hashcat 22000), WiGLE
- **alerts.rs** — AlertEngine with 7 alert types (EvilTwin, OpenNetwork, DeauthFlood, etc.). Auto-expire after 300s
- **parse.rs** — Frequency↔channel mapping, IE parsing (SSID, RSN, WPA, HT, VHT, 802.11ax), frame control helpers
- **monitor.rs** — Monitor mode setup/teardown, process killing (wpa_supplicant, NetworkManager), root check
- **oui.rs** — MAC vendor lookup from system OUI files with ~500-entry fallback database
- **debug.rs** — Optional file logging and pcap dump (singleton via OnceLock)

### Shared State Pattern

All cross-thread state uses `Arc<Mutex<HashMap<...>>>`:
- `ApMap` — BSSIDs → AccessPoint
- `HandshakeMap` — (AP MAC, Client MAC) → HandshakeState
- `ProbeMap` — Client MAC → Vec<probed SSIDs>
- `ChannelStats` — Channel → frame counts

Diagnostic counters use `AtomicU64`/`AtomicBool` for lock-free updates.

### Key Data Flow

1. pcap captures raw frames → radiotap header extracts signal/freq → libwifi parses 802.11
2. Beacons update AP map (ESSID, encryption, vendor, IEs)
3. Data frames update client associations; EAPOL frames feed handshake state machine
4. Handshake completion (M1+M2 or M2+M3 with matching replay counters) triggers pcap save
5. AlertEngine evaluates AP map changes for anomalies
6. UI polls shared state on refresh interval (default 1000ms)

### Security Scoring

Base: Open=0, WEP=10, WPA=30, WPA2=60, WPA3=80. Bonuses: PMF+15, CCMP+5. Capped at 100.

## Key Dependencies

- `ratatui 0.29` + `crossterm 0.28` — TUI
- `libwifi 0.3` — 802.11 frame parsing
- `pcap 2` — Packet capture (requires libpcap-dev)
- `radiotap 1.3` — Radiotap header parsing
- `clap 4` — CLI argument parsing
- `libc 0.2` — Raw socket syscalls for deauth injection

## Runtime Requirements

- Root privileges
- `iw` and `ip` commands available
- libpcap installed
- WiFi adapter supporting monitor mode
- Optional: `airmon-ng`, system OUI database at `/usr/share/ieee-data/oui.csv`

## Generated Artifacts

- `handshakes/*.pcap` — Captured handshake pcaps
- `wifiscan_export.csv` / `.json` — AP data exports
- `wifiscan_probes.csv` — Client probe requests
- `wifiscan_pmkids.22000` — Hashcat format for PMKID cracking
- `wifiscan_wigle.csv` — WiGLE wardriving format
- `wifiscan_debug.log` — Debug log (with `--debug`)
