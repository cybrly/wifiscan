# wifiscan v0.4.0 - Changelog

## New Features

### Alert System (`alerts.rs` - new file)
- Evil twin detection: flags when the same ESSID appears on multiple BSSIDs with different encryption (strong indicator of rogue AP)
- Open network warnings when new unencrypted APs appear
- WEP network warnings (trivially crackable)
- Channel congestion alerts when 15+ APs share a channel
- Handshake capture notifications
- New AP alerts (after initial scan settles)
- Alert bar in the TUI with A key to toggle/dismiss
- Alerts auto-expire after 5 minutes

### Band Filtering
- `--band` CLI flag: filter to `2g`, `5g`, `6g`, or `all`
- `b` key cycles through band filters in the TUI
- Shown in the header bar

### View Tabs (Tab key)
- **APs view**: the main table (unchanged)
- **Probes view**: dedicated table showing all probing clients, their MAC, probe count, and which SSIDs they're searching for. Randomized MACs flagged with (R)
- **Channel graph**: bar chart of frame counts per channel plus APs-per-channel congestion table with color-coded warnings

### Targeted Deauth
- In AP detail view, use Tab to select a specific client
- `D` sends deauth only to that one client (instead of broadcast + all)
- `d` still does broadcast deauth to all clients
- Deauth confirm dialog now shows "Scope: ALL clients + broadcast" or "Scope: Client: xx:xx:xx:xx:xx:xx"
- Deauth frame count tracked per-AP (`deauth_sent` field)
- Last deauth timestamp stored on the AP

### New Export Formats
- `P` - Probe requests CSV (client MAC -> probed SSIDs)
- `H` - PMKID export in hashcat 22000 format for cracking
- `W` - WiGLE CSV format for wardriving upload
- JSON export now includes `security_score`, `first_seen_secs`, `deauth_sent`, `is_randomized` on clients

### Security Score
- Each AP gets a 0-100 security score based on encryption stack
- Open=0, WEP=10, WPA=30, WPA2=60, WPA3=80, PMF adds 15, CCMP adds 5
- Sortable via `s` key (new "security" sort field)
- Shown in AP detail view

### Auto-Expire
- `--auto-expire <seconds>` removes APs not seen for N seconds automatically
- Saves memory on long-running scans

### Signal Floor Filter
- `--min-signal <dBm>` hides APs weaker than threshold (e.g. `--min-signal -70`)

### Client Improvements
- Randomized MAC detection: clients using locally-administered MACs flagged with `R` marker
- `first_seen` timestamp on clients (track how long they've been associated)
- `uptime_secs()` on both AP and client
- `active_clients()` count (seen within 60s) shown in detail view
- `prune_clients()` method for removing stale clients

## Improvements to Existing Features

### Types (`types.rs`)
- `BandFilter` enum with `next()` for cycling
- `MacAddr::is_randomized()` detects locally administered bit
- `EncryptionInfo::security_score()` for sorting/display
- `AccessPoint::snr()` computes signal-to-noise ratio when noise floor available
- `AccessPoint::band_str()` returns "2G"/"5G"/"6G"
- `HandshakeState::progress_str()` shows "M1,M2" compact format
- `DeauthTarget` enum: `All` or `SingleClient(String)`
- `DeauthState::Confirm` now carries target info
- `ClientInfo` tracks `first_seen`, `is_randomized`
- `--version` flag works now (via clap derive)

### Deauth (`deauth.rs`)
- `send_deauth()` accepts `DeauthTarget` for targeted vs broadcast
- `send_deauth_all_reasons()` kept as backward-compatible wrapper
- Deauth count tracked on AP struct

### Export (`export.rs`)
- CSV now includes `Security_Score`, `First_Seen_Secs` columns
- JSON includes `security_score`, `deauth_sent`, `is_randomized`

### UI (`ui.rs`)
- Header bar shows band filter and view mode
- Alert bar appears when alerts are active
- Probe view tab with client MAC, probe count, SSID list
- Channel utilization graph with AP congestion table
- Detail view shows SNR, security score, handshake progress, deauth history
- Detail view client list shows randomized MAC marker, stale dimming
- Tab key selects individual clients for targeted deauth
- New keybindings in help screen

### Main (`main.rs`)
- Pause actually stops cache refresh (saves CPU)
- All new keybindings wired up
- Handshake map passed to App for progress display
- Band filter and auto-expire from CLI args

## Architecture Notes

No breaking changes to capture, channel, eapol, parse, debug, monitor, or oui modules. Those files are carried over unchanged. The changes are additive, touching types.rs (new fields/enums), deauth.rs (targeted support), export.rs (new formats), ui.rs (new views), main.rs (new keybindings), and the new alerts.rs module.
