# FiWi Gateway / Go Daemon — Project Handoff

**Last consolidated:** 2026-12-13  
**Repository:** `nicheTV/fiwi-wifi-device`  
**Branch:** `main`  
**Target hardware:** GL.iNet GL-AR750 Creta (MIPS 24Kc, soft-float)  
**Firmware observed:** OpenWrt 24.10.5, Linux 6.6.119  
**Purpose:** Preserve project direction, deployed state, architecture, decisions, diagnostics, and next steps across chat handoffs.

> This is a working handoff, not a claim that every planned feature is implemented. Distinguish confirmed behavior from proposals and pending work.

## 1. Product and system role

FiWi is a cellular-backed Wi-Fi gateway system. The GL.iNet AR750 runs the Go daemon and provides Wi-Fi/LAN connectivity through an upstream cellular device. The Flutter app is a companion control/status interface; it is **not** the VPN client and does not run the tunnel engine on the phone.

Product phrase: **“Customers use FiWi. You manage FiWi.”**

The customer experience should be plug-and-play. The owner uses a protected Dev Area to manage configuration and inspect technical diagnostics.

## 2. Hardware and currently deployed upstream

### Router

- GL.iNet GL-AR750 Creta.
- OpenWrt 24.10.5; MIPS 24Kc architecture.
- Daemon binary path: `/usr/bin/myvpn`.
- Tunnel helper: `hev-socks5-tunnel`.
- Current LAN/API address: `192.168.8.1`.
- Daemon API port: `8080`.
- Local SOCKS endpoint: `127.0.0.1:1080`.
- Active folder: `/etc/myvpn/active.folder`.
- tun2socks config: `/etc/myvpn/tun2socks.yml`.

### Current USB modem: TCL LINKZONE MW45AF-2ALDUS1-1

The LinkZone is attached to the AR750 by USB. Router diagnostics conclusively show it enumerates as an RNDIS USB network device, not as a QMI modem:

- USB vendor/product: `1bbb:0195`.
- USB descriptors identify Manufacturer `Alcatel`, Product `Mobilebroadband`.
- Driver: `rndis_host`.
- Network interface registered: `usb0`.
- LinkZone gateway: `192.168.1.1`.
- Router has route `192.168.1.0/24` via `usb0`.
- Neighbor table showed `192.168.1.1` as REACHABLE.
- No `/dev/cdc-wdm*`, `/dev/ttyUSB*`, or `/dev/ttyACM*` appeared in the diagnostic.
- Kernel log registered `cdc_wdm`, `cdc_ether`, `qmi_wwan`, and `rndis_host`; the actual LinkZone interface bound to `rndis_host`.

The LinkZone management UI is reachable from the router over HTTP:

- `http://192.168.1.1/` redirects to `/index.html`.
- HTML downloaded successfully (21,429 bytes).
- HTTPS port 443 did not respond in the BusyBox wget test. Do not assume HTTPS is supported.
- Page assets reference an older UI build (2017 version string).

The downloaded page references JavaScript files:
`js/config.js`, `js/configAuto.js`, `js/configManual.js`, `js/configLink.js`, `js/sdk.js`, `js/base.js`, `js/header.js`, `js/index.js`, plus jQuery and supporting libraries.

Inspected JavaScript reveals these SDK calls:
- `SDK.Network.GetNetworkInfo()`
- `SDK.System.GetSystemStatus()`
- `SDK.SIM.GetSimStatus()`
- `SDK.SIM.GetAutoEnterPinState()`
- `SDK.Connection.GetConnectionState()`

The page includes UI fields such as `spnWanNetworkType`, `spnWanNetworkName`, `spnWanConnectState`, `glyghiconConnectStatus`, and `simCardStatus`.

**Important next investigation:** inspect the actual `js/sdk.js`, `js/index.js`, `js/main.js`, `js/config.js` and any dynamically loaded files to discover SDK request names, local HTTP endpoints and whether actual LTE radio metrics (RSRP/RSRQ/SINR/RSSI) are exposed. The presence of the SDK methods proves a management API abstraction exists, but does **not** yet prove that numerical signal metrics are available.

Do not force this RNDIS device into QMI mode or install packages blindly. Keep QMI support for the future direct USB cellular modem architecture.

### Future customer hardware direction

The intended low-cost customer package uses matching GL.iNet routers with an inexpensive USB 4G cellular module, ideally with carrier aggregation / LTE capability and the planned 4G-to-5G product positioning. QMI support was deliberately included for that future modem path. The current TCL LinkZone is an interim upstream and is not required to expose QMI.

## 3. Tunnel and routing architecture

The current working path is:

1. Router obtains upstream connectivity through the cellular device (currently RNDIS `usb0`).
2. The daemon pins the configured proxy host route to the upstream interface (`usb0` or `wwan0`) to prevent a `tun0` routing loop.
3. The daemon connects to the configured ISP/CDN proxy endpoint.
4. It sends the configured HTTP payload.
5. The proxy responds with an HTTP 101 upgrade.
6. SSH connects over the upgraded stream.
7. SSH provides local SOCKS5 at `127.0.0.1:1080`.
8. `hev-socks5-tunnel` creates `tun0`.
9. Two split default routes (`0.0.0.0/1` and `128.0.0.0/1`) direct LAN traffic through `tun0`.

The user's confirmed current method is **ISP CDN proxy first → payload → HTTP 101 upgrade → SSH**. No SNI is used for the current profile set.

### Supported connection-method schema

The app and daemon now share explicit `connection_method` values:

- `http_upgrade`: raw TCP to proxy, send HTTP payload, read response status and headers, then SSH.
- `tls_http_upgrade`: TLS/SNI first, then HTTP payload and upgrade response, then SSH.
- `tls_direct`: TLS/SNI then direct SSH, without HTTP payload.

Backward compatibility: if `connection_method` is missing, legacy `use_tls=true` maps to `tls_http_upgrade`; otherwise it maps to `http_upgrade`.

The current connection method remains `http_upgrade`. The TLS modes are compatibility/future options, not a change to the working profile.

Current implementation notes:
- SSH handshake deadline: 12 seconds, cleared after successful handshake.
- Proxy dial timeout: 10 seconds.
- HTTP payload response is read, but response status is currently logged rather than strictly validated as exactly 101. This is a known possible hardening item; do not change without testing the real carrier/proxy behavior.
- TLS uses `InsecureSkipVerify: true` to preserve inherited compatibility. SSH host key callback also uses `ssh.InsecureIgnoreHostKey()`. These are security limitations to document and revisit carefully; do not casually change in a way that breaks the existing service.
- `tls_direct` only works if the selected endpoint actually accepts SSH over TLS. Selecting the mode does not turn a normal SSH endpoint into a TLS endpoint.

## 4. Daemon behavior and reliability

Existing tunnel engine behavior to preserve:

- Loads/decrypts the saved encrypted folder at startup.
- Automatically starts when a valid saved folder is loaded; startup does not depend on the folder's AutoStart setting in the current behavior.
- Checks folder expiry and pauses when expired.
- Iterates through configured profiles.
- Each profile gets two attempts: initial attempt and one retry after one second; after both fail, move to the next profile.
- Starts local SOCKS, then tun2socks/tun0.
- SSH keepalive ticker runs every 20 seconds; sends keepalive when traffic has been idle for at least 18 seconds.
- Traffic-aware watchdog checks after 30 seconds; three failed idle health checks trigger profile rotation.
- SOCKS handler has a maximum active connection threshold of 120.
- Health check attempts a TCP dial to `gstatic.com:80` through SSH.
- The user has confirmed the updated daemon was uploaded to the AR750 and the system came back active and working.

Do not redesign or replace the tunnel engine, routing, watchdog, keepalive, SOCKS, or profile rotation without a specific demonstrated defect and the user's agreement.

## 5. Encrypted configuration folder

- File extension: `.folder`.
- Format: existing AES-GCM encrypted JSON, Base64 encoded.
- The Flutter app and Go daemon must remain byte-compatible.
- Do not change the encryption format or shared key arrangement without coordinated app + daemon migration.
- Folder data includes `folder_name`, `expires_at`, `auto_start`, and `profiles`.
- Each profile includes name, proxy host/port, connection method, legacy TLS flag, SNI, payload, SSH host/port/user/password.
- Keep plaintext profile credentials out of the public repository.
- The repository contains `configs/README.md` and `configs/manifest.json`; current manifest state was previously recorded as package version 0 / not published / no package file.
- The encrypted package publishing workflow is not yet implemented end-to-end.

**Credential hygiene:** a prior review flagged sample SSH credentials in the separate `pack.go` utility. Do not reproduce credentials in docs or commits. If any committed sample values were real, rotate them and replace them with dummy placeholders before public distribution. `pack.go` has its own `main()`; building the directory with `go build .` may cause duplicate-main issues. The established build command explicitly builds `main.go`.

## 6. Current daemon logging — agreed decision

The daemon stores logs in memory as `[]string`, initialized with capacity 100. `addLog()` removes the oldest entry when the slice already contains 100, then appends the new entry. Timestamps currently use `HH:mm:ss`. The log is not an unlimited persistent file.

The user has explicitly accepted this existing bounded behavior. **Do not add a 24-hour retention system or change daemon log storage merely for retention.** The 100-entry cap already prevents unbounded growth of this in-memory daemon log.

The user still wants:
- A customer-friendly Activity Log in the ordinary customer app.
- A separate technical log in the protected Dev Area.
- A clearly visible Clear Logs action.
- Customer messages should be friendly and sanitized; never reveal proxy/server addresses, SSH details, payloads, credentials, or internal tunnel terminology.
- Dev Area retains technical diagnostic detail.

Current daemon has no dedicated clear-logs API endpoint. If the Clear Logs button is to clear the daemon's source history rather than just a local UI list, a minimal authenticated/authorized API operation will be needed. Decide and design that narrowly; do not add a retention subsystem. The current status API exposes `logs` as part of the full daemon state.

## 7. Cellular signal reporting

Current `readCellularSignal()` runs:
`uqmi -d /dev/cdc-wdm0 --get-signal-info`.

If the command fails, it returns:
- bars = 0
- dBm = -120
- network type = `NO MODEM`
- carrier label = `Fiwi Signal`

For QMI, it parses `type`, `rsrp`, or `rssi`, then derives 0–4 bars from dBm thresholds. Current thresholds: >= -85: 4; >= -95: 3; >= -105: 2; <= -115: 0; otherwise 1.

The current TCL RNDIS device does not expose `/dev/cdc-wdm0`, so the daemon's QMI reader predictably returns `NO MODEM`. This is not evidence that the cellular signal itself is absent.

Agreed signal design:
- QMI modem: show actual available radio measurements and bars.
- TCL/other host-less RNDIS tether: investigate the device's own local management API for actual metrics.
- If radio metrics cannot be obtained, show a distinct unavailable-for-radio-measurement state and optionally a separate connection-quality indicator derived from real gateway reachability/stability.
- Never fabricate dBm or claim invented radio readings are real.
- A polished animated/graphical indicator is acceptable, but its label must accurately distinguish radio signal from gateway connection quality.
- User wants dBm and richer graphical indicators in the customer app when genuine readings are available.
- Preserve QMI implementation for future QMI-compatible USB modems.

The daemon status response currently returns `signal_bars`, `signal_dbm`, `network_type`, and `carrier` alongside the full DaemonState. Consider a source/availability field in a future API revision so the app can distinguish real QMI, LinkZone API, and connectivity-only status. Do not implement until the LinkZone SDK investigation is complete.

## 8. Daemon API currently present

Bound to `192.168.8.1:8080`:
- `GET /api/status`: returns DaemonState and signal fields.
- `POST /api/upload`: reads encrypted folder, decrypts/validates, writes `/etc/myvpn/active.folder`, requests engine stop, waits 500 ms, updates state and starts engine.
- `GET /api/control?action=start|stop|rotate`: control operations.

Known technical concerns to keep in view, not to expand scope unnecessarily:
- API currently has no authentication layer in the inspected source; LAN exposure and the public API surface should be reviewed before customer distribution.
- Upload stop/restart currently uses a fixed 500 ms wait; earlier context identified a stop/restart race as a pending concern. Do not assume it is fully resolved.
- Status response embeds the full daemon state and raw logs. Customer app must not display raw technical content.
- Clear Logs API does not currently exist.
- API is plain HTTP on the router LAN.
- The user's priority is a practical, simple implementation, not elaborate PKI or excessive security layers.

## 9. Build, CI, and deployment

Established AR750 MIPS build from Termux:
```sh
cd ~/myvpn-daemon
CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat \
  go build -ldflags="-s -w" -o myvpn main.go
```

A later CI workflow uses:
```sh
go test main.go main_test.go
CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat \
  go build -ldflags="-s -w" -o myvpn main.go
```

Repository has:
- `main.go`
- `main_test.go`
- `.github/workflows/go-check.yml`
- `configs/README.md`
- `configs/manifest.json`
- `pack.go` and Go module/dependency files.

Tests cover backward-compatible connection-method mapping and supported/unsupported method validation. CI was confirmed passing in the earlier handoff at run `49064709922` (tests + MIPS cross-compile). Recheck latest workflow before claiming current status.

Deployment constraints:
- User does not want firmware flashing, major restructuring, or unnecessary backups.
- Keep AR750 in place.
- Only rebuild/re-upload the daemon when a necessary daemon change is approved.
- If deployment is needed, use a simple Termux build and SCP to router `/tmp`, verify binary architecture, then replace/restart deliberately.
- The installed daemon was recently updated and confirmed working; do not replace it just for UI work.

## 10. Next work — in priority order

1. **Finish LinkZone SDK discovery without modifying router state.**
   - Download/inspect `js/sdk.js`, `js/index.js`, `js/main.js`, `js/config.js`, `js/base.js`, and referenced dependencies.
   - Identify SDK transport (XHR/AJAX endpoints, request names, response structures).
   - Find signal/RSRP/RSRQ/SINR/RSSI fields and determine whether values are available without login or after UI login.
   - Use read-only requests first; do not issue commands that change modem settings.
2. Decide whether daemon can query the LinkZone local HTTP API safely and at a modest polling interval.
3. Design a signal-source abstraction while preserving QMI for future direct USB modem hardware.
4. Keep current 100-entry in-memory log cap; no 24-hour retention change.
5. If required, add only a minimal clear-log API and corresponding app action.
6. Review API exposure/authentication and upload stop/restart behavior before customer deployment, without broad redesign.
7. Do not implement remote configuration updater until current method schema, deployment and package workflow are settled.

## 11. Current verified state versus pending

**Verified**
- AR750 + OpenWrt environment and MIPS build target.
- Daemon has explicit connection method schema and backward compatibility.
- Existing HTTP upgrade / TLS modes are present in source.
- Existing tunnel engine features listed above are in source.
- LinkZone enumerates over USB as RNDIS `usb0`.
- LinkZone gateway `192.168.1.1` is reachable.
- LinkZone HTTP management page downloads successfully.
- LinkZone JavaScript SDK contains the method names listed above.
- User reports the currently deployed gateway is active and working.

**Not yet verified / not implemented**
- Which LinkZone SDK calls return radio metrics.
- Whether signal metrics can be queried from the LinkZone without credentials/session.
- Daemon-side LinkZone signal adapter.
- Signal-source metadata in API.
- Customer Activity Log UI and sanitized event mapping.
- Clear Logs API/action.
- Remote package updater and customer apply workflow.
- Production encrypted package publication.
- Final review of API authentication and upload race.

---
**Handoff rule:** preserve the working gateway and its current HTTP-payload → 101 → SSH route. Inspect first, make the smallest necessary change, and do not claim a test or deployment occurred unless it actually did.


## 17. Recovery and subscription decisions — 2026-12-14

### Daemon recovery implementation direction

- A server profile receives one connection attempt per rotation cycle. A failed attempt advances to the next profile; there is no immediate second attempt against the same profile.
- The daemon does not probe an unrelated public destination such as `gstatic.com:80`.
- Idle transport monitoring uses the existing SSH keepalive request, with a bounded response wait. A transport failure or timeout advances to the next profile.
- Profile retry delays are interruptible by a stop request.
- Kernel congestion control remains unchanged. The observed AR750 reports CUBIC as active and only Reno/CUBIC as available; BBR and Westwood are not currently available in that kernel configuration.

### Subscription package lifecycle

- The encrypted `active.folder` package is the subscription unit. Hardware-ID binding is not part of the current design.
- Planned subscription terms are three months and six months.
- Expiration is represented by the package's `expires_at` timestamp.
- The daemon removes `/etc/myvpn/active.folder` only when it detects that the installed package has expired; there is no periodic cleanup task.
- At the expiry boundary, the daemon stops the tunnel, attempts to remove the expired package, clears the in-memory folder, and reports `EXPIRED`.
- A corrected configuration package must preserve the existing subscription expiry. Replacing configuration must not silently renew the term.
- Package issuance metadata and cryptographic issuer verification remain separate pending work. AES-GCM encryption alone is not proof of issuer authenticity when the encryption key is shared with the client application.

### Explicitly deferred

- Upload/restart sequencing and atomic installation are a separate task. The current fixed 500 ms restart delay remains unreviewed and must not be treated as reliable shutdown confirmation.
- Do not deploy this branch to the live router until the daemon tests and AR750 MIPS cross-build pass, followed by a controlled device test.
