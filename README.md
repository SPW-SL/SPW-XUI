# SPW X-UI

[![CI](https://github.com/SPW-SL/SPW-XUI/actions/workflows/ci.yml/badge.svg)](https://github.com/SPW-SL/SPW-XUI/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/SPW-SL/SPW-XUI?color=10b981)](https://github.com/SPW-SL/SPW-XUI/releases)
[![Go](https://img.shields.io/badge/Go-1.23+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**SPW X-UI** is a fast, single-binary, zero-CGO **Xray-core Management & Analytics Panel** written in Go with an embedded modern dark-mode Web UI. Designed for Ubuntu, Debian, CentOS/Rocky, Alpine Linux, and Docker (`amd64` & `arm64`), it combines full multi-protocol Xray tunnel management with **native per-client SNI/DNS website activity analytics**, multi-format subscriptions, offline vector QR generation, and 1-click migration from `3x-ui`.

---

## Quick One-Line Install (Linux `amd64` / `arm64`)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/SPW-SL/SPW-XUI/main/install.sh)
```

Once installed, open the printed URL or run **`spw-ui`** anywhere in your SSH terminal to open the interactive management menu.

---

## Key Features

### 1. Full Protocol, Transport & Security Matrix
- **Protocols**: `VLESS` (`xtls-rprx-vision`), `VMess`, `Trojan`, `Shadowsocks` (Classic AEAD + **Shadowsocks 2022 Blake3**), `Mixed` (SOCKS5 + HTTP), `WireGuard`, and `Dokodemo-Door`.
- **Transports**: `TCP` (Raw & HTTP Host Header obfuscation for ISP/SNI packages), `WebSocket (WS)`, `gRPC` (Gun & MultiMode), `HTTPUpgrade`, and `XHTTP / SplitHTTP`.
- **Security**: `XTLS-Reality` (with 1-click RFC 7748 X25519 keypair & ShortID generator), `TLS` (ALPN & uTLS browser fingerprint spoofing), and `External / Bug-Host` + Public Port overrides for CDN setups.

### 2. Advanced Client, Quota & Subscription Engine
- **Real-Time Traffic Accounting**: Polls Xray's gRPC `StatsService` every 10 seconds for accurate per-client and per-inbound upload/download counters.
- **Smart Expiry Modes**: Unlimited, fixed calendar date, or **Start-on-First-Use** (countdown begins only when the client sends their first byte of traffic), plus periodic N-day automatic traffic resets.
- **Online IP Detection**: Live green `Online` indicator showing active client IPs per user.
- **Unified Multi-Format Subscriptions (`/sub/{subId}`)**:
  - Auto-detects client apps via `User-Agent` or `?format=`:
    - **V2Ray / v2rayNG / Hiddify / Shadowrocket / NekoBox** (Base64 URI list + `Subscription-Userinfo` quota/expiry headers)
    - **Clash Meta (Mihomo) / Stash** (`?format=clash` YAML)
    - **Sing-box** (`?format=singbox` JSON)
    - **Web Browsers** (Rich dark-mode HTML Client Subscription Portal with live usage bar and copy buttons)
- **100% Offline Vector SVG QR Codes**: Renders scannable SVG QR codes locally inside the Go binary — never leaks private `vless://` or `2FA` keys to external internet QR APIs.

### 3. Native Client Website / SNI Activity Tracker
- Passively indexes Xray `access.log` in real time using three-layer domain resolution (direct proxy hostname, Xray DNS cache correlation, and microsecond-paired Xray router SNI DNS lookups).
- Per-client website visit history, top 25 websites ranking chart, live real-time connection stream, DNS/OS background ping noise filter, automatic 30-day SQLite retention, in-place 25 MB log truncation, and **1-click CSV export**.

### 4. Routing, Adblock & Cloudflare WARP
- Built-in toggles for **BitTorrent / P2P blocking** (prevents VPS DMCA complaints), **Private LAN IP SSRF blocking** (`geoip:private`), and **Ad/Tracker blocking** (`geosite:category-ads-all`).
- **Cloudflare WARP WireGuard Outbound**: Route specific `geosite:` or custom domains (e.g. `geosite:openai`, `geosite:netflix`) through WARP while keeping normal traffic direct.

### 5. Security, SSL, Telegram Bot & 1-Click `3x-ui` Migration
- **Panel Hardening**: PBKDF2-HMAC-SHA256 passwords, **RFC 6238 TOTP 2FA Authenticator**, IP brute-force rate limiting, and dynamic **Secret Web BasePath** (returns `404` on `/` while keeping `/sub/` active).
- **SSL Certificate Manager**: 1-click **Let's Encrypt** (`acme.sh` HTTP-80 standalone or Cloudflare DNS-01 API Token) and instant **10-Year ECDSA Self-Signed** certificates.
- **Telegram Bot**: Login alerts, quota/expiry notifications, and scheduled automated `.db` SQLite backups delivered directly to your Telegram chat.
- **1-Click `3x-ui` Importer**: Upload any `x-ui.db` in the Web UI (or run `spw-ui migrate --from /etc/x-ui/x-ui.db`) to import all existing inbounds, Reality keys, clients, and traffic counters automatically.

---

## Docker Deployment

```bash
git clone https://github.com/SPW-SL/SPW-XUI.git
cd SPW-XUI
docker compose up -d --build
```

Default credentials on fresh manual/Docker startup (before changing in Settings or via CLI):
- **Port**: `2053`
- **Username**: `admin`
- **Password**: `admin`

Reset or inspect settings anytime:
```bash
docker exec -it spw-xui spw-ui setting --show
docker exec -it spw-xui spw-ui setting --username admin --password YourStrongPassword --port 2053
```

---

## Linux Terminal CLI (`spw-ui`)

Run `spw-ui` as root for the interactive menu, or pass subcommands directly:

```bash
spw-ui                                                  # Launch interactive 0-16 management menu
spw-ui setting --show                                   # Display panel port, base path & status
spw-ui setting --username spw --password NewPassword    # Reset admin credentials
spw-ui setting --port 8443 --webBasePath /secret/       # Update panel port & secret URL path
spw-ui setting --disable-totp                           # Emergency 2FA reset
spw-ui migrate --from /etc/x-ui/x-ui.db                 # Import existing 3x-ui database
spw-ui xray-install --version latest                    # Install or update Xray-core binary
spw-ui reality                                          # Generate X25519 Reality keypair & shortId
```

---

## Building from Source

Requires Go 1.22+ (`CGO_ENABLED=0` — pure Go, zero C compiler required):

```bash
git clone https://github.com/SPW-SL/SPW-XUI.git
cd SPW-XUI
CGO_ENABLED=0 go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o spw-ui ./cmd/spw-ui
```

---

## License

Released under the [MIT License](LICENSE) by **SPW-SL**.
