#!/usr/bin/env bash
# SPW X-UI — One-Line Linux Installer (Ubuntu / Debian / CentOS / Rocky / Alpine)
# Repository: https://github.com/SPW-SL/SPW-XUI

set -e

REPO="SPW-SL/SPW-XUI"
INSTALL_DIR="/usr/local/spw-ui"
DATA_DIR="/etc/spw-ui"
LOG_DIR="/var/log/spw-ui"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;36m'
PLAIN='\033[0m'

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Error:${PLAIN} This installer must be run as root (sudo)."
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo -e "${RED}Unsupported CPU architecture: ${ARCH_RAW}${PLAIN}"
    exit 1
    ;;
esac

echo -e "${BLUE}==> Installing system prerequisites (curl, tar, ca-certificates, socat)...${PLAIN}"
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl tar unzip socat ca-certificates
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q curl tar unzip socat ca-certificates
elif command -v yum >/dev/null 2>&1; then
  yum install -y -q curl tar unzip socat ca-certificates
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache curl tar unzip socat ca-certificates bash
fi

mkdir -p "$INSTALL_DIR/bin" "$DATA_DIR" "$LOG_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

TARBALL_URL="https://github.com/${REPO}/releases/latest/download/spw-ui-linux-${ARCH}.tar.gz"
echo -e "${BLUE}==> Downloading SPW X-UI (${ARCH}) release from ${REPO}...${PLAIN}"

if curl -fsSL "$TARBALL_URL" -o "$TMP_DIR/spw-ui.tar.gz"; then
  tar -xzf "$TMP_DIR/spw-ui.tar.gz" -C "$TMP_DIR"
  systemctl stop spw-ui >/dev/null 2>&1 || true
  install -m 0755 "$TMP_DIR/spw-ui" "$INSTALL_DIR/spw-ui"
  install -m 0755 "$TMP_DIR/spw-ui.sh" "/usr/bin/spw-ui"
else
  echo -e "${YELLOW}Release tarball not found; building SPW X-UI from source...${PLAIN}"
  if ! command -v go >/dev/null 2>&1; then
    curl -fsSL "https://go.dev/dl/go1.23.6.linux-${ARCH}.tar.gz" -o "$TMP_DIR/go.tgz"
    tar -xzf "$TMP_DIR/go.tgz" -C "$TMP_DIR"
    export PATH="$TMP_DIR/go/bin:$PATH"
  fi
  curl -fsSL "https://github.com/${REPO}/archive/refs/heads/main.tar.gz" -o "$TMP_DIR/src.tgz"
  tar -xzf "$TMP_DIR/src.tgz" -C "$TMP_DIR"
  SRC_SUB="$(find "$TMP_DIR" -maxdepth 1 -type d -name 'SPW-XUI-*' | head -n 1)"
  (cd "$SRC_SUB" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$TMP_DIR/spw-ui" ./cmd/spw-ui)
  systemctl stop spw-ui >/dev/null 2>&1 || true
  install -m 0755 "$TMP_DIR/spw-ui" "$INSTALL_DIR/spw-ui"
  install -m 0755 "$SRC_SUB/scripts/spw-ui.sh" "/usr/bin/spw-ui"
fi

# Create convenient `x-ui` symlink ONLY if another x-ui panel isn't already installed
if [[ ! -e /usr/bin/x-ui ]]; then
  ln -s /usr/bin/spw-ui /usr/bin/x-ui
fi

echo -e "${BLUE}==> Installing latest official Xray-Core...${PLAIN}"
"$INSTALL_DIR/spw-ui" xray-install --version latest

IS_FIRST_INSTALL=0
if [[ ! -f "$DATA_DIR/spw-ui.db" ]] || [[ "$1" != "--update" && ! -f /etc/systemd/system/spw-ui.service ]]; then
  IS_FIRST_INSTALL=1
fi

cat > /etc/systemd/system/spw-ui.service << 'EOF'
[Unit]
Description=SPW X-UI — Advanced Xray Control Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/usr/local/spw-ui
ExecStart=/usr/local/spw-ui/spw-ui run
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

RAND_STR() {
  tr -dc 'a-zA-Z0-9' </dev/urandom | head -c "$1" || true
}

if [[ "$IS_FIRST_INSTALL" -eq 1 && "$1" != "--update" ]]; then
  INIT_USER="admin"
  INIT_PASS="$(RAND_STR 12)"
  INIT_PORT=$((RANDOM % 30000 + 20000))
  INIT_PATH="/$(RAND_STR 8)/"

  "$INSTALL_DIR/spw-ui" setting --username "$INIT_USER" --password "$INIT_PASS" --port "$INIT_PORT" --webBasePath "$INIT_PATH" >/dev/null
  SERVER_IP="$(curl -fsSL -4 --max-time 5 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"

  systemctl daemon-reload
  systemctl enable --now spw-ui

  echo ""
  echo -e "${GREEN}============================================================${PLAIN}"
  echo -e "   ${GREEN}SPW X-UI Installed & Started Successfully!${PLAIN}"
  echo -e "${GREEN}============================================================${PLAIN}"
  echo -e "   Panel URL      : ${YELLOW}http://${SERVER_IP}:${INIT_PORT}${INIT_PATH}${PLAIN}"
  echo -e "   Username       : ${GREEN}${INIT_USER}${PLAIN}"
  echo -e "   Password       : ${GREEN}${INIT_PASS}${PLAIN}"
  echo -e "   CLI Menu       : Type ${BLUE}spw-ui${PLAIN} anywhere in your terminal"
  echo -e "${GREEN}============================================================${PLAIN}"
else
  systemctl daemon-reload
  systemctl enable --now spw-ui
  systemctl restart spw-ui
  echo -e "${GREEN}SPW X-UI updated and restarted successfully! Run 'spw-ui' to manage.${PLAIN}"
fi
