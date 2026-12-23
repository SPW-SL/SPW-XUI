#!/usr/bin/env bash
# SPW X-UI — Interactive Linux Terminal Management Menu (`spw-ui`)

set -e

BIN="/usr/local/spw-ui/spw-ui"
SERVICE="spw-ui"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;36m'
PLAIN='\033[0m'

# Forward direct CLI subcommands straight to the Go binary
if [[ $# -gt 0 ]]; then
  exec "$BIN" "$@"
fi

if [[ $EUID -ne 0 ]]; then
  echo -e "${RED}Error:${PLAIN} Please run spw-ui as root (sudo spw-ui)."
  exit 1
fi

service_status() {
  if systemctl is-active --quiet "$SERVICE"; then
    echo -e "${GREEN}Running${PLAIN}"
  else
    echo -e "${RED}Stopped${PLAIN}"
  fi
}

enable_bbr() {
  if grep -q "net.ipv4.tcp_congestion_control=bbr" /etc/sysctl.conf 2>/dev/null; then
    echo -e "${GREEN}TCP BBR is already enabled!${PLAIN}"
    return
  fi
  echo "net.core.default_qdisc=fq" >> /etc/sysctl.conf
  echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf
  sysctl -p
  echo -e "${GREEN}TCP BBR enabled successfully!${PLAIN}"
}

update_panel() {
  echo -e "${BLUE}Updating SPW X-UI from GitHub (SPW-SL/SPW-XUI)...${PLAIN}"
  bash <(curl -fsSL https://raw.githubusercontent.com/SPW-SL/SPW-XUI/main/install.sh) --update
}

uninstall_panel() {
  read -rp "Are you sure you want to uninstall SPW X-UI? [y/N]: " yn
  if [[ ! "$yn" =~ ^[Yy]$ ]]; then
    return
  fi
  systemctl stop "$SERVICE" || true
  systemctl disable "$SERVICE" || true
  rm -f /etc/systemd/system/spw-ui.service
  systemctl daemon-reload
  rm -rf /usr/local/spw-ui /usr/bin/spw-ui
  if [[ -L /usr/bin/x-ui ]] && [[ "$(readlink /usr/bin/x-ui)" == "/usr/bin/spw-ui" ]]; then
    rm -f /usr/bin/x-ui
  fi
  read -rp "Also delete /etc/spw-ui database & certificates? [y/N]: " del_db
  if [[ "$del_db" =~ ^[Yy]$ ]]; then
    rm -rf /etc/spw-ui /var/log/spw-ui
  fi
  echo -e "${GREEN}SPW X-UI uninstalled.${PLAIN}"
  exit 0
}

show_menu() {
  clear
  VER=$("$BIN" version 2>/dev/null || echo "SPW X-UI")
  echo -e "${BLUE}====================================================${PLAIN}"
  echo -e "   ${GREEN}${VER}${PLAIN} — Linux Management CLI"
  echo -e "   Repository : https://github.com/SPW-SL/SPW-XUI"
  echo -e "   Status     : $(service_status)"
  echo -e "${BLUE}====================================================${PLAIN}"
  echo -e "  ${GREEN}1.${PLAIN} Show Current Panel Settings & Access Info"
  echo -e "  ${GREEN}2.${PLAIN} Reset Admin Username & Password"
  echo -e "  ${GREEN}3.${PLAIN} Change Panel Listening Port"
  echo -e "  ${GREEN}4.${PLAIN} Change / Reset Secret Web BasePath"
  echo -e "  ${GREEN}5.${PLAIN} Disable 2FA Authenticator"
  echo -e "----------------------------------------------------"
  echo -e "  ${GREEN}6.${PLAIN} Start SPW X-UI"
  echo -e "  ${GREEN}7.${PLAIN} Stop SPW X-UI"
  echo -e "  ${GREEN}8.${PLAIN} Restart SPW X-UI"
  echo -e "  ${GREEN}9.${PLAIN} View Live Panel Logs (journalctl)"
  echo -e "----------------------------------------------------"
  echo -e "  ${GREEN}10.${PLAIN} Install / Update Xray-Core Binary"
  echo -e "  ${GREEN}11.${PLAIN} Issue Let's Encrypt SSL Certificate"
  echo -e "  ${GREEN}12.${PLAIN} Generate 10-Year Self-Signed SSL Certificate"
  echo -e "  ${GREEN}13.${PLAIN} Migrate / Import Existing 3x-ui Database"
  echo -e "  ${GREEN}14.${PLAIN} Enable Linux TCP BBR Acceleration"
  echo -e "  ${GREEN}15.${PLAIN} Update SPW X-UI to Latest Release"
  echo -e "  ${GREEN}16.${PLAIN} Uninstall SPW X-UI"
  echo -e "  ${GREEN}0.${PLAIN} Exit"
  echo -e "${BLUE}====================================================${PLAIN}"
  read -rp "Select an option [0-16]: " choice

  case "$choice" in
    1)
      echo ""
      "$BIN" setting --show
      ;;
    2)
      read -rp "New Admin Username: " u
      read -rsp "New Admin Password: " p
      echo ""
      "$BIN" setting --username "$u" --password "$p"
      ;;
    3)
      read -rp "New Listening Port [1-65535]: " pt
      "$BIN" setting --port "$pt"
      systemctl restart "$SERVICE"
      echo -e "${GREEN}Port updated and service restarted.${PLAIN}"
      ;;
    4)
      read -rp "New Web BasePath (e.g. / or /spwpanel/): " bp
      "$BIN" setting --webBasePath "$bp"
      ;;
    5)
      "$BIN" setting --disable-totp
      ;;
    6)
      systemctl start "$SERVICE"
      echo -e "${GREEN}SPW X-UI started.${PLAIN}"
      ;;
    7)
      systemctl stop "$SERVICE"
      echo -e "${YELLOW}SPW X-UI stopped.${PLAIN}"
      ;;
    8)
      systemctl restart "$SERVICE"
      echo -e "${GREEN}SPW X-UI restarted.${PLAIN}"
      ;;
    9)
      journalctl -u "$SERVICE" -n 80 -f
      ;;
    10)
      read -rp "Xray-core tag (press Enter for 'latest'): " xver
      "$BIN" xray-install --version "${xver:-latest}"
      systemctl restart "$SERVICE"
      ;;
    11)
      read -rp "Domain name: " dom
      read -rp "Email (optional): " em
      read -rp "Cloudflare DNS API Token (leave blank for standalone port 80): " cft
      "$BIN" ssl --mode letsencrypt --domain "$dom" --email "$em" --cf-token "$cft" --apply
      systemctl restart "$SERVICE"
      ;;
    12)
      read -rp "Domain or Server IP: " dom
      "$BIN" ssl --mode self-signed --domain "${dom:-spw-ui.local}" --apply
      systemctl restart "$SERVICE"
      ;;
    13)
      read -rp "Path to 3x-ui x-ui.db [/etc/x-ui/x-ui.db]: " dbp
      "$BIN" migrate --from "${dbp:-/etc/x-ui/x-ui.db}"
      systemctl restart "$SERVICE"
      ;;
    14)
      enable_bbr
      ;;
    15)
      update_panel
      ;;
    16)
      uninstall_panel
      ;;
    0)
      exit 0
      ;;
    *)
      echo -e "${RED}Invalid selection.${PLAIN}"
      ;;
  esac
  echo ""
  read -rp "Press Enter to return to menu..." _
}

while true; do
  show_menu
done
