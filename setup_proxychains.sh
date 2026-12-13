#!/usr/bin/env bash
# setup_proxychains.sh
# Installs and configures Tor + proxychains4 so SSH test traffic against
# YOUR OWN honeypot can be routed through different exit nodes.
#
# Only use this against systems you own or are authorized to test.
#
# Usage: sudo ./scripts/setup_proxychains.sh

set -euo pipefail

if [ "$EUID" -ne 0 ]; then
  echo "[!] Please run as root (sudo ./scripts/setup_proxychains.sh)"
  exit 1
fi

echo "[*] Updating package lists..."
apt update

echo "[*] Installing tor and proxychains4..."
apt install -y tor proxychains4

echo "[*] Enabling and starting the tor service..."
systemctl enable tor
systemctl start tor
systemctl status tor --no-pager || true

PC_CONF="/etc/proxychains4.conf"
EXAMPLE_CONF="$(dirname "$0")/../config/proxychains4.conf.example"

if [ -f "$PC_CONF" ]; then
  if ! grep -q "^socks5 127.0.0.1 9050" "$PC_CONF" && ! grep -q "^socks4 *127.0.0.1 9050" "$PC_CONF"; then
    echo "[*] Backing up existing $PC_CONF to ${PC_CONF}.bak"
    cp "$PC_CONF" "${PC_CONF}.bak"
    echo "[*] Appending Tor SOCKS5 proxy entry..."
    {
      echo ""
      echo "# Added by setup_proxychains.sh - route through local Tor"
      echo "socks5 127.0.0.1 9050"
    } >> "$PC_CONF"
  else
    echo "[*] $PC_CONF already points at the local Tor SOCKS port, leaving as-is."
  fi
else
  echo "[!] $PC_CONF not found, copying example config..."
  cp "$EXAMPLE_CONF" "$PC_CONF"
fi

echo
echo "[*] Done. Verify Tor is active:"
echo "    systemctl status tor"
echo
echo "[*] Then connect to YOUR OWN honeypot through the proxy chain, e.g.:"
echo "    proxychains4 ssh -p <port> <username>@<your-honeypot-ip>"
