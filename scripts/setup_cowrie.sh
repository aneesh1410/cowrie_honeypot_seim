#!/usr/bin/env bash
# setup_cowrie.sh
# Automates the Cowrie honeypot install steps from docs/SETUP.md.
# Run as a regular sudo-capable user (NOT as root, NOT as the cowrie user).
#
# Usage: ./scripts/setup_cowrie.sh

set -euo pipefail

echo "[*] Updating system packages..."
sudo apt update
sudo apt upgrade -y

echo "[*] Installing dependencies..."
sudo apt install -y git python3 python3-venv python3-pip libffi-dev build-essential || true
# libssl-dev is named differently or already present on some distros/releases;
# don't fail the whole script if it's unavailable.
sudo apt install -y libssl-dev || echo "[!] libssl-dev not available, continuing..."

if ! id "cowrie" &>/dev/null; then
  echo "[*] Creating dedicated 'cowrie' user..."
  sudo adduser --disabled-password --gecos "" cowrie
else
  echo "[*] User 'cowrie' already exists, skipping."
fi

echo "[*] Cloning and installing Cowrie as the 'cowrie' user..."
sudo -u cowrie -H bash -c '
  cd ~
  if [ ! -d cowrie ]; then
    git clone https://github.com/cowrie/cowrie.git
  fi
  cd cowrie
  python3 -m venv cowrie-env
  source cowrie-env/bin/activate
  python -m pip install --upgrade pip
  pip install -e .
  if [ ! -f etc/userdb.txt ]; then
    cp src/cowrie/data/etc/userdb.example etc/userdb.txt
    echo "[*] Created etc/userdb.txt - edit it to set your honeypot credentials."
  fi
'

echo "[*] Done. Next steps:"
echo "    1. Copy config/cowrie.cfg.example to /home/cowrie/cowrie/etc/cowrie.cfg"
echo "       and adjust listen_endpoints as needed."
echo "    2. sudo su - cowrie"
echo "    3. cd cowrie && source cowrie-env/bin/activate && cowrie start"
