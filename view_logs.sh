#!/usr/bin/env bash
# view_logs.sh
# Convenience wrapper to tail the live Cowrie JSON event log.
#
# Usage: ./scripts/view_logs.sh [path-to-cowrie.json]

set -euo pipefail

LOG_PATH="${1:-$HOME/cowrie/var/log/cowrie/cowrie.json}"

if [ ! -f "$LOG_PATH" ]; then
  echo "[!] Log file not found at: $LOG_PATH"
  echo "    Pass the correct path as an argument, e.g.:"
  echo "    ./scripts/view_logs.sh /home/cowrie/cowrie/var/log/cowrie/cowrie.json"
  exit 1
fi

echo "[*] Tailing $LOG_PATH (Ctrl+C to stop)..."
tail -f "$LOG_PATH"
