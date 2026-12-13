#!/usr/bin/env bash
# start_tunnel.sh
# Opens a Pinggy reverse tunnel for the local Cowrie SSH listener (port 2222),
# forwarding the real client IP via the PROXY protocol (x:haproxy).
#
# NOTE: Free Pinggy tunnels expire after 60 minutes and get a new random
# public address each time you run this.
#
# Usage: ./scripts/start_tunnel.sh [local_port]

set -euo pipefail

LOCAL_PORT="${1:-2222}"

echo "[*] Starting Pinggy tunnel -> 127.0.0.1:${LOCAL_PORT} ..."
echo "[*] Note the public tcp://... address Pinggy prints below."
ssh -p 443 -R0:127.0.0.1:"${LOCAL_PORT}" -t tcp@free.pinggy.io x:haproxy
