#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FABRIC_SAMPLES_DIR="${FABRIC_SAMPLES_DIR:-$HOME/hyperledger/fabric-samples}"
PID_DIR="$ROOT_DIR/.pids"

echo "=== Stopping Node.js services and Cloudflared tunnels ==="
if [ -d "$PID_DIR" ]; then
  for pidfile in "$PID_DIR"/*.pid; do
    [ -e "$pidfile" ] || continue
    kill "$(cat "$pidfile")" 2>/dev/null || true
    rm -f "$pidfile"
  done
fi

pkill -f "cloudflared tunnel.*localhost:400[12]" 2>/dev/null || true
fuser -k 3001/tcp 3002/tcp 4000/tcp 4001/tcp 4002/tcp 2>/dev/null || true

echo "=== Stopping Keycloak and OpenBao containers ==="
cd "$ROOT_DIR/keycloak-oidc" && docker compose down -v 2>/dev/null || true
cd "$ROOT_DIR/openbao-kms" && docker compose down -v 2>/dev/null || true

echo "=== Tearing down Hyperledger Fabric network ==="
if [ -d "$FABRIC_SAMPLES_DIR/test-network" ]; then
  cd "$FABRIC_SAMPLES_DIR/test-network" && ./network.sh down
fi

echo "Testbed environment stopped and cleaned up."