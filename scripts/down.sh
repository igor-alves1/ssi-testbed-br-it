#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FABRIC_SAMPLES_DIR="${FABRIC_SAMPLES_DIR:-$HOME/hyperledger/fabric-samples}"
PID_DIR="$ROOT_DIR/.pids"

echo "=== Encerrando processos Node.js (Gateways e Carteira Web) ==="
if [ -d "$PID_DIR" ]; then
  for pidfile in "$PID_DIR"/*.pid; do
    [ -e "$pidfile" ] || continue
    kill "$(cat "$pidfile")" 2>/dev/null || true
    rm -f "$pidfile"
  done
fi

echo "=== Derrubando Keycloak e OpenBao ==="
cd "$ROOT_DIR/keycloak-oidc" && docker compose down -v
cd "$ROOT_DIR/openbao-kms" && docker compose down -v

echo "=== Derrubando rede Hyperledger Fabric ==="
if [ -d "$FABRIC_SAMPLES_DIR/test-network" ]; then
  cd "$FABRIC_SAMPLES_DIR/test-network" && ./network.sh down
fi

echo "Ambiente encerrado e limpo."
