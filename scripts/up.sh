#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FABRIC_SAMPLES_DIR="${FABRIC_SAMPLES_DIR:-$HOME/hyperledger/fabric-samples}"
TEST_NETWORK_DIR="$FABRIC_SAMPLES_DIR/test-network"
LOG_DIR="$ROOT_DIR/.logs"
PID_DIR="$ROOT_DIR/.pids"

APP_ONLY=false
ENABLE_TUNNELS="${ENABLE_TUNNELS:-true}"

for arg in "$@"; do
  case "$arg" in
    --app-only)
      APP_ONLY=true
      ;;
    --no-tunnels)
      ENABLE_TUNNELS=false
      ;;
  esac
done

mkdir -p "$LOG_DIR" "$PID_DIR"

stop_pidfile() {
  local name="$1"
  local pidfile="$PID_DIR/${name}.pid"
  if [ -f "$pidfile" ]; then
    kill "$(cat "$pidfile")" 2>/dev/null || true
    rm -f "$pidfile"
  fi
}

extract_tunnel_url() {
  local logfile="$1"
  local url=""
  for _ in $(seq 1 30); do
    if [ -f "$logfile" ]; then
      url="$(grep -oE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' "$logfile" | head -n 1 || true)"
      if [ -n "$url" ]; then
        echo "$url"
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}

if [ "$APP_ONLY" = false ]; then
  if [ ! -d "$TEST_NETWORK_DIR" ]; then
    echo "Error: test-network directory not found at $TEST_NETWORK_DIR"
    echo "Set FABRIC_SAMPLES_DIR pointing to your fabric-samples installation."
    exit 1
  fi

  echo "=== [0/7] Cleaning up previous Node.js processes and HTTPS tunnels ==="
  for svc in ssi-app vdr-brasil vdr-italia tunnel-issuer tunnel-verifier; do
    stop_pidfile "$svc"
  done
  pkill -f "cloudflared tunnel.*localhost:400[12]" 2>/dev/null || true
  fuser -k 3001/tcp 3002/tcp 4000/tcp 4001/tcp 4002/tcp 2>/dev/null || true

  echo "=== [1/7] Starting Hyperledger Fabric network (Org1 Brazil & Org2 Italy) ==="
  cd "$TEST_NETWORK_DIR"
  ./network.sh down
  ./network.sh up createChannel -ca

  echo "=== [2/7] Deploying chaincodes 'didregistry' and 'auditlogs' ==="
  ./network.sh deployCC -ccn didregistry -ccp "$ROOT_DIR/did-registry-cc" -ccl go
  ./network.sh deployCC -ccn auditlogs -ccp "$ROOT_DIR/audit-logs-cc" -ccl go

  echo "=== [3/7] Starting Keycloak OIDC and OpenBao KMS ==="
  cd "$ROOT_DIR/keycloak-oidc"
  docker rm -f keycloak-ssi 2>/dev/null || true
  docker compose down -v 2>/dev/null || true
  docker compose up -d

  cd "$ROOT_DIR/openbao-kms"
  docker rm -f openbao-ssi 2>/dev/null || true
  docker compose down -v 2>/dev/null || true
  docker compose up -d

  echo "Waiting for OpenBao (:8200)..."
  until curl -sf http://localhost:8200/v1/sys/health > /dev/null; do sleep 1; done

  echo "=== [4/7] Provisioning Transit engine and Ed25519 key in OpenBao ==="
  curl -sf -X POST "http://localhost:8200/v1/sys/mounts/transit" \
    -H "X-Vault-Token: openbao-root-ssi" \
    -H "Content-Type: application/json" \
    -d '{"type": "transit"}' > /dev/null || true

  curl -sf -X POST "http://localhost:8200/v1/transit/keys/uff-issuer-key" \
    -H "X-Vault-Token: openbao-root-ssi" \
    -H "Content-Type: application/json" \
    -d '{"type": "ed25519"}' > /dev/null

  echo "Waiting for Keycloak Realm 'testbed-br-it' import (:8080)..."
  until curl -sf http://localhost:8080/auth/realms/testbed-br-it > /dev/null; do sleep 2; done

  echo "=== [5/7] Building and starting VDR & Audit Gateways (:3001 and :3002) ==="
  cd "$ROOT_DIR/did-vdr-gateway"
  npm install --silent
  npm run build

  FABRIC_NETWORK_DIR="$TEST_NETWORK_DIR" PORT=3001 MSP_ID=Org1MSP ORG_DOMAIN=org1.example.com PEER_ENDPOINT=localhost:7051 \
    node dist/app.js > "$LOG_DIR/vdr-brasil.log" 2>&1 &
  echo $! > "$PID_DIR/vdr-brasil.pid"

  FABRIC_NETWORK_DIR="$TEST_NETWORK_DIR" PORT=3002 MSP_ID=Org2MSP ORG_DOMAIN=org2.example.com PEER_ENDPOINT=localhost:9051 \
    node dist/app.js > "$LOG_DIR/vdr-italia.log" 2>&1 &
  echo $! > "$PID_DIR/vdr-italia.pid"

  echo "Verifying VDR Gateway gRPC/TLS connectivity with Hyperledger Fabric..."
  until curl -sf http://localhost:3001/1.0/audit-logs > /dev/null; do sleep 1; done
  until curl -sf http://localhost:3002/1.0/audit-logs > /dev/null; do sleep 1; done
else
  echo "=== [--app-only Mode] Restarting HTTPS tunnels and ssi-testbed-app only ==="
  for svc in ssi-app tunnel-issuer tunnel-verifier; do
    stop_pidfile "$svc"
  done
  pkill -f "cloudflared tunnel.*localhost:400[12]" 2>/dev/null || true
  fuser -k 4000/tcp 4001/tcp 4002/tcp 2>/dev/null || true
fi

ISSUER_PUBLIC_URL="http://localhost:4001"
VERIFIER_PUBLIC_URL="http://localhost:4002"

echo "=== [6/7] Opening public HTTPS tunnels (OpenID4VCI & OpenID4VP) ==="
if [ "$ENABLE_TUNNELS" = true ] && command -v cloudflared >/dev/null 2>&1; then
  rm -f "$LOG_DIR/tunnel-issuer.log" "$LOG_DIR/tunnel-verifier.log"

  cloudflared tunnel --no-autoupdate --url http://localhost:4001 > "$LOG_DIR/tunnel-issuer.log" 2>&1 &
  echo $! > "$PID_DIR/tunnel-issuer.pid"

  cloudflared tunnel --no-autoupdate --url http://localhost:4002 > "$LOG_DIR/tunnel-verifier.log" 2>&1 &
  echo $! > "$PID_DIR/tunnel-verifier.pid"

  echo "Waiting for Cloudflare HTTPS tunnel URL allocation..."
  ISSUER_PUBLIC_URL="$(extract_tunnel_url "$LOG_DIR/tunnel-issuer.log")" || {
    echo "Error: Failed to allocate Issuer (:4001) tunnel URL. Check $LOG_DIR/tunnel-issuer.log"
    exit 1
  }
  VERIFIER_PUBLIC_URL="$(extract_tunnel_url "$LOG_DIR/tunnel-verifier.log")" || {
    echo "Error: Failed to allocate Verifier (:4002) tunnel URL. Check $LOG_DIR/tunnel-verifier.log"
    exit 1
  }
  echo " - Issuer Tunnel (BR):   $ISSUER_PUBLIC_URL"
  echo " - Verifier Tunnel (IT): $VERIFIER_PUBLIC_URL"
else
  echo "Notice: 'cloudflared' not installed or disabled (--no-tunnels). Falling back to localhost."
fi

echo "=== [7/7] Building and starting SSI Agents & Dual-Mode Portal (:4000) ==="
cd "$ROOT_DIR/ssi-testbed-app"
npm install --silent
npx tsc

ISSUER_PUBLIC_URL="$ISSUER_PUBLIC_URL" \
VERIFIER_PUBLIC_URL="$VERIFIER_PUBLIC_URL" \
KEYCLOAK_CLIENT_SECRET="testbed-verifier-secret-2026" \
  node dist/server.js > "$LOG_DIR/ssi-app.log" 2>&1 &
echo $! > "$PID_DIR/ssi-app.pid"

until curl -sf http://localhost:4000/wallet/state > /dev/null; do sleep 1; done

echo ""
echo "=========================================================================="
echo " Binational SSI Testbed (Brazil <-> Italy) is LIVE and ready!"
echo " - Dual-Mode Web Portal:   http://localhost:4000"
echo " - Public Issuer (UFF):    $ISSUER_PUBLIC_URL"
echo " - Public Verifier (IT):   $VERIFIER_PUBLIC_URL"
echo " - Keycloak Admin Console: http://localhost:8080/auth (admin / admin)"
echo " - UFF Test Student Login: 20261042 / uff123"
echo " - Live Protocol Logs:     tail -f $LOG_DIR/ssi-app.log"
echo "=========================================================================="