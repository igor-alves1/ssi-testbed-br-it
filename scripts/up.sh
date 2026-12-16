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
    echo "Erro: Diretório test-network não encontrado em $TEST_NETWORK_DIR"
    echo "Defina FABRIC_SAMPLES_DIR apontando para sua instalação do fabric-samples."
    exit 1
  fi

  echo "=== [0/7] Limpando processos Node.js e túneis anteriores ==="
  for svc in ssi-app vdr-brasil vdr-italia tunnel-issuer tunnel-verifier; do
    stop_pidfile "$svc"
  done
  pkill -f "cloudflared tunnel.*localhost:400[12]" 2>/dev/null || true
  fuser -k 3001/tcp 3002/tcp 4000/tcp 4001/tcp 4002/tcp 2>/dev/null || true

  echo "=== [1/7] Subindo rede Hyperledger Fabric (Org1 Brasil & Org2 Itália) ==="
  cd "$TEST_NETWORK_DIR"
  ./network.sh down
  ./network.sh up createChannel -ca

  echo "=== [2/7] Implantando chaincodes 'didregistry' e 'auditlogs' ==="
  ./network.sh deployCC -ccn didregistry -ccp "$ROOT_DIR/did-registry-cc" -ccl go
  ./network.sh deployCC -ccn auditlogs -ccp "$ROOT_DIR/audit-logs-cc" -ccl go

  echo "=== [3/7] Subindo Keycloak OIDC e OpenBao KMS ==="
  cd "$ROOT_DIR/keycloak-oidc"
  docker rm -f keycloak-ssi 2>/dev/null || true
  docker compose down -v 2>/dev/null || true
  docker compose up -d

  cd "$ROOT_DIR/openbao-kms"
  docker rm -f openbao-ssi 2>/dev/null || true
  docker compose down -v 2>/dev/null || true
  docker compose up -d

  echo "Aguardando OpenBao (:8200)..."
  until curl -sf http://localhost:8200/v1/sys/health > /dev/null; do sleep 1; done

  echo "=== [4/7] Configurando motor Transit e chave Ed25519 no OpenBao ==="
  curl -sf -X POST "http://localhost:8200/v1/sys/mounts/transit" \
    -H "X-Vault-Token: openbao-root-ssi" \
    -H "Content-Type: application/json" \
    -d '{"type": "transit"}' > /dev/null || true

  curl -sf -X POST "http://localhost:8200/v1/transit/keys/uff-issuer-key" \
    -H "X-Vault-Token: openbao-root-ssi" \
    -H "Content-Type: application/json" \
    -d '{"type": "ed25519"}' > /dev/null

  echo "Aguardando importação do Realm 'testbed-br-it' no Keycloak (:8080)..."
  until curl -sf http://localhost:8080/auth/realms/testbed-br-it > /dev/null; do sleep 2; done

  echo "=== [5/7] Compilando e iniciando VDR & Audit Gateways (:3001 e :3002) ==="
  cd "$ROOT_DIR/did-vdr-gateway"
  npm install --silent
  npm run build

  FABRIC_NETWORK_DIR="$TEST_NETWORK_DIR" PORT=3001 MSP_ID=Org1MSP ORG_DOMAIN=org1.example.com PEER_ENDPOINT=localhost:7051 \
    node dist/app.js > "$LOG_DIR/vdr-brasil.log" 2>&1 &
  echo $! > "$PID_DIR/vdr-brasil.pid"

  FABRIC_NETWORK_DIR="$TEST_NETWORK_DIR" PORT=3002 MSP_ID=Org2MSP ORG_DOMAIN=org2.example.com PEER_ENDPOINT=localhost:9051 \
    node dist/app.js > "$LOG_DIR/vdr-italia.log" 2>&1 &
  echo $! > "$PID_DIR/vdr-italia.pid"

  echo "Validando conexão gRPC/TLS dos VDR Gateways com o Fabric..."
  until curl -sf http://localhost:3001/1.0/audit-logs > /dev/null; do sleep 1; done
  until curl -sf http://localhost:3002/1.0/audit-logs > /dev/null; do sleep 1; done
else
  echo "=== [Modo --app-only] Reiniciando apenas túneis HTTPS e ssi-testbed-app ==="
  for svc in ssi-app tunnel-issuer tunnel-verifier; do
    stop_pidfile "$svc"
  done
  pkill -f "cloudflared tunnel.*localhost:400[12]" 2>/dev/null || true
  fuser -k 4000/tcp 4001/tcp 4002/tcp 2>/dev/null || true
fi

ISSUER_PUBLIC_URL="http://localhost:4001"
VERIFIER_PUBLIC_URL="http://localhost:4002"

echo "=== [6/7] Configurando túneis HTTPS públicos (OpenID4VCI & OpenID4VP) ==="
if [ "$ENABLE_TUNNELS" = true ] && command -v cloudflared >/dev/null 2>&1; then
  rm -f "$LOG_DIR/tunnel-issuer.log" "$LOG_DIR/tunnel-verifier.log"

  cloudflared tunnel --no-autoupdate --url http://localhost:4001 > "$LOG_DIR/tunnel-issuer.log" 2>&1 &
  echo $! > "$PID_DIR/tunnel-issuer.pid"

  cloudflared tunnel --no-autoupdate --url http://localhost:4002 > "$LOG_DIR/tunnel-verifier.log" 2>&1 &
  echo $! > "$PID_DIR/tunnel-verifier.pid"

  echo "Aguardando alocação das URLs HTTPS na Cloudflare..."
  ISSUER_PUBLIC_URL="$(extract_tunnel_url "$LOG_DIR/tunnel-issuer.log")" || {
    echo "Erro: Falha ao obter URL do túnel do Emissor (:4001). Verifique $LOG_DIR/tunnel-issuer.log"
    exit 1
  }
  VERIFIER_PUBLIC_URL="$(extract_tunnel_url "$LOG_DIR/tunnel-verifier.log")" || {
    echo "Erro: Falha ao obter URL do túnel do Verificador (:4002). Verifique $LOG_DIR/tunnel-verifier.log"
    exit 1
  }
  echo " - Túnel Emissor (BR):     $ISSUER_PUBLIC_URL"
  echo " - Túnel Verificador (IT): $VERIFIER_PUBLIC_URL"
else
  echo "Aviso: 'cloudflared' não encontrado ou desativado (--no-tunnels). Usando localhost."
fi

echo "=== [7/7] Compilando e iniciando Agentes SSI e Portal Dual-Mode (:4000) ==="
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
echo " Testbed SSI Brasil-Itália ativo e pronto para demonstração!"
echo " - Portal Acadêmico Web:   http://localhost:4000"
echo " - Emissor Público (UFF):  $ISSUER_PUBLIC_URL"
echo " - Verificador (Itália):   $VERIFIER_PUBLIC_URL"
echo " - Keycloak Admin:         http://localhost:8080/auth (admin / admin)"
echo " - Aluno de Teste UFF:     20261042 / uff123"
echo " - Logs em tempo real:     tail -f $LOG_DIR/ssi-app.log"
echo "=========================================================================="