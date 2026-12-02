#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FABRIC_SAMPLES_DIR="${FABRIC_SAMPLES_DIR:-$HOME/hyperledger/fabric-samples}"
TEST_NETWORK_DIR="$FABRIC_SAMPLES_DIR/test-network"
LOG_DIR="$ROOT_DIR/.logs"
PID_DIR="$ROOT_DIR/.pids"

mkdir -p "$LOG_DIR" "$PID_DIR"

if [ ! -d "$TEST_NETWORK_DIR" ]; then
  echo "Erro: Diretório test-network não encontrado em $TEST_NETWORK_DIR"
  echo "Defina FABRIC_SAMPLES_DIR apontando para sua instalação do fabric-samples."
  exit 1
fi

echo "=== [1/6] Subindo rede Hyperledger Fabric (Org1 Brasil & Org2 Itália) ==="
cd "$TEST_NETWORK_DIR"
./network.sh down
./network.sh up createChannel -ca

echo "=== [2/6] Implantando chaincodes 'didregistry' e 'auditlogs' ==="
./network.sh deployCC -ccn didregistry -ccp "$ROOT_DIR/did-registry-cc" -ccl go
./network.sh deployCC -ccn auditlogs -ccp "$ROOT_DIR/audit-logs-cc" -ccl go

echo "=== [3/6] Subindo Keycloak OIDC e OpenBao KMS ==="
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

echo "=== [4/6] Configurando motor Transit e chave Ed25519 no OpenBao ==="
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

echo "=== [5/6] Compilando e iniciando VDR & Audit Gateways (:3001 e :3002) ==="
cd "$ROOT_DIR/did-vdr-gateway"
npm install --silent
npm run build

FABRIC_NETWORK_DIR="$TEST_NETWORK_DIR" PORT=3001 MSP_ID=Org1MSP ORG_DOMAIN=org1.example.com PEER_ENDPOINT=localhost:7051 \
  node dist/app.js > "$LOG_DIR/vdr-brasil.log" 2>&1 &
echo $! > "$PID_DIR/vdr-brasil.pid"

FABRIC_NETWORK_DIR="$TEST_NETWORK_DIR" PORT=3002 MSP_ID=Org2MSP ORG_DOMAIN=org2.example.com PEER_ENDPOINT=localhost:9051 \
  node dist/app.js > "$LOG_DIR/vdr-italia.log" 2>&1 &
echo $! > "$PID_DIR/vdr-italia.pid"

sleep 2

echo "=== [6/6] Compilando e iniciando Agentes SSI e Carteira Web (:4000) ==="
cd "$ROOT_DIR/ssi-testbed-app"
npm install --silent
npx tsc

KEYCLOAK_CLIENT_SECRET="testbed-verifier-secret-2026" \
  node dist/server.js > "$LOG_DIR/ssi-app.log" 2>&1 &
echo $! > "$PID_DIR/ssi-app.pid"

sleep 2

echo ""
echo "=========================================================================="
echo " Testbed SSI Brasil-Itália ativo e pronto para uso!"
echo " - Carteira Digital Web: http://localhost:4000"
echo " - Keycloak Admin:       http://localhost:8080/auth (admin / admin)"
echo " - Aluno de Teste UFF:   20261042 / uff123"
echo " - Logs dos serviços em: $LOG_DIR"
echo "=========================================================================="
