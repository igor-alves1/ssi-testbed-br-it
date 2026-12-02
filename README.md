# Testbed SSI Binacional: Brasil (UFF) ↔ Itália

Implementação de referência de um *testbed* de Identidade Autossoberana (*Self-Sovereign Identity* — SSI) para interoperabilidade acadêmica entre o Brasil (Universidade Federal Fluminense — UFF) e a Itália, baseado na arquitetura **PIDDF** (*Plataforma de Identidades Digitais Distribuídas com Autenticação Federada*).

O projeto substitui a pilha legada do **TrustBloc** por contratos inteligentes nativos sobre **Hyperledger Fabric**, mantendo total conformidade com os padrões abertos **W3C DID Core v1.0**, **W3C Verifiable Credentials (JWT-VC / Ed25519)** e **OpenID Connect (Keycloak)**.

---

## Arquitetura do Sistema

```text
+-------------------+      OIDC (Auth Code)      +--------------------------+
|   Keycloak OIDC   | <------------------------> |   Aplicação Web (:4000)  |
|   (Porta :8080)   |                            |   Carteira Digital Local |
+-------------------+                            +--------------------------+
         ^                                                    |
         | Validação JWKS (RS256)                             | Bearer Token / VP
         | & Emissão JWT Federado                             v
+---------------------------------------------------------------------------+
|                      Agentes SSI (ssi-testbed-app)                        |
|      [ Emissor Brasil - UFF (:4001) ]   [ Verificador Itália (:4002) ]    |
+---------------------------------------------------------------------------+
         |                                    |
         | Assinatura Ed25519                 | HTTP / JSON
         v                                    v
+------------------------+         +----------------------------------------+
|  OpenBao KMS (:8200)   |         |   VDR & Audit Gateways (:3001 / :3002) |
|  Transit Engine        |         |   Fabric Gateway SDK (gRPC / TLS)      |
+------------------------+         +----------------------------------------+
                                              |                     |
                                              v                     v
                                   +----------------------------------------+
                                   |     Hyperledger Fabric (mychannel)     |
                                   |  peer0.org1 (BR) <--> peer0.org2 (IT)  |
                                   |  • didregistry (W3C DIDs + Governança) |
                                   |  • auditlogs   (Hashes SHA-256)        |
                                   +----------------------------------------+
```

### Estrutura do Repositório

| Diretório | Tecnologia | Descrição |
| :--- | :--- | :--- |
| `did-registry-cc/` | Go | Chaincode de registro e governança binacional de DIDs (`Org1MSP` vs. `Org2MSP`). |
| `audit-logs-cc/` | Go | Chaincode imutável (*append-only*) para auditoria via hashes SHA-256 (LGPD/GDPR). |
| `did-vdr-gateway/` | TypeScript | API REST compatível com *DIF Universal Resolver* conectada ao Fabric via gRPC. |
| `ssi-testbed-app/` | TypeScript | Agente Emissor (BR), Agente Verificador (IT) e Carteira Digital Web *off-chain*. |
| `keycloak-oidc/` | Docker | Servidor Keycloak pré-configurado com o realm `testbed-br-it` e usuários de teste. |
| `openbao-kms/` | Docker | Cofre de chaves criptográficas (KMS) com motor *Transit* (`Ed25519`). |
| `scripts/` | Bash | Scripts automatizados para subida (`up.sh`) e limpeza (`down.sh`) do ambiente. |
| `docs/` | LaTeX / PlantUML | Documentação técnica e diagramas arquiteturais do projeto. |

---

## Pré-requisitos

* **Sistema Operacional:** Linux (Ubuntu 22.04+) ou Windows com WSL 2
* **Docker** e **Docker Compose** em execução
* **Go** v1.21+
* **Node.js** v20+ (recomendado v22) e `npm`
* **jq** e **curl**
* **Hyperledger Fabric Samples & Binários** instalados em `~/hyperledger/fabric-samples` (caso esteja em outro caminho, exporte `FABRIC_SAMPLES_DIR=/seu/caminho`)

---

## Início Rápido (Execução Automatizada)

1. **Clone o repositório:**
   ```bash
   git clone https://github.com/igor-alves1/ssi-testbed-br-it.git
   cd ssi-testbed-br-it
   ```

2. **Suba toda a infraestrutura (Fabric, Chaincodes, Keycloak, OpenBao, Gateways e Carteira):**
   ```bash
   ./scripts/up.sh
   ```

3. **Acesse a Carteira Digital Web:**
   * Abra **`http://localhost:4000`** no navegador.
   * Clique em **Entrar com Keycloak (UFF)** e autentique-se com o estudante pré-cadastrado:
     * **Usuário (Matrícula):** `20261042`
     * **Senha:** `uff123`

4. **Encerrar e limpar todo o ambiente:**
   ```bash
   ./scripts/down.sh
   ```

---

## Roteiro de Validação Ponta a Ponta

1. **Emissão Autenticada (Brasil — `Org1MSP`):** Após o login via Keycloak, clique em **1. Emitir Credencial Verificável (Brasil)**. O Emissor valida o token OIDC, solicita a assinatura `Ed25519` ao **OpenBao KMS** e grava o hash da operação no chaincode `auditlogs`.
2. **Privacidade Off-Chain (LGPD/GDPR):** Confira no terminal que o identificador pessoal do aluno (`did:key:...`) não existe no ledger distribuído:
   ```bash
   HOLDER_DID=$(curl -s http://localhost:4000/wallet/state | jq -r '.holderDid')
   curl -s "http://localhost:3002/1.0/identifiers/${HOLDER_DID}" | jq
   # Esperado: erro 404 (não encontrado)
   ```
3. **Verificação Transfronteiriça e JWT Federado (Itália — `Org2MSP`):** Clique em **2. Apresentar Credencial na Itália & Gerar JWT**. O Verificador italiano consulta a chave pública da UFF no nó italiano do Fabric (`:3002`), valida a assinatura e troca a prova por um token JWT no Keycloak (`:8080`).
4. **Governança Binacional:** Confirme que o nó italiano (`Org2MSP`) é impedido pelo chaincode `didregistry` de desativar o DID brasileiro (`Org1MSP`):
   ```bash
   ISSUER_DID=$(curl -s http://localhost:4000/wallet/state | jq -r '.issuerInfo.did')
   curl -s -X DELETE "http://localhost:3002/1.0/identifiers/${ISSUER_DID}" | jq
   # Esperado: 403 acesso negado
   ```
5. **Auditoria Imutável:** Clique em **Consultar Logs Imutáveis** na interface web ou execute:
   ```bash
   curl -s http://localhost:3002/1.0/audit-logs | jq
   ```