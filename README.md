# Testbed SSI Binacional: Brasil (UFF) ↔ Itália

Implementação de referência de um *testbed* de Identidade Autossoberana (*Self-Sovereign Identity* — SSI) para interoperabilidade acadêmica transfronteiriça entre o **Brasil (Universidade Federal Fluminense — UFF)** e a **Itália**, baseado na arquitetura **PIDDF** (*Plataforma de Identidades Digitais Distribuídas com Autenticação Federada*).

O projeto combina governança descentralizada em **Hyperledger Fabric** e custódia institucional de chaves em **OpenBao KMS** com suporte nativo a **carteiras digitais móveis reais** (como **Sphereon Wallet** e **Altme**) por meio dos protocolos abertos **OpenID4VCI** e **OpenID4VP 1.0 (DCQL)**, integrados à federação **OpenID Connect (Keycloak)**.

---

## Arquitetura do Sistema

```text
+----------------------------------+         HTTPS (Cloudflare Tunnels)
|   Carteira Mobile (Smartphone)   | <========================================+
|   Sphereon Wallet / Altme        |   • OpenID4VCI (Pre-Authorized Code)     |
|   Chaves Locais (ES256 / EdDSA)  |   • OpenID4VP 1.0 (DCQL + JAR + Post)    |
|   DID Privado (did:key / Off-Ch) |   • Resolução W3C (/.well-known/did.json)|
+----------------------------------+                                          |
                                                                              |
+-----------------------+    OIDC (Auth Code)    +-------------------------+  |
|   Keycloak OIDC       | <--------------------> |  Portal Dual-Mode Web   |  |
|   (:8080/auth)        |                        |  (:4000)                |  |
|   Realm testbed-br-it |                        |  • Portal idUFF (BR)    |  |
+-----------------------+                        |  • Portal Parceiro (IT) |  |
           ^                                     |  • Simulador Fallback   |  |
           | Validação JWKS (RS256)              +-------------------------+  |
           | & Emissão JWT Federado                           |               |
+--------------------------------------------------------------------------+  |
|                      Agentes SSI (ssi-testbed-app)                       |  |
|   [ Emissor Brasil - UFF (:4001) ]    [ Verificador Itália (:4002) ]     |<-+
|   Ponte W3C did:web <-> did:fabric    JAR Assinado + Motor DCQL          |
+--------------------------------------------------------------------------+
           |                                          |
           | Assinatura Ed25519 (Transit)             | HTTP / REST
           v                                          v
+------------------------+              +----------------------------------+
|  OpenBao KMS (:8200)   |              |  VDR & Audit Gateways            |
|  Chave Não-Exportável  |              |  • :3001 -> Org1MSP (Brasil)     |
|  (uff-issuer-key)      |              |  • :3002 -> Org2MSP (Itália)     |
+------------------------+              |  Fabric Gateway SDK (gRPC / TLS) |
                                        +----------------------------------+
                                                   |              |
                                                   v              v
                                        +----------------------------------+
                                        |   Hyperledger Fabric (mychannel) |
                                        |   peer0.org1 (BR) <> peer0.org2  |
                                        |   • didregistry (DIDs + MSP Gov) |
                                        |   • auditlogs   (Hashes SHA-256) |
                                        +----------------------------------+
```

### Padrões Abertos e Diferenciais Técnicos

* **W3C DID Core v1.0 & Ponte `did:web` ↔ `did:fabric`:** As chaves institucionais da UFF são ancoradas e governadas *on-chain* no Hyperledger Fabric (`did:fabric:br:uff-reitoria-...`) e expostas dinamicamente em `/.well-known/did.json` (`alsoKnownAs` + `vc.evidence`) para resolução nativa por carteiras móveis de mercado, refletindo revogações do ledger em tempo real (`HTTP 410 Gone`).
* **W3C Verifiable Credentials (`jwt_vc_json`):** Credenciais `AcademicAffiliationCredential` assinadas em `EdDSA` (`Ed25519`) dentro do cofre **OpenBao KMS** (a chave privada institucional nunca sai do KMS), com *Cryptographic Holder Binding* (`sub` + claim `cnf` RFC 7800).
* **OpenID4VCI (Pre-Authorized Code Flow):** Compatibilidade híbrida (Drafts 11, 13 e 14+), validando provas de posse (`openid4vci-proof+jwt`) em curvas nativas de smartphones (`ES256` / P-256, `EdDSA` / Ed25519 e `ES256K`) e multicodecs `did:key` (`jwk_jcs-pub` / EBSI `z2dm...`, `z6Mk...`, `zDn...`) e `did:jwk`.
* **OpenID4VP 1.0 Final (`direct_post` + `DCQL` + `JAR`):** Solicitações de apresentação assinadas (`application/oauth-authz-req+jwt`) utilizando **DCQL (*Digital Credentials Query Language*)**, validação descentralizada no nó italiano do Fabric (`Org2MSP`) sem contato com servidores da UFF e emissão de token JWT federado no **Keycloak**.
* **Privacidade por Design (LGPD / GDPR):** Nenhum dado pessoal (PII) ou identificador de aluno (`did:key`) é gravado na blockchain. O chaincode `auditlogs` opera em modo *append-only* registrando exclusivamente hashes irreversíveis `SHA-256` e metadados de jurisdição (`Org1MSP` / `Org2MSP`).

---

### Estrutura do Repositório

| Diretório | Tecnologia | Descrição |
| :--- | :--- | :--- |
| `did-registry-cc/` | Go | Chaincode de ciclo de vida e governança binacional de DIDs (`Org1MSP` vs. `Org2MSP`). |
| `audit-logs-cc/` | Go | Chaincode imutável (*append-only*) para trilha de auditoria via hashes SHA-256 (sem PII). |
| `did-vdr-gateway/` | TypeScript | Gateways REST (`:3001` BR e `:3002` IT) conectados aos peers do Fabric via gRPC/TLS. |
| `ssi-testbed-app/` | TypeScript | Emissor OpenID4VCI (`:4001`), Verificador OpenID4VP 1.0 (`:4002`) e Portal Web Dual-Mode (`:4000`). |
| `keycloak-oidc/` | Docker | Servidor Keycloak pré-configurado com o realm `testbed-br-it`, clientes OIDC e aluno de teste. |
| `openbao-kms/` | Docker | Cofre criptográfico (KMS) com motor *Transit* gerenciando a chave `Ed25519` da UFF. |
| `scripts/` | Bash | Orquestração completa (`up.sh` com suporte a túneis `cloudflared` e `down.sh`). |
| `docs/` | LaTeX / PlantUML | Documentação acadêmica e diagramas arquiteturais do projeto. |

---

## Pré-requisitos

1. **Sistema Operacional:** Linux (Ubuntu 22.04+) ou Windows com **WSL 2** (com relógio sincronizado).
2. **Docker** e **Docker Compose** ativos.
3. **Go** v1.21+ (para compilação dos chaincodes).
4. **Node.js** v20+ (recomendado v22) e `npm`.
5. **Utilitários CLI:** `jq`, `curl` e `psmisc` (`fuser`).
6. **Hyperledger Fabric Samples & Binários:** instalados em `~/hyperledger/fabric-samples` (caso utilize outro diretório, exporte `export FABRIC_SAMPLES_DIR=/seu/caminho`).
7. **Cloudflare Tunnel (`cloudflared`)** *(necessário para testar com smartphone real via HTTPS)*:
   ```bash
   ARCH=$(dpkg --print-architecture)
   curl -fL "[https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$](https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$){ARCH}.deb" -o /tmp/cloudflared.deb
   sudo dpkg -i /tmp/cloudflared.deb && rm -f /tmp/cloudflared.deb
   ```
8. **Carteira Mobile no Smartphone** *(opcional, pois há simulador no navegador)*:
   * Instale o aplicativo gratuito **Sphereon Wallet** (Android / iOS).

---

## Início Rápido (Orquestração Automatizada)

### 1. Clone o repositório
```bash
git clone [https://github.com/igor-alves1/ssi-testbed-br-it.git](https://github.com/igor-alves1/ssi-testbed-br-it.git)
cd ssi-testbed-br-it
chmod +x scripts/up.sh scripts/down.sh
```

### 2. Suba todo o ecossistema com um único comando
O script `up.sh` provisiona a rede Fabric (`Org1` e `Org2`), implanta os dois chaincodes, sobe Keycloak e OpenBao, gera a chave `Ed25519`, inicia os VDR Gateways, abre automaticamente dois túneis HTTPS públicos via `cloudflared` (para `:4001` e `:4002`) e inicia o Portal Web:

```bash
./scripts/up.sh
```

> **Modos auxiliares do `up.sh`:**
> * **Reinício rápido (~5s):** Para recompilar apenas o `ssi-testbed-app` ou renovar as URLs dos túneis HTTPS mantendo o Fabric, Keycloak e OpenBao intactos:
>   ```bash
>   ./scripts/up.sh --app-only
>   ```
> * **Modo 100% offline/local (sem `cloudflared`):** Para usar apenas a aba *Simulador Browser* sem internet:
>   ```bash
>   ./scripts/up.sh --no-tunnels
>   ```

### 3. Acesse o Portal Acadêmico Dual-Mode
Abra **`http://localhost:4000`** no navegador do computador.
* Confirme no canto superior direito o indicador verde: `● Túneis HTTPS Ativos (Pronto para Smartphone)`.

### 4. Encerrar e limpar todo o ambiente
Para encerrar os processos Node, fechar os túneis `cloudflared` e remover os containers/volumes do Fabric, Keycloak e OpenBao:
```bash
./scripts/down.sh
```

---

## Roteiro de Demonstração com Carteira Mobile Real (Sphereon Wallet)

Com `http://localhost:4000` aberto no computador e o app **Sphereon Wallet** aberto no smartphone:

### Ato 1 — Autenticação Federada e Emissão no Brasil (`Org1MSP`)
1. No painel esquerdo (**🇧🇷 Portal Acadêmico UFF — idUFF**), clique em **Entrar com Keycloak (idUFF)**.
2. Autentique-se com as credenciais do estudante de teste:
   * **Usuário (Matrícula):** `20261042`
   * **Senha:** `uff123`
3. De volta ao portal com o cartão de vínculo carregado, clique em **Emitir Carteirinha Digital para o Celular (QR Code OpenID4VCI)**.
4. No aplicativo **Sphereon Wallet**, toque no leitor de **QR Code** e escaneie o código exibido no painel da UFF.
5. Visualize o cartão **"Vínculo Acadêmico UFF (Brasil)"** no celular e toque em **Accept**.
6. Acompanhe na página web as 5 etapas do pipeline ficarem verdes e o registro `CREDENTIAL_ISSUED` (`🇧🇷 Org1MSP`) surgir automaticamente na tabela de auditoria inferior.

### Ato 2 — Verificação Transfronteiriça sem Intermediários na Itália (`Org2MSP`)
1. No painel direito (**🇮🇹 Università Partner — Portal de Intercâmbio**), clique em **Autenticar com Carteira Digital Mobile (QR Code OpenID4VP)**.
2. Com o **Sphereon Wallet**, escaneie o QR Code do portal italiano.
3. O motor **DCQL** selecionará automaticamente sua credencial acadêmica da UFF. Toque em **Share** para enviar a apresentação assinada via `direct_post`.
4. Em menos de 2 segundos, o portal italiano exibirá o cartão verde de boas-vindas (**"Benvenuto, Igor Rodrigues!"**) com o selo **Sessão OIDC / JWT Ativa**, além de gravar o evento `CREDENTIAL_VERIFIED` (`🇮🇹 Org2MSP`) no Hyperledger Fabric.
   * *Nota:* Abra a seção recolhível **🔍 Raio-X Criptográfico** para inspecionar o `did:key` do celular, o `DIDDocument` resolvido no peer italiano (`:3002`) e o payload do JWT emitido pelo Keycloak.

### Ato 3 — Demonstração de Revogação On-Chain em Tempo Real
1. No rodapé do painel brasileiro (esquerda), clique no botão vermelho **⚠️ Simular Revogação On-Chain do DID da UFF no Fabric (Org1MSP)** e confirme.
2. O chaincode `didregistry` marcará o DID institucional como `deactivated: true` e registrará `DID_DEACTIVATED` na auditoria.
3. No painel italiano (direita), clique novamente em **Autenticar com Carteira Digital Mobile (QR Code OpenID4VP)** e tente apresentar a mesma credencial pelo celular.
4. O verificador italiano consultará seu peer local (`:3002`), detectará a revogação no ledger, exibirá o alerta vermelho **Acesso Bloqueado pelo Verificador Italiano** e gravará `VERIFICATION_REJECTED` na trilha imutável.

> **Nota:** Para emitir novas credenciais válidas após testar a revogação irreversível do DID institucional, recrie o ledger com `./scripts/up.sh`.

---

## Modo de Contingência: Simulador Browser (Sem Smartphone)

Caso deseje demonstrar o fluxo sem celular ou sem conexão externa à internet:
1. No topo da página `http://localhost:4000`, alterne para a aba **Simulador Browser**.
2. Autentique-se no Keycloak (`20261042` / `uff123`), clique em **1. Emitir para Carteira Simulada** (emula um `did:key` Ed25519 em memória) e depois em **2. Apresentar Credencial & Gerar JWT**.
3. Todo o fluxo de assinatura no **OpenBao KMS**, resolução no **Hyperledger Fabric** (`:3001` / `:3002`), gravação em `auditlogs` e troca de token no **Keycloak** é executado de forma idêntica ao fluxo mobile.

---

## Validação Técnica via Terminal (CLI)

Com o ambiente ativo, você pode comprovar as propriedades de privacidade, interoperabilidade e governança diretamente pelo terminal:

1. **Conformidade LGPD/GDPR (Ausência de DID pessoal no Ledger):**
   ```bash
   HOLDER_DID=$(curl -s http://localhost:4000/wallet/state | jq -r '.holderDid')
   curl -s "http://localhost:3002/1.0/identifiers/${HOLDER_DID}" | jq
   # Esperado: HTTP 404 ("DID ... não encontrado")
   ```

2. **Inspeção da Ponte W3C `did:web` ↔ `did:fabric`:**
   ```bash
   curl -s http://localhost:4001/.well-known/did.json | jq
   # Exibe o DID Document W3C contendo "alsoKnownAs": ["did:fabric:br:uff-reitoria-..."]
   ```

3. **Governança Binacional por MSP (Tentativa de sabotagem cruzada):**
   Confirme que o nó da Itália (`Org2MSP` na porta `:3002`) é bloqueado pelo contrato inteligente ao tentar desativar o DID pertencente ao Brasil (`Org1MSP`):
   ```bash
   ISSUER_DID=$(curl -s http://localhost:4000/wallet/state | jq -r '.issuerInfo.did')
   curl -s -X DELETE "http://localhost:3002/1.0/identifiers/${ISSUER_DID}" | jq
   # Esperado: HTTP 403 ("acesso negado: apenas Org1MSP pode desativar este DID (chamador: Org2MSP)")
   ```

4. **Auditoria Criptográfica Imutável (`auditlogs`):**
   ```bash
   curl -s http://localhost:3002/1.0/audit-logs | jq
   ```

---

## Portas, Serviços e Logs

| Serviço | Porta Local | Papel na Arquitetura | Arquivo de Log |
| :--- | :--- | :--- | :--- |
| Portal Web Dual-Mode | `:4000` | Interface idUFF (BR), Portal Parceiro (IT) e Simulador | `.logs/ssi-app.log` |
| Agente Emissor (UFF) | `:4001` | Servidor OpenID4VCI + Ponte `did:web` (`Org1`) | `.logs/ssi-app.log` |
| Agente Verificador (IT) | `:4002` | Servidor OpenID4VP 1.0 (DCQL + JAR) (`Org2`) | `.logs/ssi-app.log` |
| VDR & Audit Gateway BR | `:3001` | Gateway REST conectado ao `peer0.org1` (`:7051`) | `.logs/vdr-brasil.log` |
| VDR & Audit Gateway IT | `:3002` | Gateway REST conectado ao `peer0.org2` (`:9051`) | `.logs/vdr-italia.log` |
| Keycloak OIDC | `:8080` | IdP Federado (`/auth`, admin: `admin` / `admin`) | `docker logs keycloak-ssi` |
| OpenBao KMS | `:8200` | Cofre Transit `Ed25519` (`uff-issuer-key`) | `docker logs openbao-ssi` |

### Solução de Problemas Comuns (Troubleshooting)

* **Túnel HTTPS da Cloudflare expirou ou mudou de endereço:** Túneis gratuitos (`trycloudflare.com`) são efêmeros. Se o smartphone perder acesso após muitas horas de inatividade, renove os túneis e reinicie os agentes em 5 segundos executando:
  ```bash
  ./scripts/up.sh --app-only
  ```
* **Sphereon exibe `0 available` na verificação (WSL 2):** Caso o Windows entre em suspensão/hibernação, o relógio interno do WSL 2 pode desalinhar do horário real do smartphone, afetando a validação de `iat`/`nbf`/`exp` dos JWTs. Sincronize o relógio do WSL com `sudo hwclock -s` (ou `sudo ntpdate pool.ntp.org`).
* **Acompanhar logs detalhados de protocolo OpenID4VCI / OpenID4VP ao vivo:**
  ```bash
  tail -f .logs/ssi-app.log
  ```