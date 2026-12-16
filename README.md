# Binational SSI Testbed: Brazil (UFF) ↔ Italy

Reference implementation of a Self-Sovereign Identity (**SSI**) testbed for cross-border academic interoperability between **Brazil (Universidade Federal Fluminense — UFF)** and **Italy**, built on the **PIDDF** architecture (*Distributed Digital Identity Platform with Federated Authentication*).

This project combines decentralized institutional governance on **Hyperledger Fabric** and non-exportable key custody in **OpenBao KMS** with native support for **real-world mobile digital wallets** (such as **Sphereon Wallet** and **Altme**) via **OpenID4VCI** and **OpenID4VP 1.0 (DCQL)**, bridged seamlessly into **OpenID Connect (Keycloak)**.

---

## System Architecture

```text
+----------------------------------+         HTTPS (Cloudflare Tunnels)
|   Mobile Wallet (Smartphone)     | <========================================+
|   Sphereon Wallet / Altme        |   • OpenID4VCI (Pre-Authorized Code)     |
|   Local Keys (ES256 / EdDSA)     |   • OpenID4VP 1.0 (DCQL + JAR + Post)    |
|   Private DID (did:key / Off-Ch) |   • W3C Resolution (/.well-known/did.json)|
+----------------------------------+                                          |
                                                                              |
+-----------------------+    OIDC (Auth Code)    +-------------------------+  |
|   Keycloak OIDC       | <--------------------> |  Dual-Mode Web Portal   |  |
|   (:8080/auth)        |                        |  (:4000)                |  |
|   Realm testbed-br-it |                        |  • idUFF Portal (BR)    |  |
+-----------------------+                        |  • Partner Portal (IT)  |  |
           ^                                     |  • Browser Simulator    |  |
           | JWKS Validation (RS256)             +-------------------------+  |
           | & Federated JWT Minting                          |               |
+--------------------------------------------------------------------------+  |
|                      SSI Agents (ssi-testbed-app)                        |  |
|   [ Brazil Issuer - UFF (:4001) ]     [ Italy Verifier (:4002) ]         |<-+
|   W3C did:web <-> did:fabric Bridge   Signed JAR + DCQL Query Engine     |
+--------------------------------------------------------------------------+
           |                                          |
           | Ed25519 Signing (Transit)                | HTTP / REST
           v                                          v
+------------------------+              +----------------------------------+
|  OpenBao KMS (:8200)   |              |  VDR & Audit Gateways            |
|  Non-Exportable Key    |              |  • :3001 -> Org1MSP (Brazil)     |
|  (uff-issuer-key)      |              |  • :3002 -> Org2MSP (Italy)      |
+------------------------+              |  Fabric Gateway SDK (gRPC / TLS) |
                                        +----------------------------------+
                                                   |              |
                                                   v              v
                                        +----------------------------------+
                                        |   Hyperledger Fabric (mychannel) |
                                        |   peer0.org1 (BR) <> peer0.org2  |
                                        |   • didregistry (DIDs + MSP Gov) |
                                        |   • auditlogs   (SHA-256 Hashes) |
                                        +----------------------------------+
```

### Open Standards & Key Engineering Highlights

- **W3C DID Core v1.0 & `did:web` ↔ `did:fabric` Bridge:** UFF's institutional public keys are anchored and governed *on-chain* on Hyperledger Fabric (`did:fabric:br:uff-reitoria-...`) and dynamically projected at `/.well-known/did.json` (`alsoKnownAs` + signed `vc.evidence`) for native resolution by off-the-shelf mobile wallets, reflecting on-chain revocations in real time (`HTTP 410 Gone`).
- **W3C Verifiable Credentials (`jwt_vc_json`):** `AcademicAffiliationCredential` tokens signed with `EdDSA` (`Ed25519`) inside **OpenBao KMS** (private keys never leave the vault), featuring *Cryptographic Holder Binding* (`sub` + RFC 7800 `cnf` claim).
- **OpenID4VCI (Pre-Authorized Code Flow):** Hybrid compatibility across Drafts 11, 13, and 14+, validating Proofs of Possession (`openid4vci-proof+jwt`) across hardware-backed mobile curves (`ES256` / P-256, `EdDSA` / Ed25519, `ES256K`) and `did:key` multicodecs (`jwk_jcs-pub` / EBSI `z2dm...`, `z6Mk...`, `zDn...`) as well as `did:jwk`.
- **OpenID4VP 1.0 Final (`direct_post` + `DCQL` + `JAR`):** Signed Authorization Request Objects (`application/oauth-authz-req+jwt`) using **DCQL (*Digital Credentials Query Language*)**, zero-trust verification against the Italian Fabric peer (`Org2MSP`) with zero network calls to UFF servers, and automated federated OIDC JWT exchange via **Keycloak**.
- **Privacy by Design (GDPR & LGPD Compliant):** Zero Personally Identifiable Information (PII) or student identifiers (`did:key`) are ever written to the blockchain. The `auditlogs` chaincode operates strictly in *append-only* mode, recording irreversible `SHA-256` hashes and jurisdiction metadata (`Org1MSP` / `Org2MSP`).

---

### Repository Structure

| Directory | Stack | Description |
| :--- | :--- | :--- |
| `did-registry-cc/` | Go | Chaincode for W3C DID lifecycle and binational MSP governance (`Org1MSP` vs. `Org2MSP`). |
| `audit-logs-cc/` | Go | Immutable (*append-only*) chaincode for GDPR/LGPD-compliant SHA-256 audit trails (zero PII). |
| `did-vdr-gateway/` | TypeScript | REST VDR & Audit Gateways (`:3001` BR and `:3002` IT) connected to Fabric peers over gRPC/TLS. |
| `ssi-testbed-app/` | TypeScript | OpenID4VCI Issuer (`:4001`), OpenID4VP 1.0 Verifier (`:4002`), and Dual-Mode Web Portal (`:4000`). |
| `keycloak-oidc/` | Docker | Pre-configured Keycloak server with realm `testbed-br-it`, OIDC clients, and test student. |
| `openbao-kms/` | Docker | Cryptographic KMS running the *Transit* engine for UFF's `Ed25519` institutional signing key. |
| `scripts/` | Bash | Automated orchestration scripts (`up.sh` with `cloudflared` tunnel provisioning and `down.sh`). |
| `docs/` | LaTeX / PlantUML | Academic documentation and architectural sequence diagrams. |

---

## Prerequisites

1. **Operating System:** Linux (Ubuntu 22.04+) or Windows with **WSL 2** (with synchronized system clock).
2. **Docker** and **Docker Compose** running.
3. **Go** v1.21+ (for chaincode compilation).
4. **Node.js** v20+ (v22 recommended) and `npm`.
5. **CLI Utilities:** `jq`, `curl`, and `psmisc` (`fuser`).
6. **Hyperledger Fabric Samples & Binaries:** installed at `~/hyperledger/fabric-samples` (if installed elsewhere, export `export FABRIC_SAMPLES_DIR=/your/custom/path`).
7. **Cloudflare Tunnel (`cloudflared`)** *(required to test with a physical smartphone over HTTPS)*:
   ```bash
   ARCH=$(dpkg --print-architecture)
   curl -fL "[https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$](https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$){ARCH}.deb" -o /tmp/cloudflared.deb
   sudo dpkg -i /tmp/cloudflared.deb && rm -f /tmp/cloudflared.deb
   ```
8. **Mobile Wallet App** *(optional — a built-in Browser Simulator is also included)*:
   - Install the free **Sphereon Wallet** app on Android or iOS.

---

## Quick Start (Automated One-Command Setup)

### 1. Clone the repository
```bash
git clone [https://github.com/igor-alves1/ssi-testbed-br-it.git](https://github.com/igor-alves1/ssi-testbed-br-it.git)
cd ssi-testbed-br-it
chmod +x scripts/up.sh scripts/down.sh
```

### 2. Launch the entire ecosystem
`up.sh` spins up the binational Fabric network (`Org1` & `Org2`), deploys both chaincodes, starts Keycloak and OpenBao, provisions the `Ed25519` key, launches the VDR Gateways, automatically opens two public HTTPS tunnels via `cloudflared` (for `:4001` and `:4002`), and starts the Dual-Mode Web Portal:

```bash
./scripts/up.sh
```

> **Useful `up.sh` flags:**
> - **Fast App & Tunnel Restart (~5s):** Rebuild `ssi-testbed-app` or refresh Cloudflare HTTPS URLs without restarting Fabric, Keycloak, or OpenBao:
>   ```bash
>   ./scripts/up.sh --app-only
>   ```
> - **Offline / Local-Only Mode (without `cloudflared`):** Run using only the *Browser Simulator* tab without internet access:
>   ```bash
>   ./scripts/up.sh --no-tunnels
>   ```

### 3. Open the Dual-Mode Academic Portal
Navigate to **`http://localhost:4000`** in your desktop browser.
- Confirm the green status pill in the top-right corner: `● HTTPS Tunnels Active (Smartphone Ready)`.

### 4. Stop and clean up the environment
To terminate all Node processes, close the `cloudflared` tunnels, and tear down Fabric, Keycloak, and OpenBao containers/volumes:
```bash
./scripts/down.sh
```

---

## Live Mobile Demo Walkthrough (Sphereon Wallet)

With `http://localhost:4000` open on your computer and **Sphereon Wallet** open on your smartphone:

### Act 1 — Federated Login & Credential Issuance in Brazil (`Org1MSP`)
1. On the left panel (**🇧🇷 UFF Academic Portal — idUFF**), click **Sign in with Keycloak (idUFF)**.
2. Authenticate using the pre-configured UFF student account:
   - **Username (Student ID):** `20261042`
   - **Password:** `uff123`
3. Once redirected back with your verified affiliation card displayed, click **Issue Digital Student ID to Mobile (OpenID4VCI QR Code)**.
4. Open **Sphereon Wallet** on your phone, tap the **QR Scanner**, and scan the QR Code on the UFF portal.
5. Review the **"UFF Academic Affiliation (Brazil)"** credential card on your phone and tap **Accept**.
6. Watch all 5 steps of the Brazilian issuance pipeline turn green on the web portal as a `CREDENTIAL_ISSUED` (`🇧🇷 Org1MSP`) record appears automatically in the immutable audit table below.

### Act 2 — Zero-Trust Cross-Border Verification in Italy (`Org2MSP`)
1. On the right panel (**🇮🇹 Università Partner — Exchange Portal**), click **Authenticate with Mobile Wallet (OpenID4VP QR Code)**.
2. Scan the Italian QR Code using **Sphereon Wallet**.
3. The **DCQL** engine automatically matches your UFF credential. Tap **Share** to send the signed presentation via `direct_post`.
4. Within 2 seconds, the Italian portal unlocks the green welcome banner (**"Benvenuto, Igor Rodrigues! Permesso accordato — arrivederci, passwords!"**) with an **OIDC / JWT Session Active** badge, while recording `CREDENTIAL_VERIFIED` (`🇮🇹 Org2MSP`) on Hyperledger Fabric.
   - *Tip:* Expand **🔍 Cryptographic X-Ray** to inspect your smartphone's off-chain `did:key`, the `DIDDocument` resolved from the Italian peer (`:3002`), and the decoded Keycloak JWT.

### Act 3 — Live On-Chain Revocation Climax
1. At the bottom of the Brazilian panel (left), click **⚠️ Simulate On-Chain Revocation of UFF DID on Fabric (Org1MSP)** and confirm.
2. The `didregistry` chaincode marks UFF's institutional DID as `deactivated: true` and logs `DID_DEACTIVATED`.
3. On the Italian panel (right), click **Authenticate with Mobile Wallet (OpenID4VP QR Code)** again and try presenting the exact same credential from your phone.
4. The Italian verifier queries its local peer (`:3002`), detects the on-chain revocation immediately, displays **"✗ Mamma mia! Access Blocked by Italian Verifier (Org2MSP)"**, and records `VERIFICATION_REJECTED` on the immutable audit ledger.

> **Note:** Because institutional DID deactivation on the ledger is irreversible by design, run `./scripts/up.sh` whenever you wish to reset the blockchain for a fresh issuance demo.

---

## Fallback Mode: Browser Simulator (No Smartphone Required)

If you want to present the testbed without a mobile device or public internet tunnels:
1. Click the **Browser Simulator** tab in the top-right corner of `http://localhost:4000`.
2. Sign in via Keycloak (`20261042` / `uff123`), click **1. Issue to Simulated Wallet** (emulates an off-chain `did:key` in memory), and then click **2. Present Credential & Mint JWT**.
3. The exact same **OpenBao KMS** signing, **Hyperledger Fabric** resolution (`:3001` / `:3002`), `auditlogs` hashing, and **Keycloak** JWT exchange execute end to end.

---

## Technical CLI Verification

While the testbed is running, you can verify privacy, W3C interoperability, and binational MSP governance directly from your terminal:

1. **GDPR / LGPD Privacy Check (Student DID absent from the Blockchain):**
   ```bash
   HOLDER_DID=$(curl -s http://localhost:4000/wallet/state | jq -r '.holderDid')
   curl -s "http://localhost:3002/1.0/identifiers/${HOLDER_DID}" | jq
   # Expected: HTTP 404 ("DID ... not found")
   ```

2. **Inspect the W3C `did:web` ↔ `did:fabric` Bridge:**
   ```bash
   curl -s http://localhost:4001/.well-known/did.json | jq
   # Displays the W3C DID Document containing "alsoKnownAs": ["did:fabric:br:uff-reitoria-..."]
   ```

3. **Binational MSP Governance Check (Cross-Jurisdiction Tampering Prevention):**
   Confirm that the Italian node (`Org2MSP` on `:3002`) is strictly blocked by the smart contract from deactivating a Brazilian institutional DID (`Org1MSP`):
   ```bash
   ISSUER_DID=$(curl -s http://localhost:4000/wallet/state | jq -r '.issuerInfo.did')
   curl -s -X DELETE "http://localhost:3002/1.0/identifiers/${ISSUER_DID}" | jq
   # Expected: HTTP 403 ("access denied: only Org1MSP can deactivate this DID (caller: Org2MSP)")
   ```

4. **Query Immutable Cryptographic Audit Logs (`auditlogs`):**
   ```bash
   curl -s http://localhost:3002/1.0/audit-logs | jq
   ```

---

## Ports, Services & Logs

| Service | Local Port | Architectural Role | Log Location |
| :--- | :--- | :--- | :--- |
| Dual-Mode Web Portal | `:4000` | idUFF Portal (BR), Partner Portal (IT), and Simulator | `.logs/ssi-app.log` |
| Brazil Issuer Agent (UFF) | `:4001` | OpenID4VCI Server + `did:web` Bridge (`Org1`) | `.logs/ssi-app.log` |
| Italy Verifier Agent | `:4002` | OpenID4VP 1.0 Server (DCQL + Signed JAR) (`Org2`) | `.logs/ssi-app.log` |
| VDR & Audit Gateway (BR) | `:3001` | REST Gateway bound to `peer0.org1` (`:7051`) | `.logs/vdr-brasil.log` |
| VDR & Audit Gateway (IT) | `:3002` | REST Gateway bound to `peer0.org2` (`:9051`) | `.logs/vdr-italia.log` |
| Keycloak OIDC | `:8080` | Federated IdP (`/auth`, admin: `admin` / `admin`) | `docker logs keycloak-ssi` |
| OpenBao KMS | `:8200` | Transit Vault (`Ed25519` key `uff-issuer-key`) | `docker logs openbao-ssi` |

### Troubleshooting

- **Cloudflare HTTPS tunnel expired or changed URL:** Free `trycloudflare.com` quick tunnels are ephemeral. If your smartphone cannot reach the endpoints after hours of inactivity, rotate the tunnels and restart the SSI agents in 5 seconds with:
  ```bash
  ./scripts/up.sh --app-only
  ```
- **Sphereon displays `0 available` during verification (WSL 2 clock drift):** If Windows enters sleep/hibernation, the WSL 2 guest clock can drift behind or ahead of your smartphone's clock, causing JWT `nbf`/`exp` checks to fail. Resync your WSL clock with `sudo hwclock -s` (or `sudo ntpdate pool.ntp.org`).
- **Stream live OpenID4VCI / OpenID4VP protocol logs during demos:**
  ```bash
  tail -f .logs/ssi-app.log
  ```