import * as crypto from 'crypto';
import express, { Request, Response } from 'express';
import * as path from 'path';
import {
    decodeJwt,
    fetchOpenBaoPublicJwk,
    generateEd25519KeyPair,
    PublicJwk,
    signJwtWithOpenBao,
    verifyJwtEdDsa,
    verifyKeycloakAccessToken,
} from './crypto-utils';

const VDR_BRAZIL_URL = process.env.VDR_BRAZIL_URL || 'http://localhost:3001';
const VDR_ITALY_URL = process.env.VDR_ITALY_URL || 'http://localhost:3002';
const KEYCLOAK_URL = process.env.KEYCLOAK_URL || 'http://localhost:8080/auth';
const KEYCLOAK_REALM = process.env.KEYCLOAK_REALM || 'testbed-br-it';
const KEYCLOAK_VERIFIER_CLIENT_ID = process.env.KEYCLOAK_CLIENT_ID || 'verifier-italia';
const KEYCLOAK_VERIFIER_CLIENT_SECRET = process.env.KEYCLOAK_CLIENT_SECRET || '';
const KEYCLOAK_WEB_CLIENT_ID = process.env.KEYCLOAK_WEB_CLIENT_ID || 'wallet-web-app';

const OPENBAO_ADDR = process.env.OPENBAO_ADDR || 'http://localhost:8200';
const OPENBAO_TOKEN = process.env.OPENBAO_TOKEN || 'openbao-root-ssi';
const OPENBAO_ISSUER_KEY = process.env.OPENBAO_ISSUER_KEY || 'uff-issuer-key';

const ISSUER_PORT = 4001;
const VERIFIER_PORT = 4002;
const WALLET_PORT = 4000;

interface IssuerIdentity {
    did: string;
    publicJwk: PublicJwk;
}

interface StoredCredential {
    id: string;
    type: string;
    issuerDid: string;
    issuedAt: string;
    subject: Record<string, unknown>;
    vcJwt: string;
}

interface OidcUserSession {
    accessToken: string;
    user: {
        sub: string;
        name: string;
        username: string;
        email: string;
    };
}

function sha256Hex(content: string): string {
    return crypto.createHash('sha256').update(content).digest('hex');
}

async function appendAuditLog(
    gatewayUrl: string,
    eventType: string,
    issuerDid: string,
    rawPayload: string,
    metadata: string
): Promise<void> {
    try {
        await fetch(`${gatewayUrl}/1.0/audit-logs`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                logId: crypto.randomUUID(),
                eventType,
                issuerDid,
                payloadHash: sha256Hex(rawPayload),
                metadata,
            }),
        });
    } catch (err) {
        console.error(`[AUDIT LOG ERROR] Falha ao gravar evento ${eventType}:`, err);
    }
}

// ============================================================================
// 1. AGENTE EMISSOR (BRASIL - UFF | Keycloak JWKS + OpenBao KMS + Fabric Org1)
// ============================================================================
async function startBrazilIssuer(): Promise<IssuerIdentity> {
    const publicJwk = await fetchOpenBaoPublicJwk(
        OPENBAO_ADDR,
        OPENBAO_TOKEN,
        OPENBAO_ISSUER_KEY
    );

    const keyFingerprint = sha256Hex(publicJwk.x).slice(0, 8);
    const issuerIdentity: IssuerIdentity = {
        did: `did:fabric:br:uff-reitoria-${keyFingerprint}`,
        publicJwk,
    };

    const checkResp = await fetch(`${VDR_BRAZIL_URL}/1.0/identifiers/${issuerIdentity.did}`);
    if (checkResp.status === 404) {
        const regResp = await fetch(`${VDR_BRAZIL_URL}/1.0/identifiers`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                id: issuerIdentity.did,
                publicKeyJwk: issuerIdentity.publicJwk,
                serviceEndpoint: `http://localhost:${ISSUER_PORT}`,
            }),
        });
        if (!regResp.ok) {
            const errText = await regResp.text();
            throw new Error(`Falha ao registrar DID do emissor no Fabric: ${errText}`);
        }
        console.log(`[BRASIL - EMISSOR] Chave do OpenBao ancorada no Fabric (Org1): ${issuerIdentity.did}`);
    } else {
        console.log(`[BRASIL - EMISSOR] DID vinculado ao OpenBao carregado do Fabric: ${issuerIdentity.did}`);
    }

    const app = express();
    app.use(express.json());

    app.get('/api/info', (_req: Request, res: Response) => {
        res.json({
            role: 'Issuer (Brasil - UFF)',
            did: issuerIdentity.did,
            publicKeyJwk: issuerIdentity.publicJwk,
            kmsProvider: `OpenBao Transit (${OPENBAO_ISSUER_KEY})`,
            oidcAuthority: `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}`,
            vdrGateway: VDR_BRAZIL_URL,
        });
    });

    app.post('/api/issue', async (req: Request, res: Response) => {
        try {
            // 1. Validação obrigatória do Bearer Token emitido pelo Keycloak
            const authHeader = req.headers.authorization || '';
            if (!authHeader.startsWith('Bearer ')) {
                res.status(401).json({
                    error: 'Acesso negado: autenticação OIDC (Bearer Token do Keycloak) obrigatória para emitir credencial.',
                });
                return;
            }

            const bearerToken = authHeader.slice(7).trim();
            const realmIssuerUrl = `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}`;
            const jwksUrl = `${realmIssuerUrl}/protocol/openid-connect/certs`;

            let verifiedOidcClaims: Record<string, unknown>;
            try {
                verifiedOidcClaims = await verifyKeycloakAccessToken(
                    bearerToken,
                    jwksUrl,
                    realmIssuerUrl
                );
            } catch (authErr) {
                const msg = authErr instanceof Error ? authErr.message : String(authErr);
                res.status(401).json({ error: `Token Keycloak rejeitado pelo Emissor: ${msg}` });
                return;
            }

            const { holderDid, course, university } = req.body as {
                holderDid?: string;
                course?: string;
                university?: string;
            };

            if (!holderDid || !course) {
                res.status(400).json({ error: 'holderDid e course são obrigatórios' });
                return;
            }

            // Os atributos principais do titular são extraídos diretamente do token autenticado pelo Keycloak
            const verifiedName = String(
                verifiedOidcClaims.name || verifiedOidcClaims.preferred_username || ''
            );
            const verifiedRegId = String(
                verifiedOidcClaims.preferred_username || verifiedOidcClaims.sub || ''
            );
            const verifiedEmail = String(verifiedOidcClaims.email || '');

            const nowSec = Math.floor(Date.now() / 1000);
            const credentialId = `urn:uuid:${crypto.randomUUID()}`;

            const vcPayload = {
                iss: issuerIdentity.did,
                sub: holderDid,
                iat: nowSec,
                exp: nowSec + 86400 * 180,
                jti: credentialId,
                vc: {
                    '@context': ['https://www.w3.org/2018/credentials/v1'],
                    type: ['VerifiableCredential', 'AcademicAffiliationCredential'],
                    issuer: issuerIdentity.did,
                    issuanceDate: new Date(nowSec * 1000).toISOString(),
                    credentialSubject: {
                        id: holderDid,
                        name: verifiedName,
                        registrationId: verifiedRegId,
                        email: verifiedEmail,
                        course,
                        university: university || 'Universidade Federal Fluminense (UFF)',
                        country: 'BR',
                    },
                },
            };

            // 2. Assina a VC utilizando a chave isolada no OpenBao KMS
            const vcJwt = await signJwtWithOpenBao(
                vcPayload,
                `${issuerIdentity.did}#key-1`,
                OPENBAO_ADDR,
                OPENBAO_TOKEN,
                OPENBAO_ISSUER_KEY
            );

            // 3. Registra o evento no chaincode imutável 'auditlogs' (sem PII)
            await appendAuditLog(
                VDR_BRAZIL_URL,
                'CREDENTIAL_ISSUED',
                issuerIdentity.did,
                vcJwt,
                `type=AcademicAffiliationCredential;oidcVerified=true;kms=openbao;jti=${credentialId}`
            );

            console.log(
                `[BRASIL - EMISSOR] Token Keycloak validado -> VC assinada via OpenBao para ${verifiedName} (${verifiedRegId})`
            );
            res.status(201).json({
                credentialId,
                issuerDid: issuerIdentity.did,
                vcJwt,
                decoded: vcPayload,
            });
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            res.status(500).json({ error: msg });
        }
    });

    app.post('/api/revoke-did', async (_req: Request, res: Response) => {
        const delResp = await fetch(`${VDR_BRAZIL_URL}/1.0/identifiers/${issuerIdentity.did}`, {
            method: 'DELETE',
        });
        const data = await delResp.json();
        if (!delResp.ok) {
            res.status(delResp.status).json(data);
            return;
        }
        await appendAuditLog(
            VDR_BRAZIL_URL,
            'DID_DEACTIVATED',
            issuerIdentity.did,
            issuerIdentity.did,
            'reason=institutional_revocation'
        );
        console.log(`[BRASIL - EMISSOR] ATENÇÃO: DID ${issuerIdentity.did} revogado no Fabric!`);
        res.json({ message: 'DID do Emissor revogado no Hyperledger Fabric', resolution: data });
    });

    app.listen(ISSUER_PORT, () => {
        console.log(`[BRASIL - EMISSOR] Ativo em http://localhost:${ISSUER_PORT} (OIDC + OpenBao)`);
    });

    return issuerIdentity;
}

// ============================================================================
// 2. AGENTE VERIFICADOR (ITÁLIA | Porta 4002 -> Fabric Org2 :3002 + Keycloak)
// ============================================================================
function startItalyVerifier(): void {
    const app = express();
    app.use(express.json());

    app.post('/api/verify', async (req: Request, res: Response) => {
        try {
            const { vpJwt } = req.body as { vpJwt?: string };
            if (!vpJwt) {
                res.status(400).json({ error: 'Apresentação Verificável (vpJwt) ausente' });
                return;
            }

            const { header: vpHeader, payload: vpPayload } = decodeJwt(vpJwt);
            const holderJwk = vpHeader.jwk as PublicJwk | undefined;
            if (!holderJwk) {
                res.status(400).json({ error: 'Chave pública do titular (jwk) ausente no cabeçalho da VP' });
                return;
            }
            verifyJwtEdDsa(vpJwt, holderJwk);

            const holderDid = String(vpPayload.iss || '');
            const vpBody = vpPayload.vp as { verifiableCredential?: string[] } | undefined;
            const vcJwt = vpBody?.verifiableCredential?.[0];
            if (!vcJwt) {
                res.status(400).json({ error: 'Nenhuma Credencial Verificável encontrada dentro da VP' });
                return;
            }

            const { payload: unverifiedVc } = decodeJwt(vcJwt);
            const issuerDid = String(unverifiedVc.iss || '');
            if (!issuerDid.startsWith('did:fabric:')) {
                res.status(400).json({ error: `Método DID não suportado: ${issuerDid}` });
                return;
            }

            const vdrResp = await fetch(`${VDR_ITALY_URL}/1.0/identifiers/${issuerDid}`);
            if (!vdrResp.ok) {
                res.status(404).json({
                    error: `DID do emissor (${issuerDid}) não encontrado no ledger da Itália`,
                });
                return;
            }

            const didResolution = (await vdrResp.json()) as {
                didDocument: {
                    verificationMethod: Array<{ id: string; publicKeyJwk: PublicJwk }>;
                    assertionMethod: string[];
                };
                didDocumentMetadata: {
                    ownerMSP: string;
                    deactivated: boolean;
                    versionId: number;
                };
            };

            if (didResolution.didDocumentMetadata.deactivated) {
                await appendAuditLog(
                    VDR_ITALY_URL,
                    'VERIFICATION_REJECTED',
                    issuerDid,
                    vpJwt,
                    'reason=issuer_did_deactivated'
                );
                console.log(`[ITÁLIA - VERIFICADOR] REJEITADO (e auditado): DID ${issuerDid} está revogado!`);
                res.status(403).json({
                    error: 'Credencial rejeitada: o DID do emissor foi revogado/desativado no Hyperledger Fabric.',
                    fabricResolution: didResolution,
                });
                return;
            }

            const activeKeyId = didResolution.didDocument.assertionMethod[0];
            const activeMethod = didResolution.didDocument.verificationMethod.find(
                (vm) => vm.id === activeKeyId
            );
            if (!activeMethod) {
                res.status(400).json({ error: 'Nenhuma chave de assinatura ativa no DID Document' });
                return;
            }

            const verifiedVc = verifyJwtEdDsa(vcJwt, activeMethod.publicKeyJwk);
            const vcData = verifiedVc.vc as { credentialSubject: Record<string, unknown> };

            if (vcData.credentialSubject.id !== holderDid) {
                res.status(403).json({
                    error: 'Falha de vinculação: o titular da apresentação não corresponde ao dono da credencial',
                });
                return;
            }

            let keycloakTokenData: Record<string, unknown> = {
                warning: 'KEYCLOAK_CLIENT_SECRET não informado ao iniciar o servidor',
            };
            let decodedKeycloakJwt: Record<string, unknown> | null = null;

            if (KEYCLOAK_VERIFIER_CLIENT_SECRET) {
                const tokenUrl = `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/token`;
                const formParams = new URLSearchParams({
                    grant_type: 'client_credentials',
                    client_id: KEYCLOAK_VERIFIER_CLIENT_ID,
                    client_secret: KEYCLOAK_VERIFIER_CLIENT_SECRET,
                });

                const kcResp = await fetch(tokenUrl, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                    body: formParams.toString(),
                });

                keycloakTokenData = (await kcResp.json()) as Record<string, unknown>;
                if (kcResp.ok && typeof keycloakTokenData.access_token === 'string') {
                    decodedKeycloakJwt = decodeJwt(keycloakTokenData.access_token).payload;
                }
            }

            await appendAuditLog(
                VDR_ITALY_URL,
                'CREDENTIAL_VERIFIED',
                issuerDid,
                vpJwt,
                `ownerMSP=${didResolution.didDocumentMetadata.ownerMSP};oidcIssued=${Boolean(decodedKeycloakJwt)}`
            );

            console.log(
                `[ITÁLIA - VERIFICADOR] Prova validada (assinatura OpenBao) e auditada -> JWT emitido!`
            );

            res.status(200).json({
                verified: true,
                verifiedAt: new Date().toISOString(),
                fabricResolution: didResolution,
                verifiedClaims: vcData.credentialSubject,
                keycloakToken: keycloakTokenData,
                decodedKeycloakJwt,
            });
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            res.status(400).json({ error: msg });
        }
    });

    app.listen(VERIFIER_PORT, () => {
        console.log(`[ITÁLIA - VERIFICADOR] Ativo em http://localhost:${VERIFIER_PORT}`);
    });
}

// ============================================================================
// 3. APLICAÇÃO WEB + CARTEIRA DIGITAL OFF-CHAIN (Porta 4000)
// ============================================================================
function startDigitalWallet(): void {
    const app = express();
    app.use(express.json());
    app.use(express.static(path.resolve(__dirname, '..', 'public')));

    const holderKeys = generateEd25519KeyPair();
    const holderDid = `did:key:z${holderKeys.publicJwk.x.slice(0, 24)}`;
    const walletCredentials: StoredCredential[] = [];
    let oidcSession: OidcUserSession | null = null;

    const redirectUri = `http://localhost:${WALLET_PORT}/auth/callback`;

    // Inicia o fluxo OIDC Authorization Code no Keycloak
    app.get('/auth/login', (_req: Request, res: Response) => {
        const authUrl = new URL(`${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/auth`);
        authUrl.searchParams.set('client_id', KEYCLOAK_WEB_CLIENT_ID);
        authUrl.searchParams.set('response_type', 'code');
        authUrl.searchParams.set('scope', 'openid profile email');
        authUrl.searchParams.set('redirect_uri', redirectUri);
        res.redirect(authUrl.toString());
    });

    // Recebe o authorization_code do Keycloak e troca pelo Access Token
    app.get('/auth/callback', async (req: Request, res: Response) => {
        try {
            const code = String(req.query.code || '');
            if (!code) {
                res.status(400).send('Código de autorização OIDC ausente.');
                return;
            }

            const tokenUrl = `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/token`;
            const params = new URLSearchParams({
                grant_type: 'authorization_code',
                client_id: KEYCLOAK_WEB_CLIENT_ID,
                code,
                redirect_uri: redirectUri,
            });

            const tokenResp = await fetch(tokenUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: params.toString(),
            });

            const tokenData = (await tokenResp.json()) as {
                access_token?: string;
                error_description?: string;
            };

            if (!tokenResp.ok || !tokenData.access_token) {
                res.status(400).send(`Erro na troca de código OIDC: ${tokenData.error_description || 'falha'}`);
                return;
            }

            const { payload } = decodeJwt(tokenData.access_token);
            oidcSession = {
                accessToken: tokenData.access_token,
                user: {
                    sub: String(payload.sub || ''),
                    name: String(payload.name || payload.preferred_username || 'Usuário'),
                    username: String(payload.preferred_username || ''),
                    email: String(payload.email || ''),
                },
            };

            console.log(`[APLICAÇÃO WEB - OIDC] Usuário autenticado via Keycloak: ${oidcSession.user.name} (${oidcSession.user.username})`);
            res.redirect('/');
        } catch (err) {
            res.status(500).send(`Erro no callback OIDC: ${String(err)}`);
        }
    });

    // Encerra a sessão local e no Keycloak
    app.get('/auth/logout', (_req: Request, res: Response) => {
        oidcSession = null;
        const logoutUrl = new URL(`${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/logout`);
        logoutUrl.searchParams.set('post_logout_redirect_uri', `http://localhost:${WALLET_PORT}`);
        logoutUrl.searchParams.set('client_id', KEYCLOAK_WEB_CLIENT_ID);
        res.redirect(logoutUrl.toString());
    });

    app.get('/wallet/state', async (_req: Request, res: Response) => {
        let issuerInfo: Record<string, unknown> = {};
        try {
            const resp = await fetch(`http://localhost:${ISSUER_PORT}/api/info`);
            issuerInfo = (await resp.json()) as Record<string, unknown>;
        } catch {
            issuerInfo = { error: 'Emissor offline' };
        }

        res.json({
            oidcUser: oidcSession ? oidcSession.user : null,
            holderDid,
            holderPublicJwk: holderKeys.publicJwk,
            credentials: walletCredentials,
            issuerInfo,
        });
    });

    app.get('/wallet/audit-logs', async (_req: Request, res: Response) => {
        try {
            const resp = await fetch(`${VDR_ITALY_URL}/1.0/audit-logs`);
            const logs = (await resp.json()) as Array<{ timestamp: string }>;
            logs.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
            res.status(resp.status).json(logs);
        } catch (error) {
            res.status(500).json({ error: String(error) });
        }
    });

    app.post('/wallet/request-credential', async (req: Request, res: Response) => {
        try {
            if (!oidcSession) {
                res.status(401).json({
                    error: 'Faça login via Keycloak (UFF) antes de solicitar a emissão da credencial.',
                });
                return;
            }

            const resp = await fetch(`http://localhost:${ISSUER_PORT}/api/issue`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    Authorization: `Bearer ${oidcSession.accessToken}`,
                },
                body: JSON.stringify({
                    holderDid,
                    course: req.body.course,
                    university: req.body.university,
                }),
            });

            const data = (await resp.json()) as {
                error?: string;
                credentialId: string;
                issuerDid: string;
                vcJwt: string;
                decoded: { vc: { issuanceDate: string; credentialSubject: Record<string, unknown> } };
            };

            if (!resp.ok) {
                res.status(resp.status).json(data);
                return;
            }

            const stored: StoredCredential = {
                id: data.credentialId,
                type: 'AcademicAffiliationCredential',
                issuerDid: data.issuerDid,
                issuedAt: data.decoded.vc.issuanceDate,
                subject: data.decoded.vc.credentialSubject,
                vcJwt: data.vcJwt,
            };

            walletCredentials.unshift(stored);
            res.status(201).json(stored);
        } catch (error) {
            res.status(500).json({ error: String(error) });
        }
    });

    app.post('/wallet/present', async (req: Request, res: Response) => {
        try {
            const { credentialId } = req.body as { credentialId?: string };
            const cred =
                walletCredentials.find((c) => c.id === credentialId) || walletCredentials[0];

            if (!cred) {
                res.status(400).json({ error: 'Nenhuma credencial armazenada na carteira para apresentar' });
                return;
            }

            const nowSec = Math.floor(Date.now() / 1000);
            const vpPayload = {
                iss: holderDid,
                aud: 'did:fabric:it:unibo-verifier',
                iat: nowSec,
                exp: nowSec + 300,
                nonce: crypto.randomUUID(),
                vp: {
                    '@context': ['https://www.w3.org/2018/credentials/v1'],
                    type: ['VerifiablePresentation'],
                    verifiableCredential: [cred.vcJwt],
                },
            };

            const header = {
                alg: 'EdDSA',
                typ: 'JWT',
                kid: `${holderDid}#key-1`,
                jwk: holderKeys.publicJwk,
            };
            const encodedHeader = Buffer.from(JSON.stringify(header)).toString('base64url');
            const encodedPayload = Buffer.from(JSON.stringify(vpPayload)).toString('base64url');
            const signingInput = `${encodedHeader}.${encodedPayload}`;
            const signature = crypto.sign(
                null,
                Buffer.from(signingInput),
                crypto.createPrivateKey(holderKeys.privateKeyPem)
            );
            const vpJwt = `${signingInput}.${signature.toString('base64url')}`;

            const verifyResp = await fetch(`http://localhost:${VERIFIER_PORT}/api/verify`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ vpJwt }),
            });

            const verifyResult = await verifyResp.json();
            res.status(verifyResp.status).json(verifyResult);
        } catch (error) {
            res.status(500).json({ error: String(error) });
        }
    });

    app.post('/wallet/demo-revoke-issuer', async (_req: Request, res: Response) => {
        const resp = await fetch(`http://localhost:${ISSUER_PORT}/api/revoke-did`, {
            method: 'POST',
        });
        const data = await resp.json();
        res.status(resp.status).json(data);
    });

    app.listen(WALLET_PORT, () => {
        console.log(`\n====================================================================`);
        console.log(`[CARTEIRA DIGITAL WEB] Acesse no navegador: http://localhost:${WALLET_PORT}`);
        console.log(`====================================================================\n`);
    });
}

async function bootstrap(): Promise<void> {
    await startBrazilIssuer();
    startItalyVerifier();
    startDigitalWallet();
}

bootstrap().catch((err) => {
    console.error('Erro fatal ao iniciar o Testbed SSI:', err);
    process.exit(1);
});
