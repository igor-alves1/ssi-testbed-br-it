import * as crypto from 'crypto';
import express, { NextFunction, Request, Response } from 'express';
import * as path from 'path';
import * as QRCode from 'qrcode';
import {
    decodeJwt,
    fetchOpenBaoPublicJwk,
    generateEd25519KeyPair,
    PublicJwk,
    resolveHolderKeyFromJwt,
    signJwtEdDsa,
    signJwtWithOpenBao,
    verifyHolderJwt,
    verifyJwtEdDsa,
    verifyKeycloakAccessToken,
} from './crypto-utils';

const ISSUER_PORT = Number(process.env.ISSUER_PORT || 4001);
const VERIFIER_PORT = Number(process.env.VERIFIER_PORT || 4002);
const WALLET_PORT = Number(process.env.WALLET_PORT || 4000);

const stripTrailingSlash = (url: string): string => url.replace(/\/+$/, '');

const ISSUER_PUBLIC_URL = stripTrailingSlash(
    process.env.ISSUER_PUBLIC_URL || `http://localhost:${ISSUER_PORT}`
);
const VERIFIER_PUBLIC_URL = stripTrailingSlash(
    process.env.VERIFIER_PUBLIC_URL || `http://localhost:${VERIFIER_PORT}`
);

const VDR_BRAZIL_URL = process.env.VDR_BRAZIL_URL || 'http://localhost:3001';
const VDR_ITALY_URL = process.env.VDR_ITALY_URL || 'http://localhost:3002';
const KEYCLOAK_URL = process.env.KEYCLOAK_URL || 'http://localhost:8080/auth';
const KEYCLOAK_REALM = process.env.KEYCLOAK_REALM || 'testbed-br-it';
const KEYCLOAK_VERIFIER_CLIENT_ID = process.env.KEYCLOAK_CLIENT_ID || 'verifier-italia';
const KEYCLOAK_VERIFIER_CLIENT_SECRET =
    process.env.KEYCLOAK_CLIENT_SECRET || 'testbed-verifier-secret-2026';
const KEYCLOAK_WEB_CLIENT_ID = process.env.KEYCLOAK_WEB_CLIENT_ID || 'wallet-web-app';

const OPENBAO_ADDR = process.env.OPENBAO_ADDR || 'http://localhost:8200';
const OPENBAO_TOKEN = process.env.OPENBAO_TOKEN || 'openbao-root-ssi';
const OPENBAO_ISSUER_KEY = process.env.OPENBAO_ISSUER_KEY || 'uff-issuer-key';

function urlToDidWeb(urlStr: string): string {
    const parsed = new URL(urlStr);
    return `did:web:${encodeURIComponent(parsed.host)}`;
}

interface IssuerIdentity {
    did: string; // Sovereign anchor on Hyperledger Fabric (did:fabric:br:...)
    webDid: string; // W3C HTTPS bridge for mobile wallets (did:web:...)
    publicJwk: PublicJwk;
}

interface StudentAttributes {
    name: string;
    registrationId: string;
    email: string;
    course: string;
    university: string;
}

interface PreAuthOfferSession {
    preAuthorizedCode: string;
    student: StudentAttributes;
    createdAt: number;
    expiresAt: number;
    used: boolean;
}

interface VciTokenSession {
    accessToken: string;
    cNonce: string;
    student: StudentAttributes;
    expiresAt: number;
    issuedCredentialId?: string;
}

interface VpVerificationResult {
    verified: boolean;
    verifiedAt: string;
    holderDid: string;
    issuerDid: string;
    fabricResolution: unknown;
    verifiedClaims: Record<string, unknown>;
    keycloakToken: Record<string, unknown>;
    decodedKeycloakJwt: Record<string, unknown> | null;
}

interface VpSession {
    sessionId: string;
    state: string;
    nonce: string;
    status: 'pending' | 'verified' | 'rejected';
    createdAt: number;
    expiresAt: number;
    error?: string;
    result?: VpVerificationResult;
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

function corsMiddleware(req: Request, res: Response, next: NextFunction): void {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
    }
    next();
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
        console.error(`[AUDIT LOG ERROR] Failed to record event ${eventType}:`, err);
    }
}

// ============================================================================
// SHARED ISSUANCE PIPELINE (OpenBao KMS + Fabric Org1 Audit)
// ============================================================================
async function issueAcademicVcJwt(
    issuerIdentity: IssuerIdentity,
    holderDid: string,
    student: StudentAttributes,
    flowLabel: 'openid4vci' | 'browser-sim',
    holderJwk?: PublicJwk,
    holderKid?: string
): Promise<{
    credentialId: string;
    vcJwt: string;
    vcPayload: Record<string, unknown>;
}> {
    const nowSec = Math.floor(Date.now() / 1000);
    const issuedAtSec = nowSec - 60;
    const expiresAtSec = nowSec + 86400 * 180;
    const credentialId = `urn:uuid:${crypto.randomUUID()}`;

    const useDidWebBridge = flowLabel === 'openid4vci' && ISSUER_PUBLIC_URL.startsWith('https://');
    const jwtIssuerDid = useDidWebBridge ? issuerIdentity.webDid : issuerIdentity.did;

    const vcPayload: Record<string, unknown> = {
        iss: jwtIssuerDid,
        sub: holderDid,
        nbf: issuedAtSec,
        iat: issuedAtSec,
        exp: expiresAtSec,
        jti: credentialId,
        ...(holderJwk
            ? {
                cnf: {
                    jwk: holderJwk,
                    ...(holderKid ? { kid: holderKid } : {}),
                },
            }
            : {}),
        vc: {
            '@context': ['https://www.w3.org/2018/credentials/v1'],
            id: credentialId,
            type: ['VerifiableCredential', 'AcademicAffiliationCredential'],
            issuer: jwtIssuerDid,
            issuanceDate: new Date(issuedAtSec * 1000).toISOString(),
            expirationDate: new Date(expiresAtSec * 1000).toISOString(),
            credentialSubject: {
                id: holderDid,
                name: student.name,
                registrationId: student.registrationId,
                email: student.email,
                course: student.course,
                university: student.university,
                country: 'BR',
            },
            evidence: [
                {
                    type: ['FabricLedgerAnchor'],
                    fabricDid: issuerIdentity.did,
                    mspId: 'Org1MSP',
                    channel: 'mychannel',
                },
            ],
        },
    };

    const vcJwt = await signJwtWithOpenBao(
        vcPayload,
        `${jwtIssuerDid}#key-1`,
        OPENBAO_ADDR,
        OPENBAO_TOKEN,
        OPENBAO_ISSUER_KEY
    );

    await appendAuditLog(
        VDR_BRAZIL_URL,
        'CREDENTIAL_ISSUED',
        issuerIdentity.did,
        vcJwt,
        `type=AcademicAffiliationCredential;flow=${flowLabel};oidcVerified=true;kms=openbao;jti=${credentialId}`
    );

    return { credentialId, vcJwt, vcPayload };
}

// ============================================================================
// SHARED VERIFICATION PIPELINE (Holder Key + Fabric Org2 + Keycloak JWT)
// ============================================================================
async function resolveCanonicalFabricDid(unverifiedVc: Record<string, unknown>): Promise<string> {
    const vcClaimObj = unverifiedVc.vc as
        | {
              issuer?: string | { id?: string };
              evidence?: Array<{ fabricDid?: string }>;
          }
        | undefined;

    const rawIss = String(
        unverifiedVc.iss ||
            (typeof vcClaimObj?.issuer === 'string' ? vcClaimObj.issuer : vcClaimObj?.issuer?.id) ||
            ''
    );

    if (rawIss.startsWith('did:fabric:')) {
        return rawIss;
    }

    // 1. Extract canonical did:fabric anchor directly from signed VC evidence
    const anchoredDid = vcClaimObj?.evidence?.find(
        (ev) => typeof ev.fabricDid === 'string' && ev.fabricDid.startsWith('did:fabric:')
    )?.fabricDid;
    if (anchoredDid) {
        return anchoredDid;
    }

    // 2. Fallback: resolve alsoKnownAs from issuer's /.well-known/did.json
    if (rawIss.startsWith('did:web:')) {
        const host = decodeURIComponent(rawIss.slice('did:web:'.length));
        const didJsonResp = await fetch(`https://${host}/.well-known/did.json`);
        if (didJsonResp.ok) {
            const didDoc = (await didJsonResp.json()) as { alsoKnownAs?: string[] };
            const mapped = didDoc.alsoKnownAs?.find((aka) => aka.startsWith('did:fabric:'));
            if (mapped) {
                return mapped;
            }
        }
    }

    throw new Error(`Unable to map issuer '${rawIss}' to a sovereign DID anchored on Hyperledger Fabric`);
}

async function verifyAcademicVpJwt(
    incomingJwt: string,
    expectedNonce?: string,
    flowLabel: 'openid4vp' | 'browser-sim' = 'openid4vp'
): Promise<VpVerificationResult> {
    const { header: outerHeader, payload: outerPayload } = decodeJwt(incomingJwt);

    let vcJwt = '';
    let holderDid = '';
    let hasVpProof = false;

    const vpBody = outerPayload.vp as { verifiableCredential?: unknown[] } | undefined;
    if (vpBody && Array.isArray(vpBody.verifiableCredential)) {
        // Case 1: Signed VP JWT wrapping the VC
        const resolved = resolveHolderKeyFromJwt(outerHeader, outerPayload);
        holderDid = resolved.holderDid;
        verifyHolderJwt(incomingJwt, resolved.holderJwk);
        hasVpProof = true;

        if (expectedNonce && outerPayload.nonce !== expectedNonce) {
            throw new Error(
                `Invalid VP nonce: expected '${expectedNonce}', received '${String(outerPayload.nonce || '')}'`
            );
        }

        const rawFirstVc = vpBody.verifiableCredential[0];
        vcJwt = typeof rawFirstVc === 'string' ? rawFirstVc : '';
        if (!vcJwt) {
            throw new Error('No Verifiable Credential (JWT-VC) found inside vp.verifiableCredential');
        }
    } else if (outerPayload.vc && typeof outerPayload.vc === 'object') {
        // Case 2: Direct JWT-VC token sent by wallet when require_cryptographic_holder_binding = false
        vcJwt = incomingJwt;
        const innerVc = outerPayload.vc as { credentialSubject?: Record<string, unknown> };
        holderDid =
            String(outerPayload.sub || innerVc.credentialSubject?.id || '').split('#')[0] || 'holder-unbound';
    } else {
        throw new Error('Incoming token contains neither a VP (vp.verifiableCredential) nor a VC (vc) structure');
    }

    // 4. Resolve canonical institutional DID (did:fabric:br:...) on the Italian Fabric node (:3002)
    const { payload: unverifiedVc } = decodeJwt(vcJwt);
    const issuerFabricDid = await resolveCanonicalFabricDid(unverifiedVc);

    const vdrResp = await fetch(`${VDR_ITALY_URL}/1.0/identifiers/${encodeURIComponent(issuerFabricDid)}`);
    if (!vdrResp.ok) {
        throw new Error(`Issuer DID (${issuerFabricDid}) not found on the Italian ledger node (:3002)`);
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
            issuerFabricDid,
            incomingJwt,
            `reason=issuer_did_deactivated;flow=${flowLabel}`
        );
        const revokedErr = new Error(
            'Credential rejected: the issuing institution DID has been revoked/deactivated on Hyperledger Fabric.'
        );
        (revokedErr as Error & { statusCode?: number; fabricResolution?: unknown }).statusCode = 403;
        (revokedErr as Error & { fabricResolution?: unknown }).fabricResolution = didResolution;
        throw revokedErr;
    }

    // 5. Verify UFF's Ed25519 signature (OpenBao KMS) strictly against the public key anchored on the Italian peer
    const activeKeyId = didResolution.didDocument.assertionMethod[0];
    const activeMethod = didResolution.didDocument.verificationMethod.find((vm) => vm.id === activeKeyId);
    if (!activeMethod) {
        throw new Error('No active assertion key found in the Fabric DID Document');
    }

    const verifiedVc = verifyJwtEdDsa(vcJwt, activeMethod.publicKeyJwk);
    const verifiedVcObj = verifiedVc.vc as {
        type?: string[];
        credentialSubject?: Record<string, unknown>;
    };

    const types = verifiedVcObj?.type || [];
    if (!types.includes('AcademicAffiliationCredential')) {
        throw new Error(`Unexpected credential type: ${types.join(', ')}`);
    }

    // 6. Validate Holder Binding (VP signer === VC subject)
    const subjectObj = verifiedVcObj.credentialSubject || {};
    const subjectDid = String(verifiedVc.sub || subjectObj.id || '').split('#')[0];
    if (hasVpProof && subjectDid !== holderDid) {
        throw new Error(
            `Holder Binding mismatch: presenter (${holderDid}) does not match credential subject (${subjectDid})`
        );
    }

    // 7. Exchange verified proof for a Federated OIDC JWT via Keycloak
    let keycloakTokenData: Record<string, unknown> = {
        warning: 'KEYCLOAK_CLIENT_SECRET was not provided when starting the server',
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

    // 8. Commit immutable audit record on Hyperledger Fabric via Italy (Org2MSP)
    await appendAuditLog(
        VDR_ITALY_URL,
        'CREDENTIAL_VERIFIED',
        issuerFabricDid,
        incomingJwt,
        `ownerMSP=${didResolution.didDocumentMetadata.ownerMSP};flow=${flowLabel};oidcIssued=${Boolean(
            decodedKeycloakJwt
        )}`
    );

    return {
        verified: true,
        verifiedAt: new Date().toISOString(),
        holderDid,
        issuerDid: issuerFabricDid,
        fabricResolution: didResolution,
        verifiedClaims: subjectObj,
        keycloakToken: keycloakTokenData,
        decodedKeycloakJwt,
    };
}

// ============================================================================
// 1. BRAZIL ISSUER AGENT (:4001) — OpenID4VCI + W3C did:web <-> did:fabric Bridge
// ============================================================================
async function startBrazilIssuer(): Promise<IssuerIdentity> {
    const publicJwk = await fetchOpenBaoPublicJwk(OPENBAO_ADDR, OPENBAO_TOKEN, OPENBAO_ISSUER_KEY);

    const keyFingerprint = sha256Hex(publicJwk.x).slice(0, 8);
    const issuerIdentity: IssuerIdentity = {
        did: `did:fabric:br:uff-reitoria-${keyFingerprint}`,
        webDid: urlToDidWeb(ISSUER_PUBLIC_URL),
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
                serviceEndpoint: ISSUER_PUBLIC_URL,
            }),
        });
        if (!regResp.ok) {
            const errText = await regResp.text();
            throw new Error(`Failed to anchor issuer DID on Hyperledger Fabric: ${errText}`);
        }
        console.log(`[BRAZIL - ISSUER] OpenBao key anchored on Fabric (Org1): ${issuerIdentity.did}`);
    } else {
        console.log(`[BRAZIL - ISSUER] OpenBao-backed DID loaded from Fabric: ${issuerIdentity.did}`);
    }

    const preAuthOffers = new Map<string, PreAuthOfferSession>();
    const vciTokens = new Map<string, VciTokenSession>();

    const app = express();
    app.use(corsMiddleware);
    app.use(express.json({ limit: '2mb' }));
    app.use(express.urlencoded({ extended: true, limit: '2mb' }));

    // ---------------- W3C DID:WEB -> HYPERLEDGER FABRIC BRIDGE ----------------
    app.get('/.well-known/did.json', async (_req: Request, res: Response) => {
        try {
            const vdrResp = await fetch(
                `${VDR_BRAZIL_URL}/1.0/identifiers/${encodeURIComponent(issuerIdentity.did)}`
            );
            if (!vdrResp.ok) {
                res.status(404).json({ error: 'Institutional DID not found on Hyperledger Fabric' });
                return;
            }

            const fabricResolution = (await vdrResp.json()) as {
                didDocument: {
                    verificationMethod: Array<{ id: string; publicKeyJwk: PublicJwk }>;
                    assertionMethod: string[];
                };
                didDocumentMetadata: { deactivated: boolean };
            };

            if (fabricResolution.didDocumentMetadata?.deactivated) {
                res.status(410).json({
                    error: 'Institutional DID has been revoked/deactivated on Hyperledger Fabric',
                });
                return;
            }

            const activeFabricKeyId = fabricResolution.didDocument.assertionMethod[0];
            const activeFabricVm = fabricResolution.didDocument.verificationMethod.find(
                (vm) => vm.id === activeFabricKeyId
            );
            const activeJwk = activeFabricVm?.publicKeyJwk || issuerIdentity.publicJwk;

            const webKeyId = `${issuerIdentity.webDid}#key-1`;

            res.json({
                '@context': [
                    'https://www.w3.org/ns/did/v1',
                    'https://w3id.org/security/suites/jws-2020/v1',
                ],
                id: issuerIdentity.webDid,
                alsoKnownAs: [issuerIdentity.did],
                verificationMethod: [
                    {
                        id: webKeyId,
                        type: 'JsonWebKey2020',
                        controller: issuerIdentity.webDid,
                        publicKeyJwk: activeJwk,
                    },
                ],
                authentication: [webKeyId],
                assertionMethod: [webKeyId],
            });
        } catch (error) {
            res.status(500).json({ error: String(error) });
        }
    });

    // ---------------- OPENID4VCI METADATA (Draft 11 + Draft 13/14) ----------------
    app.get('/.well-known/openid-credential-issuer', (_req: Request, res: Response) => {
        const credentialDisplay = [
            {
                name: 'UFF Academic Affiliation (Brazil)',
                locale: 'en-US',
                background_color: '#064e3b',
                text_color: '#ffffff',
                description: 'Verifiable Academic Affiliation Credential — Universidade Federal Fluminense',
            },
        ];

        const claimsMetadata = {
            credentialSubject: {
                name: { display: [{ name: 'Full Name', locale: 'en-US' }] },
                registrationId: { display: [{ name: 'Student ID', locale: 'en-US' }] },
                email: { display: [{ name: 'Institutional Email', locale: 'en-US' }] },
                course: { display: [{ name: 'Academic Program', locale: 'en-US' }] },
                university: { display: [{ name: 'Home University', locale: 'en-US' }] },
                country: { display: [{ name: 'Country', locale: 'en-US' }] },
            },
        };

        res.json({
            credential_issuer: ISSUER_PUBLIC_URL,
            authorization_servers: [ISSUER_PUBLIC_URL],
            authorization_server: ISSUER_PUBLIC_URL,
            credential_endpoint: `${ISSUER_PUBLIC_URL}/vci/credential`,
            token_endpoint: `${ISSUER_PUBLIC_URL}/vci/token`,
            display: [
                {
                    name: 'Universidade Federal Fluminense (UFF - Brazil)',
                    locale: 'en-US',
                },
            ],
            credential_configurations_supported: {
                AcademicAffiliationCredential: {
                    format: 'jwt_vc_json',
                    scope: 'AcademicAffiliationCredential',
                    cryptographic_binding_methods_supported: ['jwk', 'did:key', 'did:jwk', 'did'],
                    credential_signing_alg_values_supported: ['EdDSA', 'ES256'],
                    proof_types_supported: {
                        jwt: {
                            proof_signing_alg_values_supported: ['ES256', 'EdDSA', 'ES256K'],
                        },
                    },
                    credential_definition: {
                        type: ['VerifiableCredential', 'AcademicAffiliationCredential'],
                        ...claimsMetadata,
                    },
                    display: credentialDisplay,
                },
            },
            credentials_supported: [
                {
                    id: 'AcademicAffiliationCredential',
                    format: 'jwt_vc_json',
                    types: ['VerifiableCredential', 'AcademicAffiliationCredential'],
                    cryptographic_binding_methods_supported: ['jwk', 'did:key', 'did:jwk', 'did'],
                    cryptographic_suites_supported: ['ES256', 'EdDSA', 'ES256K'],
                    display: credentialDisplay,
                    ...claimsMetadata,
                },
            ],
        });
    });

    app.get('/.well-known/oauth-authorization-server', (_req: Request, res: Response) => {
        res.json({
            issuer: ISSUER_PUBLIC_URL,
            token_endpoint: `${ISSUER_PUBLIC_URL}/vci/token`,
            grant_types_supported: ['urn:ietf:params:oauth:grant-type:pre-authorized_code'],
            token_endpoint_auth_methods_supported: ['none'],
            'pre-authorized_grant_anonymous_access_supported': true,
        });
    });

    app.get('/.well-known/openid-configuration', (_req: Request, res: Response) => {
        res.json({
            issuer: ISSUER_PUBLIC_URL,
            token_endpoint: `${ISSUER_PUBLIC_URL}/vci/token`,
            grant_types_supported: ['urn:ietf:params:oauth:grant-type:pre-authorized_code'],
            token_endpoint_auth_methods_supported: ['none'],
        });
    });

    // ---------------- CREDENTIAL OFFER CREATION + QR CODE ----------------
    app.post('/vci/offer', async (req: Request, res: Response) => {
        try {
            const authHeader = req.headers.authorization || '';
            if (!authHeader.startsWith('Bearer ')) {
                res.status(401).json({
                    error: 'OIDC authentication (Keycloak Bearer Token) is required to generate an OpenID4VCI offer.',
                });
                return;
            }

            const bearerToken = authHeader.slice(7).trim();
            const realmIssuerUrl = `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}`;
            const jwksUrl = `${realmIssuerUrl}/protocol/openid-connect/certs`;

            const verifiedOidcClaims = await verifyKeycloakAccessToken(bearerToken, jwksUrl, realmIssuerUrl);

            const { course, university } = req.body as { course?: string; university?: string };
            if (!course) {
                res.status(400).json({ error: 'Field course is required' });
                return;
            }

            const student: StudentAttributes = {
                name: String(verifiedOidcClaims.name || verifiedOidcClaims.preferred_username || 'UFF Student'),
                registrationId: String(verifiedOidcClaims.preferred_username || verifiedOidcClaims.sub || ''),
                email: String(verifiedOidcClaims.email || ''),
                course,
                university: university || 'Universidade Federal Fluminense (UFF)',
            };

            const preAuthorizedCode = crypto.randomBytes(24).toString('base64url');
            const now = Date.now();
            preAuthOffers.set(preAuthorizedCode, {
                preAuthorizedCode,
                student,
                createdAt: now,
                expiresAt: now + 10 * 60 * 1000,
                used: false,
            });

            const credentialOffer = {
                credential_issuer: ISSUER_PUBLIC_URL,
                credential_configuration_ids: ['AcademicAffiliationCredential'],
                credentials: ['AcademicAffiliationCredential'],
                grants: {
                    'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
                        'pre-authorized_code': preAuthorizedCode,
                        user_pin_required: false,
                    },
                },
            };

            const credentialOfferUri = `openid-credential-offer://?credential_offer=${encodeURIComponent(
                JSON.stringify(credentialOffer)
            )}`;

            const qrcode = await QRCode.toDataURL(credentialOfferUri, {
                errorCorrectionLevel: 'M',
                margin: 2,
                width: 300,
            });

            console.log(
                `[OPENID4VCI] Offer created for ${student.name} (${student.registrationId}) -> code=${preAuthorizedCode.slice(0, 10)}...`
            );

            res.status(201).json({
                preAuthorizedCode,
                credentialOffer,
                credentialOfferUri,
                qrcode,
                expiresIn: 600,
            });
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            res.status(401).json({ error: msg });
        }
    });

    app.get('/vci/offer-status/:code', (req: Request, res: Response) => {
        const offer = preAuthOffers.get(String(req.params.code || ''));
        if (!offer) {
            res.status(404).json({ status: 'not_found' });
            return;
        }
        let issued = false;
        for (const tok of vciTokens.values()) {
            if (tok.student.registrationId === offer.student.registrationId && tok.issuedCredentialId) {
                issued = true;
            }
        }
        res.json({
            status: issued ? 'issued' : offer.used ? 'token_exchanged' : 'pending',
        });
    });

    // ---------------- TOKEN ENDPOINT (PRE-AUTHORIZED CODE) ----------------
    app.post('/vci/token', (req: Request, res: Response) => {
        const grantType = String(req.body.grant_type || '');
        const preAuthCode = String(req.body['pre-authorized_code'] || req.body.pre_authorized_code || '');

        if (grantType !== 'urn:ietf:params:oauth:grant-type:pre-authorized_code') {
            res.status(400).json({
                error: 'unsupported_grant_type',
                error_description: 'Only pre-authorized_code grant is supported.',
            });
            return;
        }

        const offer = preAuthOffers.get(preAuthCode);
        if (!offer || offer.used || offer.expiresAt < Date.now()) {
            res.status(400).json({
                error: 'invalid_grant',
                error_description: 'Invalid, expired, or already redeemed pre-authorized_code.',
            });
            return;
        }

        offer.used = true;

        const accessToken = crypto.randomBytes(32).toString('base64url');
        const cNonce = crypto.randomBytes(16).toString('base64url');

        vciTokens.set(accessToken, {
            accessToken,
            cNonce,
            student: offer.student,
            expiresAt: Date.now() + 5 * 60 * 1000,
        });

        console.log(`[OPENID4VCI] Access token issued for student ID ${offer.student.registrationId}`);

        res.json({
            access_token: accessToken,
            token_type: 'bearer',
            expires_in: 300,
            c_nonce: cNonce,
            c_nonce_expires_in: 300,
        });
    });

    // ---------------- CREDENTIAL ISSUANCE ENDPOINT (/vci/credential) ----------------
    app.post('/vci/credential', async (req: Request, res: Response) => {
        try {
            const authHeader = req.headers.authorization || '';
            if (!authHeader.toLowerCase().startsWith('bearer ')) {
                res.status(401).json({ error: 'invalid_token', error_description: 'Missing Bearer token' });
                return;
            }

            const accessToken = authHeader.slice(7).trim();
            const tokenSession = vciTokens.get(accessToken);
            if (!tokenSession || tokenSession.expiresAt < Date.now()) {
                res.status(401).json({ error: 'invalid_token', error_description: 'Invalid or expired access token' });
                return;
            }

            // Supports OpenID4VCI Draft 11/13 (proof.jwt) and Draft 14+ (proofs.jwt[0])
            const singleProof = req.body?.proof as { proof_type?: string; jwt?: string } | string | undefined;
            const multiProofs = req.body?.proofs as
                | { jwt?: string[] | string }
                | Array<{ proof_type?: string; jwt?: string }>
                | undefined;

            let proofJwt = '';
            if (typeof singleProof === 'string') {
                proofJwt = singleProof;
            } else if (singleProof && typeof singleProof.jwt === 'string') {
                proofJwt = singleProof.jwt;
            } else if (Array.isArray(multiProofs) && typeof multiProofs[0]?.jwt === 'string') {
                proofJwt = multiProofs[0].jwt;
            } else if (multiProofs && !Array.isArray(multiProofs)) {
                if (Array.isArray(multiProofs.jwt) && typeof multiProofs.jwt[0] === 'string') {
                    proofJwt = multiProofs.jwt[0];
                } else if (typeof multiProofs.jwt === 'string') {
                    proofJwt = multiProofs.jwt;
                }
            }

            if (!proofJwt) {
                console.error('[OPENID4VCI] Unrecognized proof payload:', JSON.stringify(req.body));
                res.status(400).json({
                    error: 'invalid_or_missing_proof',
                    error_description: 'Missing Proof of Possession JWT (expected proof.jwt or proofs.jwt[0])',
                });
                return;
            }

            const { header: proofHeader, payload: proofPayload } = decodeJwt(proofJwt);
            if (proofHeader.typ !== 'openid4vci-proof+jwt') {
                res.status(400).json({
                    error: 'invalid_proof',
                    error_description: `Invalid proof JWT typ: '${String(proofHeader.typ)}'`,
                });
                return;
            }

            const allowedProofAlgs = ['EdDSA', 'ES256', 'ES256K'];
            if (!allowedProofAlgs.includes(String(proofHeader.alg || ''))) {
                res.status(400).json({
                    error: 'invalid_proof',
                    error_description: `Unsupported proof JWT algorithm: '${String(proofHeader.alg)}'`,
                });
                return;
            }

            const { holderDid, holderJwk } = resolveHolderKeyFromJwt(proofHeader, proofPayload);
            verifyHolderJwt(proofJwt, holderJwk);

            const aud = proofPayload.aud;
            const audMatches = Array.isArray(aud)
                ? aud.map((a) => stripTrailingSlash(String(a))).includes(ISSUER_PUBLIC_URL)
                : stripTrailingSlash(String(aud || '')) === ISSUER_PUBLIC_URL;

            if (!audMatches) {
                res.status(400).json({
                    error: 'invalid_proof',
                    error_description: `Invalid proof JWT aud: expected '${ISSUER_PUBLIC_URL}', received '${String(
                        aud
                    )}'`,
                });
                return;
            }

            if (proofPayload.nonce !== tokenSession.cNonce) {
                res.status(400).json({
                    error: 'invalid_proof',
                    error_description: 'Invalid c_nonce in proof JWT',
                    c_nonce: tokenSession.cNonce,
                    c_nonce_expires_in: 300,
                });
                return;
            }

            const { credentialId, vcJwt } = await issueAcademicVcJwt(
                issuerIdentity,
                holderDid,
                tokenSession.student,
                'openid4vci',
                holderJwk,
                typeof proofHeader.kid === 'string' ? proofHeader.kid : undefined
            );

            tokenSession.issuedCredentialId = credentialId;
            const nextNonce = crypto.randomBytes(16).toString('base64url');
            tokenSession.cNonce = nextNonce;

            console.log(
                `[OPENID4VCI] VC signed via OpenBao (${issuerIdentity.webDid} -> ${issuerIdentity.did}) for ${tokenSession.student.name}`
            );

            res.status(200).json({
                format: 'jwt_vc_json',
                credential: vcJwt,
                c_nonce: nextNonce,
                c_nonce_expires_in: 300,
            });
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            console.error('[OPENID4VCI ERROR]', msg);
            res.status(400).json({ error: 'invalid_proof', error_description: msg });
        }
    });

    // ---------------- LEGACY ENDPOINTS (BROWSER SIMULATOR FALLBACK) ----------------
    app.get('/api/info', (_req: Request, res: Response) => {
        res.json({
            role: 'Issuer (Brazil - UFF)',
            did: issuerIdentity.did,
            webDid: issuerIdentity.webDid,
            publicUrl: ISSUER_PUBLIC_URL,
            publicKeyJwk: issuerIdentity.publicJwk,
            kmsProvider: `OpenBao Transit (${OPENBAO_ISSUER_KEY})`,
            oidcAuthority: `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}`,
            vdrGateway: VDR_BRAZIL_URL,
        });
    });

    app.post('/api/issue', async (req: Request, res: Response) => {
        try {
            const authHeader = req.headers.authorization || '';
            if (!authHeader.startsWith('Bearer ')) {
                res.status(401).json({ error: 'Keycloak Bearer Token is required.' });
                return;
            }

            const bearerToken = authHeader.slice(7).trim();
            const realmIssuerUrl = `${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}`;
            const jwksUrl = `${realmIssuerUrl}/protocol/openid-connect/certs`;
            const verifiedOidcClaims = await verifyKeycloakAccessToken(bearerToken, jwksUrl, realmIssuerUrl);

            const { holderDid, course, university } = req.body as {
                holderDid?: string;
                course?: string;
                university?: string;
            };
            if (!holderDid || !course) {
                res.status(400).json({ error: 'holderDid and course are required' });
                return;
            }

            const student: StudentAttributes = {
                name: String(verifiedOidcClaims.name || verifiedOidcClaims.preferred_username || ''),
                registrationId: String(verifiedOidcClaims.preferred_username || verifiedOidcClaims.sub || ''),
                email: String(verifiedOidcClaims.email || ''),
                course,
                university: university || 'Universidade Federal Fluminense (UFF)',
            };

            const { credentialId, vcJwt, vcPayload } = await issueAcademicVcJwt(
                issuerIdentity,
                holderDid,
                student,
                'browser-sim'
            );

            res.status(201).json({
                credentialId,
                issuerDid: issuerIdentity.did,
                vcJwt,
                decoded: vcPayload,
            });
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            res.status(401).json({ error: msg });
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
        console.log(`[BRAZIL - ISSUER] WARNING: DID ${issuerIdentity.did} revoked on Hyperledger Fabric!`);
        res.json({ message: 'Issuer institutional DID revoked on Hyperledger Fabric', resolution: data });
    });

    app.listen(ISSUER_PORT, () => {
        console.log(
            `[BRAZIL - ISSUER] Listening on http://localhost:${ISSUER_PORT} (Bridge: ${issuerIdentity.webDid} -> ${issuerIdentity.did})`
        );
    });

    return issuerIdentity;
}

/**
 * Extracts the inner VP/VC JWT from vp_token (supports OpenID4VP 1.0 DCQL JSON map and legacy string/array)
 */
function extractVpJwtFromVpToken(rawVpToken: unknown): string {
    if (!rawVpToken) return '';

    let parsed: unknown = rawVpToken;
    if (typeof rawVpToken === 'string') {
        const trimmed = rawVpToken.trim();
        if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
            parsed = JSON.parse(trimmed);
        } else {
            return trimmed;
        }
    }

    if (typeof parsed === 'string') {
        return parsed.trim();
    }

    if (Array.isArray(parsed)) {
        return extractVpJwtFromVpToken(parsed[0]);
    }

    if (typeof parsed === 'object' && parsed !== null) {
        const firstEntry = Object.values(parsed as Record<string, unknown>)[0];
        return extractVpJwtFromVpToken(firstEntry);
    }

    return '';
}

// ============================================================================
// 2. ITALY VERIFIER AGENT (:4002) — OpenID4VP 1.0 (DCQL + JAR + direct_post)
// ============================================================================
function startItalyVerifier(): void {
    const vpSessions = new Map<string, VpSession>();
    const verifierKeys = generateEd25519KeyPair();
    const verifierWebDid = urlToDidWeb(VERIFIER_PUBLIC_URL);
    const useSignedDidWebJar = VERIFIER_PUBLIC_URL.startsWith('https://');
    const vpClientIdPrefix = process.env.VP_CLIENT_ID_PREFIX ?? 'decentralized_identifier:';

    const app = express();
    app.use(corsMiddleware);
    app.use(express.json({ limit: '2mb' }));
    app.use(express.urlencoded({ extended: true, limit: '2mb' }));

    const getResponseUri = (): string => `${VERIFIER_PUBLIC_URL}/vp/direct_post`;
    const getClientId = (): string =>
        useSignedDidWebJar
            ? `${vpClientIdPrefix}${verifierWebDid}`
            : `redirect_uri:${getResponseUri()}`;

    // W3C did:web Document for the Italian Verifier to authenticate signed JAR Request Objects
    app.get('/.well-known/did.json', (_req: Request, res: Response) => {
        const keyId = `${verifierWebDid}#key-1`;
        res.json({
            '@context': [
                'https://www.w3.org/ns/did/v1',
                'https://w3id.org/security/suites/jws-2020/v1',
            ],
            id: verifierWebDid,
            verificationMethod: [
                {
                    id: keyId,
                    type: 'JsonWebKey2020',
                    controller: verifierWebDid,
                    publicKeyJwk: verifierKeys.publicJwk,
                },
            ],
            authentication: [keyId],
            assertionMethod: [keyId],
        });
    });

    // ---------------- CREATE OPENID4VP 1.0 SESSION + QR CODE ----------------
    app.post('/vp/request', async (_req: Request, res: Response) => {
        try {
            const sessionId = crypto.randomUUID();
            const state = crypto.randomBytes(16).toString('base64url');
            const nonce = crypto.randomBytes(16).toString('base64url');
            const now = Date.now();

            vpSessions.set(sessionId, {
                sessionId,
                state,
                nonce,
                status: 'pending',
                createdAt: now,
                expiresAt: now + 10 * 60 * 1000,
            });

            const clientId = getClientId();
            const requestUri = `${VERIFIER_PUBLIC_URL}/vp/request-object/${sessionId}`;
            const authorizationRequestUri = `openid4vp://?client_id=${encodeURIComponent(
                clientId
            )}&request_uri=${encodeURIComponent(requestUri)}`;

            const qrCodeDataUrl = await QRCode.toDataURL(authorizationRequestUri, {
                errorCorrectionLevel: 'M',
                margin: 2,
                width: 300,
            });

            console.log(`[OPENID4VP 1.0] Created DCQL session: ${sessionId} (client_id=${clientId})`);

            res.status(201).json({
                sessionId,
                state,
                nonce,
                verifierPublicUrl: VERIFIER_PUBLIC_URL,
                requestUri,
                authorizationRequestUri,
                qrCodeDataUrl,
            });
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            res.status(500).json({ error: msg });
        }
    });

    // ---------------- RETURN SIGNED REQUEST OBJECT (OpenID4VP 1.0 + DCQL) ----------------
    app.all('/vp/request-object/:sessionId', (req: Request, res: Response) => {
        const sessionId = String(req.params.sessionId || '');
        const session = vpSessions.get(sessionId);

        if (!session || session.expiresAt < Date.now()) {
            res.status(404).json({ error: 'OpenID4VP session not found or expired' });
            return;
        }

        const responseUri = getResponseUri();
        const clientId = getClientId();
        const nowSec = Math.floor(Date.now() / 1000);

        const authorizationRequest: Record<string, unknown> = {
            iss: clientId,
            aud: 'https://self-issued.me/v2',
            iat: nowSec,
            exp: nowSec + 600,
            client_id: clientId,
            response_type: 'vp_token',
            response_mode: 'direct_post',
            response_uri: responseUri,
            nonce: session.nonce,
            state: session.state,
            client_metadata: {
                client_name: 'Università Partner (Italy - Org2MSP)',
                vp_formats_supported: {
                    jwt_vc_json: {
                        alg_values: ['ES256', 'EdDSA', 'ES256K'],
                    },
                },
            },
            dcql_query: {
                credentials: [
                    {
                        id: 'uff_academic_affiliation',
                        format: 'jwt_vc_json',
                        require_cryptographic_holder_binding: false,
                        meta: {
                            type_values: [
                                ['AcademicAffiliationCredential'],
                                [
                                    'https://www.w3.org/2018/credentials#VerifiableCredential',
                                    'AcademicAffiliationCredential',
                                ],
                                ['VerifiableCredential', 'AcademicAffiliationCredential'],
                                ['https://www.w3.org/2018/credentials#VerifiableCredential'],
                                ['VerifiableCredential'],
                            ],
                        },
                    },
                ],
            },
        };

        console.log(`[OPENID4VP 1.0] Mobile wallet fetched DCQL Request Object for session ${sessionId}`);

        if (useSignedDidWebJar) {
            const signedRequestJwt = signJwtEdDsa(
                authorizationRequest,
                verifierKeys.privateKeyPem,
                `${verifierWebDid}#key-1`,
                'oauth-authz-req+jwt'
            );
            res.type('application/oauth-authz-req+jwt').status(200).send(signedRequestJwt);
            return;
        }

        res.status(200).json(authorizationRequest);
    });

    // ---------------- RECEIVE WALLET DCQL PRESENTATION (DIRECT POST) ----------------
    app.post('/vp/direct_post', async (req: Request, res: Response) => {
        const state = String(req.body?.state || '');
        const rawVpToken = req.body?.vp_token;

        if (req.body?.error) {
            console.error('[OPENID4VP WALLET ERROR]', req.body);
        }

        const session = Array.from(vpSessions.values()).find((s) => s.state === state);
        if (!session) {
            res.status(400).json({ error: 'invalid_request', error_description: 'Unknown state parameter' });
            return;
        }

        try {
            if (req.body?.error) {
                throw new Error(`${String(req.body.error)}: ${String(req.body.error_description || '')}`);
            }

            const vpJwt = extractVpJwtFromVpToken(rawVpToken);
            if (!vpJwt) {
                console.error('[OPENID4VP] Unrecognized vp_token payload:', JSON.stringify(req.body));
                throw new Error('Missing or unsupported vp_token format');
            }

            const verificationResult = await verifyAcademicVpJwt(vpJwt, session.nonce, 'openid4vp');

            session.status = 'verified';
            session.result = verificationResult;

            console.log(
                `[OPENID4VP 1.0] Presentation verified in Italy! Session ${session.sessionId} (holder=${verificationResult.holderDid})`
            );

            res.status(200).json({});
        } catch (error) {
            const msg = error instanceof Error ? error.message : String(error);
            session.status = 'rejected';
            session.error = msg;
            console.error(`[OPENID4VP REJECTED] Session ${session.sessionId}: ${msg}`);
            res.status(400).json({ error: 'access_denied', error_description: msg });
        }
    });

    // ---------------- FRONTEND STATUS POLLING ----------------
    app.get('/vp/status/:sessionId', (req: Request, res: Response) => {
        const session = vpSessions.get(String(req.params.sessionId || ''));
        if (!session) {
            res.status(404).json({ error: 'Session not found' });
            return;
        }

        res.json({
            sessionId: session.sessionId,
            status: session.status,
            error: session.error || null,
            result: session.result || null,
        });
    });

    // ---------------- LEGACY ENDPOINT (BROWSER SIMULATOR FALLBACK) ----------------
    app.post('/api/verify', async (req: Request, res: Response) => {
        try {
            const { vpJwt } = req.body as { vpJwt?: string };
            if (!vpJwt) {
                res.status(400).json({ error: 'Missing Verifiable Presentation (vpJwt)' });
                return;
            }

            const result = await verifyAcademicVpJwt(vpJwt, undefined, 'browser-sim');
            res.status(200).json(result);
        } catch (error) {
            const errObj = error as Error & { statusCode?: number; fabricResolution?: unknown };
            res.status(errObj.statusCode || 400).json({
                error: errObj.message || String(error),
                fabricResolution: errObj.fabricResolution,
            });
        }
    });

    app.listen(VERIFIER_PORT, () => {
        console.log(
            `[ITALY - VERIFIER] Listening on http://localhost:${VERIFIER_PORT} (OpenID4VP 1.0 DID: ${verifierWebDid})`
        );
    });
}

// ============================================================================
// 3. DUAL-MODE ACADEMIC PORTAL + SIMULATOR FALLBACK (:4000)
// ============================================================================
function startDigitalWallet(): void {
    const app = express();
    app.use(express.json());
    app.use(express.static(path.resolve(__dirname, '..', 'public')));

    const holderKeys = generateEd25519KeyPair();
    const holderDid = holderKeys.didKey;
    const walletCredentials: StoredCredential[] = [];
    let oidcSession: OidcUserSession | null = null;

    const redirectUri = `http://localhost:${WALLET_PORT}/auth/callback`;

    app.get('/auth/login', (_req: Request, res: Response) => {
        const authUrl = new URL(`${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/protocol/openid-connect/auth`);
        authUrl.searchParams.set('client_id', KEYCLOAK_WEB_CLIENT_ID);
        authUrl.searchParams.set('response_type', 'code');
        authUrl.searchParams.set('scope', 'openid profile email');
        authUrl.searchParams.set('redirect_uri', redirectUri);
        res.redirect(authUrl.toString());
    });

    app.get('/auth/callback', async (req: Request, res: Response) => {
        try {
            const code = String(req.query.code || '');
            if (!code) {
                res.status(400).send('Missing OIDC authorization code.');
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
                res.status(400).send(`OIDC code exchange failed: ${tokenData.error_description || 'unknown error'}`);
                return;
            }

            const { payload } = decodeJwt(tokenData.access_token);
            oidcSession = {
                accessToken: tokenData.access_token,
                user: {
                    sub: String(payload.sub || ''),
                    name: String(payload.name || payload.preferred_username || 'User'),
                    username: String(payload.preferred_username || ''),
                    email: String(payload.email || ''),
                },
            };

            console.log(
                `[WEB PORTAL - OIDC] User authenticated via Keycloak: ${oidcSession.user.name} (${oidcSession.user.username})`
            );
            res.redirect('/');
        } catch (err) {
            res.status(500).send(`OIDC callback error: ${String(err)}`);
        }
    });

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
            issuerInfo = { error: 'Issuer offline' };
        }

        res.json({
            oidcUser: oidcSession ? oidcSession.user : null,
            holderDid,
            holderPublicJwk: holderKeys.publicJwk,
            credentials: walletCredentials,
            issuerInfo,
            publicEndpoints: {
                issuerPublicUrl: ISSUER_PUBLIC_URL,
                verifierPublicUrl: VERIFIER_PUBLIC_URL,
                isTunnelConfigured:
                    !ISSUER_PUBLIC_URL.includes('localhost') && !VERIFIER_PUBLIC_URL.includes('localhost'),
            },
        });
    });

    app.post('/portal/vci-offer', async (req: Request, res: Response) => {
        try {
            if (!oidcSession) {
                res.status(401).json({ error: 'Please sign in via Keycloak (UFF) before generating an OpenID4VCI QR Code.' });
                return;
            }

            const resp = await fetch(`http://localhost:${ISSUER_PORT}/vci/offer`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    Authorization: `Bearer ${oidcSession.accessToken}`,
                },
                body: JSON.stringify({
                    course: req.body.course,
                    university: req.body.university,
                }),
            });

            const data = await resp.json();
            res.status(resp.status).json(data);
        } catch (error) {
            res.status(500).json({ error: String(error) });
        }
    });

    app.get('/portal/vci-offer-status/:code', async (req: Request, res: Response) => {
        try {
            const resp = await fetch(
                `http://localhost:${ISSUER_PORT}/vci/offer-status/${encodeURIComponent(String(req.params.code || ''))}`
            );
            const data = await resp.json();
            res.status(resp.status).json(data);
        } catch (error) {
            res.status(500).json({ error: String(error) });
        }
    });

    app.post('/portal/vp-request', async (_req: Request, res: Response) => {
        try {
            const resp = await fetch(`http://localhost:${VERIFIER_PORT}/vp/request`, {
                method: 'POST',
            });
            const data = await resp.json();
            res.status(resp.status).json(data);
        } catch (error) {
            res.status(500).json({ error: String(error) });
        }
    });

    app.get('/portal/vp-status/:sessionId', async (req: Request, res: Response) => {
        try {
            const resp = await fetch(
                `http://localhost:${VERIFIER_PORT}/vp/status/${encodeURIComponent(String(req.params.sessionId || ''))}`
            );
            const data = await resp.json();
            res.status(resp.status).json(data);
        } catch (error) {
            res.status(500).json({ error: String(error) });
        }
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
                    error: 'Please sign in via Keycloak (UFF) before requesting credential issuance.',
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
            const cred = walletCredentials.find((c) => c.id === credentialId) || walletCredentials[0];

            if (!cred) {
                res.status(400).json({ error: 'No credential stored in simulator wallet to present' });
                return;
            }

            const nowSec = Math.floor(Date.now() / 1000);
            const vpPayload = {
                iss: holderDid,
                aud: VERIFIER_PUBLIC_URL,
                iat: nowSec,
                exp: nowSec + 300,
                nonce: crypto.randomUUID(),
                vp: {
                    '@context': ['https://www.w3.org/2018/credentials/v1'],
                    type: ['VerifiablePresentation'],
                    verifiableCredential: [cred.vcJwt],
                },
            };

            const kidFragment = holderDid.replace('did:key:', '');
            const vpJwt = signJwtEdDsa(
                vpPayload,
                holderKeys.privateKeyPem,
                `${holderDid}#${kidFragment}`,
                'JWT'
            );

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
        console.log(`[ACADEMIC PORTAL & SIMULATOR] http://localhost:${WALLET_PORT}`);
        console.log(` - ISSUER_PUBLIC_URL:   ${ISSUER_PUBLIC_URL}`);
        console.log(` - VERIFIER_PUBLIC_URL: ${VERIFIER_PUBLIC_URL}`);
        console.log(`====================================================================\n`);
    });
}

async function bootstrap(): Promise<void> {
    await startBrazilIssuer();
    startItalyVerifier();
    startDigitalWallet();
}

bootstrap().catch((err) => {
    console.error('Fatal error starting SSI Testbed:', err);
    process.exit(1);
});