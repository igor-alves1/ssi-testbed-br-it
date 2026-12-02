import * as crypto from 'crypto';

export interface PublicJwk {
    kty: string;
    crv: string;
    x: string;
}

export interface AgentKeyPair {
    publicJwk: PublicJwk;
    privateKeyPem: string;
}

export function generateEd25519KeyPair(): AgentKeyPair {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const exportedJwk = publicKey.export({ format: 'jwk' });

    return {
        publicJwk: {
            kty: String(exportedJwk.kty || 'OKP'),
            crv: String(exportedJwk.crv || 'Ed25519'),
            x: String(exportedJwk.x || ''),
        },
        privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    };
}

function base64UrlEncode(input: string | Buffer): string {
    return Buffer.from(input).toString('base64url');
}

function base64UrlDecode(input: string): string {
    return Buffer.from(input, 'base64url').toString('utf8');
}

export function signJwtEdDsa(
    payload: Record<string, unknown>,
    privateKeyPem: string,
    kid: string
): string {
    const header = {
        alg: 'EdDSA',
        typ: 'JWT',
        kid,
    };

    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(payload));
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    const privateKey = crypto.createPrivateKey(privateKeyPem);
    const signature = crypto.sign(null, Buffer.from(signingInput), privateKey);

    return `${signingInput}.${base64UrlEncode(signature)}`;
}

export function decodeJwt(jwt: string): {
    header: Record<string, unknown>;
    payload: Record<string, unknown>;
} {
    const parts = jwt.split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1]) {
        throw new Error('Formato de JWT inválido');
    }
    return {
        header: JSON.parse(base64UrlDecode(parts[0])) as Record<string, unknown>,
        payload: JSON.parse(base64UrlDecode(parts[1])) as Record<string, unknown>,
    };
}

export function verifyJwtEdDsa(jwt: string, publicJwk: PublicJwk): Record<string, unknown> {
    const parts = jwt.split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
        throw new Error('Formato de JWT inválido');
    }

    const signingInput = `${parts[0]}.${parts[1]}`;
    const signature = Buffer.from(parts[2], 'base64url');

    const publicKey = crypto.createPublicKey({
        key: {
            kty: publicJwk.kty,
            crv: publicJwk.crv,
            x: publicJwk.x,
        },
        format: 'jwk',
    });

    const isValid = crypto.verify(null, Buffer.from(signingInput), publicKey, signature);
    if (!isValid) {
        throw new Error('Assinatura criptográfica Ed25519 inválida');
    }

    return JSON.parse(base64UrlDecode(parts[1])) as Record<string, unknown>;
}

// ============================================================================
// VALIDAÇÃO DE ACCESS TOKEN OIDC DO KEYCLOAK (RS256 via JWKS)
// ============================================================================

export async function verifyKeycloakAccessToken(
    token: string,
    jwksUrl: string,
    expectedIssuer: string
): Promise<Record<string, unknown>> {
    const parts = token.split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
        throw new Error('Token OIDC malformado');
    }

    const header = JSON.parse(base64UrlDecode(parts[0])) as { alg?: string; kid?: string };
    const payload = JSON.parse(base64UrlDecode(parts[1])) as Record<string, unknown>;

    if (header.alg !== 'RS256' || !header.kid) {
        throw new Error(`Algoritmo ou kid não suportado no token OIDC: ${header.alg || 'ausente'}`);
    }

    if (payload.iss !== expectedIssuer) {
        throw new Error(`Emissor OIDC inválido: esperado '${expectedIssuer}', recebido '${String(payload.iss)}'`);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === 'number' && payload.exp <= nowSec) {
        throw new Error('Token OIDC expirado. Faça login novamente no Keycloak.');
    }

    const jwksResp = await fetch(jwksUrl);
    if (!jwksResp.ok) {
        throw new Error(`Falha ao obter chaves públicas JWKS do Keycloak (${jwksResp.status})`);
    }

    const jwksData = (await jwksResp.json()) as {
        keys?: Array<Record<string, unknown>>;
    };

    const matchingKey = jwksData.keys?.find(
        (k) => k.kid === header.kid && k.use === 'sig'
    );
    if (!matchingKey) {
        throw new Error(`Chave pública '${header.kid}' não encontrada no JWKS do Keycloak`);
    }

    const publicKey = crypto.createPublicKey({
        key: matchingKey as crypto.JsonWebKeyInput['key'],
        format: 'jwk',
    });

    const signingInput = `${parts[0]}.${parts[1]}`;
    const signature = Buffer.from(parts[2], 'base64url');
    const isValid = crypto.verify('RSA-SHA256', Buffer.from(signingInput), publicKey, signature);

    if (!isValid) {
        throw new Error('Assinatura digital do token Keycloak inválida');
    }

    return payload;
}

// ============================================================================
// INTEGRAÇÃO COM OPENBAO KMS (Transit Engine - Ed25519)
// ============================================================================

export async function fetchOpenBaoPublicJwk(
    baoAddr: string,
    baoToken: string,
    keyName: string
): Promise<PublicJwk> {
    const resp = await fetch(`${baoAddr}/v1/transit/keys/${keyName}`, {
        headers: { 'X-Vault-Token': baoToken },
    });

    if (!resp.ok) {
        const errText = await resp.text();
        throw new Error(`Falha ao consultar chave '${keyName}' no OpenBao: ${errText}`);
    }

    const body = (await resp.json()) as {
        data?: {
            latest_version?: number;
            keys?: Record<string, { public_key?: string }>;
        };
    };

    const version = String(body.data?.latest_version || 1);
    const pubKeyBase64 = body.data?.keys?.[version]?.public_key;
    if (!pubKeyBase64) {
        throw new Error(`Chave pública não encontrada na resposta do OpenBao para '${keyName}'`);
    }

    const xBase64Url = Buffer.from(pubKeyBase64, 'base64').toString('base64url');

    return {
        kty: 'OKP',
        crv: 'Ed25519',
        x: xBase64Url,
    };
}

export async function signJwtWithOpenBao(
    payload: Record<string, unknown>,
    kid: string,
    baoAddr: string,
    baoToken: string,
    keyName: string
): Promise<string> {
    const header = {
        alg: 'EdDSA',
        typ: 'JWT',
        kid,
    };

    const encodedHeader = base64UrlEncode(JSON.stringify(header));
    const encodedPayload = base64UrlEncode(JSON.stringify(payload));
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    const inputBase64 = Buffer.from(signingInput, 'utf8').toString('base64');

    const resp = await fetch(`${baoAddr}/v1/transit/sign/${keyName}`, {
        method: 'POST',
        headers: {
            'X-Vault-Token': baoToken,
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({ input: inputBase64 }),
    });

    if (!resp.ok) {
        const errText = await resp.text();
        throw new Error(`Falha ao assinar JWT no OpenBao: ${errText}`);
    }

    const body = (await resp.json()) as { data?: { signature?: string } };
    const vaultSignature = body.data?.signature;
    if (!vaultSignature) {
        throw new Error('Assinatura ausente na resposta do OpenBao');
    }

    const rawSigBase64 = vaultSignature.split(':').pop() || '';
    const sigBase64Url = Buffer.from(rawSigBase64, 'base64').toString('base64url');

    return `${signingInput}.${sigBase64Url}`;
}
