import * as crypto from 'crypto';

export interface PublicJwk {
    kty: string;
    crv: string;
    x: string;
    y?: string;
}

export interface AgentKeyPair {
    publicJwk: PublicJwk;
    privateKeyPem: string;
    didKey: string;
}

// ============================================================================
// BASE58BTC CODEC & W3C DID:KEY (Ed25519, P-256 / ES256, secp256k1 / ES256K)
// ============================================================================
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function base58btcEncode(bytes: Uint8Array): string {
    let zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) {
        zeros++;
    }

    const size = Math.ceil((bytes.length * 138) / 100) + 1;
    const b58 = new Uint8Array(size);
    let length = 0;

    for (let i = zeros; i < bytes.length; i++) {
        let carry = bytes[i]!;
        let j = 0;
        for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
            carry += 256 * b58[k]!;
            b58[k] = carry % 58;
            carry = Math.floor(carry / 58);
        }
        length = j;
    }

    let it = size - length;
    while (it < size && b58[it] === 0) {
        it++;
    }

    let result = '1'.repeat(zeros);
    for (; it < size; it++) {
        result += BASE58_ALPHABET[b58[it]!];
    }
    return result;
}

export function base58btcDecode(str: string): Buffer {
    let zeros = 0;
    while (zeros < str.length && str[zeros] === '1') {
        zeros++;
    }

    const size = Math.ceil((str.length * 733) / 1000) + 1;
    const b256 = new Uint8Array(size);
    let length = 0;

    for (let i = zeros; i < str.length; i++) {
        const ch = BASE58_ALPHABET.indexOf(str[i]!);
        if (ch === -1) {
            throw new Error(`Invalid Base58 character in did:key: '${str[i]}'`);
        }
        let carry = ch;
        let j = 0;
        for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
            carry += 58 * b256[k]!;
            b256[k] = carry % 256;
            carry = Math.floor(carry / 256);
        }
        length = j;
    }

    let it = size - length;
    while (it < size && b256[it] === 0) {
        it++;
    }

    const out = Buffer.alloc(zeros + (size - it));
    out.fill(0, 0, zeros);
    let idx = zeros;
    for (; it < size; it++) {
        out[idx++] = b256[it]!;
    }
    return out;
}

/**
 * Converts a public JWK (Ed25519, P-256, or secp256k1) into a W3C standard did:key
 */
export function publicJwkToDidKey(jwk: PublicJwk): string {
    if (jwk.crv === 'Ed25519' && jwk.x) {
        const rawPubKey = Buffer.from(jwk.x, 'base64url');
        if (rawPubKey.length !== 32) {
            throw new Error(`Invalid Ed25519 public key length: ${rawPubKey.length} bytes`);
        }
        const multicodecBytes = Buffer.concat([Buffer.from([0xed, 0x01]), rawPubKey]);
        return `did:key:z${base58btcEncode(multicodecBytes)}`;
    }

    if ((jwk.crv === 'P-256' || jwk.crv === 'secp256k1') && jwk.x && jwk.y) {
        const curveName = jwk.crv === 'P-256' ? 'prime256v1' : 'secp256k1';
        const prefix = jwk.crv === 'P-256' ? Buffer.from([0x80, 0x24]) : Buffer.from([0xe7, 0x01]);
        const uncompressed = Buffer.concat([
            Buffer.from([0x04]),
            Buffer.from(jwk.x, 'base64url'),
            Buffer.from(jwk.y, 'base64url'),
        ]);
        const compressed = crypto.ECDH.convertKey(
            uncompressed,
            curveName,
            undefined,
            undefined,
            'compressed'
        ) as Buffer;
        return `did:key:z${base58btcEncode(Buffer.concat([prefix, compressed]))}`;
    }

    throw new Error(`Unsupported curve for did:key conversion: ${jwk.crv}`);
}

/**
 * Resolves did:key:z... (jwk_jcs-pub z2dm..., Ed25519 z6Mk..., P-256 zDn..., secp256k1 zQ3s...) and did:jwk:...
 */
export function didKeyToPublicJwk(didOrKid: string): { did: string; publicJwk: PublicJwk } {
    const cleanDid = didOrKid.split('#')[0] || '';

    // Support did:jwk:... (used in several EBSI/OID4VCI profiles)
    if (cleanDid.startsWith('did:jwk:')) {
        const jwkJson = Buffer.from(cleanDid.slice('did:jwk:'.length), 'base64url').toString('utf8');
        const parsed = JSON.parse(jwkJson) as Partial<PublicJwk>;
        if (!parsed.kty || !parsed.crv || !parsed.x) {
            throw new Error('Malformed did:jwk public key');
        }
        return {
            did: cleanDid,
            publicJwk: {
                kty: parsed.kty,
                crv: parsed.crv,
                x: parsed.x,
                ...(parsed.y ? { y: parsed.y } : {}),
            },
        };
    }

    if (!cleanDid.startsWith('did:key:z')) {
        throw new Error(`DID does not use base58btc multibase did:key format: ${didOrKid}`);
    }

    const multibasePayload = cleanDid.slice('did:key:z'.length);
    const decoded = base58btcDecode(multibasePayload);

    // 1. jwk_jcs-pub (multicodec 0xeb51 -> varint 0xd1 0xd6 0x03 + UTF-8 JWK JSON | Sphereon / EBSI standard)
    if (decoded.length > 3 && decoded[0] === 0xd1 && decoded[1] === 0xd6 && decoded[2] === 0x03) {
        const jwkJson = decoded.subarray(3).toString('utf8');
        const parsed = JSON.parse(jwkJson) as Partial<PublicJwk>;
        if (!parsed.kty || !parsed.crv || !parsed.x) {
            throw new Error('Invalid embedded JWK inside did:key (jwk_jcs-pub)');
        }
        return {
            did: cleanDid,
            publicJwk: {
                kty: parsed.kty,
                crv: parsed.crv,
                x: parsed.x,
                ...(parsed.y ? { y: parsed.y } : {}),
            },
        };
    }

    // 2. Ed25519 (multicodec 0xed01 + 32 bytes)
    if (decoded.length === 34 && decoded[0] === 0xed && decoded[1] === 0x01) {
        return {
            did: cleanDid,
            publicJwk: {
                kty: 'OKP',
                crv: 'Ed25519',
                x: decoded.subarray(2).toString('base64url'),
            },
        };
    }

    // 3. P-256 / ES256 raw (multicodec varint 0x80 0x24 + 33 compressed or 65 uncompressed bytes)
    if (decoded[0] === 0x80 && decoded[1] === 0x24 && (decoded.length === 35 || decoded.length === 67)) {
        const uncompressed =
            decoded.length === 67
                ? decoded.subarray(2)
                : (crypto.ECDH.convertKey(
                      decoded.subarray(2),
                      'prime256v1',
                      undefined,
                      undefined,
                      'uncompressed'
                  ) as Buffer);
        return {
            did: cleanDid,
            publicJwk: {
                kty: 'EC',
                crv: 'P-256',
                x: uncompressed.subarray(1, 33).toString('base64url'),
                y: uncompressed.subarray(33, 65).toString('base64url'),
            },
        };
    }

    // 4. secp256k1 / ES256K raw (multicodec varint 0xe7 0x01 + 33 compressed bytes)
    if (decoded.length === 35 && decoded[0] === 0xe7 && decoded[1] === 0x01) {
        const uncompressed = crypto.ECDH.convertKey(
            decoded.subarray(2),
            'secp256k1',
            undefined,
            undefined,
            'uncompressed'
        ) as Buffer;
        return {
            did: cleanDid,
            publicJwk: {
                kty: 'EC',
                crv: 'secp256k1',
                x: uncompressed.subarray(1, 33).toString('base64url'),
                y: uncompressed.subarray(33, 65).toString('base64url'),
            },
        };
    }

    throw new Error(
        `Unsupported did:key key type (prefix 0x${decoded.subarray(0, 3).toString('hex')}, ${decoded.length} bytes)`
    );
}

/**
 * Extracts { holderDid, holderJwk } from a JWT (OpenID4VCI proof or OpenID4VP vp_token)
 */
export function resolveHolderKeyFromJwt(
    header: Record<string, unknown>,
    payload: Record<string, unknown>
): { holderDid: string; holderJwk: PublicJwk } {
    const kid = typeof header.kid === 'string' ? header.kid : '';
    const iss = typeof payload.iss === 'string' ? payload.iss : '';
    const headerJwk = header.jwk as PublicJwk | undefined;

    if (kid.startsWith('did:key:z') || kid.startsWith('did:jwk:')) {
        const { did, publicJwk } = didKeyToPublicJwk(kid);
        return { holderDid: did, holderJwk: publicJwk };
    }

    if (headerJwk && headerJwk.x) {
        const derivedDid =
            iss.startsWith('did:key:') || iss.startsWith('did:jwk:')
                ? iss.split('#')[0]!
                : publicJwkToDidKey(headerJwk);
        return { holderDid: derivedDid, holderJwk: headerJwk };
    }

    if (iss.startsWith('did:key:z') || iss.startsWith('did:jwk:')) {
        const { did, publicJwk } = didKeyToPublicJwk(iss);
        return { holderDid: did, holderJwk: publicJwk };
    }

    throw new Error(
        'Could not extract holder public key (expected header.kid with did:key/did:jwk, header.jwk, or payload.iss)'
    );
}

// ============================================================================
// KEY GENERATION & JWT SIGNING / VERIFICATION (EdDSA, ES256, ES256K)
// ============================================================================

export function generateEd25519KeyPair(): AgentKeyPair {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const exportedJwk = publicKey.export({ format: 'jwk' });

    const publicJwk: PublicJwk = {
        kty: String(exportedJwk.kty || 'OKP'),
        crv: String(exportedJwk.crv || 'Ed25519'),
        x: String(exportedJwk.x || ''),
    };

    return {
        publicJwk,
        privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
        didKey: publicJwkToDidKey(publicJwk),
    };
}

export function base64UrlEncode(input: string | Buffer): string {
    return Buffer.from(input).toString('base64url');
}

export function base64UrlDecode(input: string): string {
    return Buffer.from(input, 'base64url').toString('utf8');
}

export function signJwtEdDsa(
    payload: Record<string, unknown>,
    privateKeyPem: string,
    kid: string,
    typ = 'JWT'
): string {
    const header = { alg: 'EdDSA', typ, kid };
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
    const parts = jwt.trim().split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1]) {
        throw new Error('Invalid JWT format');
    }
    return {
        header: JSON.parse(base64UrlDecode(parts[0])) as Record<string, unknown>,
        payload: JSON.parse(base64UrlDecode(parts[1])) as Record<string, unknown>,
    };
}

export function verifyJwtEdDsa(jwt: string, publicJwk: PublicJwk): Record<string, unknown> {
    const parts = jwt.trim().split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
        throw new Error('Invalid JWT format');
    }

    const signingInput = `${parts[0]}.${parts[1]}`;
    const signature = Buffer.from(parts[2], 'base64url');

    const publicKey = crypto.createPublicKey({
        key: { kty: publicJwk.kty || 'OKP', crv: publicJwk.crv || 'Ed25519', x: publicJwk.x },
        format: 'jwk',
    });

    const isValid = crypto.verify(null, Buffer.from(signingInput), publicKey, signature);
    if (!isValid) {
        throw new Error('Invalid Ed25519 cryptographic signature');
    }

    return JSON.parse(base64UrlDecode(parts[1])) as Record<string, unknown>;
}

/**
 * Verifies a JWT signed by a mobile wallet (EdDSA, ES256, or ES256K)
 */
export function verifyHolderJwt(jwt: string, publicJwk: PublicJwk): Record<string, unknown> {
    const parts = jwt.trim().split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
        throw new Error('Invalid JWT format');
    }

    const header = JSON.parse(base64UrlDecode(parts[0])) as { alg?: string };
    const alg = String(header.alg || '');
    const signingInput = `${parts[0]}.${parts[1]}`;
    const signature = Buffer.from(parts[2], 'base64url');

    const jwkObj =
        publicJwk.kty === 'EC'
            ? { kty: 'EC', crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y }
            : { kty: 'OKP', crv: publicJwk.crv, x: publicJwk.x };

    const publicKey = crypto.createPublicKey({
        key: jwkObj as crypto.JsonWebKeyInput['key'],
        format: 'jwk',
    });

    let isValid = false;
    if (alg === 'EdDSA') {
        isValid = crypto.verify(null, Buffer.from(signingInput), publicKey, signature);
    } else if (alg === 'ES256' || alg === 'ES256K') {
        isValid = crypto.verify(
            'sha256',
            Buffer.from(signingInput),
            { key: publicKey, dsaEncoding: 'ieee-p1363' },
            signature
        );
    } else {
        throw new Error(`Unsupported wallet signature algorithm: '${alg}'`);
    }

    if (!isValid) {
        throw new Error(`Invalid wallet ${alg} cryptographic signature`);
    }

    return JSON.parse(base64UrlDecode(parts[1])) as Record<string, unknown>;
}

// ============================================================================
// KEYCLOAK OIDC ACCESS TOKEN VERIFICATION (RS256 via JWKS)
// ============================================================================

export async function verifyKeycloakAccessToken(
    token: string,
    jwksUrl: string,
    expectedIssuer: string
): Promise<Record<string, unknown>> {
    const parts = token.split('.');
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
        throw new Error('Malformed OIDC token');
    }

    const header = JSON.parse(base64UrlDecode(parts[0])) as { alg?: string; kid?: string };
    const payload = JSON.parse(base64UrlDecode(parts[1])) as Record<string, unknown>;

    if (header.alg !== 'RS256' || !header.kid) {
        throw new Error(`Unsupported algorithm or missing kid in OIDC token: ${header.alg || 'missing'}`);
    }

    if (payload.iss !== expectedIssuer) {
        throw new Error(`Invalid OIDC issuer: expected '${expectedIssuer}', received '${String(payload.iss)}'`);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp === 'number' && payload.exp <= nowSec) {
        throw new Error('OIDC token expired. Please sign in to Keycloak again.');
    }

    const jwksResp = await fetch(jwksUrl);
    if (!jwksResp.ok) {
        throw new Error(`Failed to fetch Keycloak public JWKS (${jwksResp.status})`);
    }

    const jwksData = (await jwksResp.json()) as {
        keys?: Array<Record<string, unknown>>;
    };

    const matchingKey = jwksData.keys?.find((k) => k.kid === header.kid && k.use === 'sig');
    if (!matchingKey) {
        throw new Error(`Public key '${header.kid}' not found in Keycloak JWKS`);
    }

    const publicKey = crypto.createPublicKey({
        key: matchingKey as crypto.JsonWebKeyInput['key'],
        format: 'jwk',
    });

    const signingInput = `${parts[0]}.${parts[1]}`;
    const signature = Buffer.from(parts[2], 'base64url');
    const isValid = crypto.verify('RSA-SHA256', Buffer.from(signingInput), publicKey, signature);

    if (!isValid) {
        throw new Error('Invalid Keycloak OIDC token digital signature');
    }

    return payload;
}

// ============================================================================
// OPENBAO KMS INTEGRATION (Transit Engine - Ed25519)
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
        throw new Error(`Failed to query key '${keyName}' from OpenBao: ${errText}`);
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
        throw new Error(`Public key missing in OpenBao response for '${keyName}'`);
    }

    const xBase64Url = Buffer.from(pubKeyBase64, 'base64').toString('base64url');

    return { kty: 'OKP', crv: 'Ed25519', x: xBase64Url };
}

export async function signJwtWithOpenBao(
    payload: Record<string, unknown>,
    kid: string,
    baoAddr: string,
    baoToken: string,
    keyName: string
): Promise<string> {
    const header = { alg: 'EdDSA', typ: 'JWT', kid };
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
        throw new Error(`Failed to sign JWT via OpenBao: ${errText}`);
    }

    const body = (await resp.json()) as { data?: { signature?: string } };
    const vaultSignature = body.data?.signature;
    if (!vaultSignature) {
        throw new Error('Signature missing in OpenBao response');
    }

    const rawSigBase64 = vaultSignature.split(':').pop() || '';
    const sigBase64Url = Buffer.from(rawSigBase64, 'base64').toString('base64url');

    return `${signingInput}.${sigBase64Url}`;
}