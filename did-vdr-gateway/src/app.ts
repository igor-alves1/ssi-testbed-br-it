import * as grpc from '@grpc/grpc-js';
import { connect, Contract, Identity, Signer, signers } from '@hyperledger/fabric-gateway';
import * as crypto from 'crypto';
import express = require('express');
import { Request, Response } from 'express';
import { promises as fs } from 'fs';
import * as path from 'path';

const utf8Decoder = new TextDecoder();

const PORT = Number(process.env.PORT || 3001);
const CHANNEL_NAME = process.env.CHANNEL_NAME || 'mychannel';
const DID_CHAINCODE_NAME = process.env.CHAINCODE_NAME || 'didregistry';
const AUDIT_CHAINCODE_NAME = process.env.AUDIT_CHAINCODE_NAME || 'auditlogs';
const MSP_ID = process.env.MSP_ID || 'Org1MSP';
const ORG_DOMAIN = process.env.ORG_DOMAIN || 'org1.example.com';
const PEER_NAME = process.env.PEER_NAME || `peer0.${ORG_DOMAIN}`;
const PEER_ENDPOINT = process.env.PEER_ENDPOINT || 'localhost:7051';

const CRYPTO_BASE = path.resolve(
    process.env.FABRIC_NETWORK_DIR || path.resolve(process.env.HOME || '', 'hyperledger', 'fabric-samples', 'test-network'),
    'organizations',
    'peerOrganizations',
    ORG_DOMAIN
);

const TLS_CERT_PATH = path.join(CRYPTO_BASE, 'peers', PEER_NAME, 'tls', 'ca.crt');
const CERT_DIR_PATH = path.join(CRYPTO_BASE, 'users', `Admin@${ORG_DOMAIN}`, 'msp', 'signcerts');
const KEY_DIR_PATH = path.join(CRYPTO_BASE, 'users', `Admin@${ORG_DOMAIN}`, 'msp', 'keystore');

async function getFirstFileInDir(dirPath: string): Promise<string> {
    const files = await fs.readdir(dirPath);
    const firstFile = files[0];
    if (!firstFile) {
        throw new Error(`No file found in directory: ${dirPath}`);
    }
    return path.join(dirPath, firstFile);
}

function getDidParam(req: Request): string {
    const did = req.params.did;
    if (typeof did !== 'string' || !did.trim()) {
        throw new Error('Missing or invalid did parameter');
    }
    return did;
}

async function initFabricContracts(): Promise<{
    didContract: Contract;
    auditContract: Contract;
    close: () => void;
}> {
    const tlsRootCert = await fs.readFile(TLS_CERT_PATH);
    const tlsCredentials = grpc.credentials.createSsl(tlsRootCert);
    const grpcClient = new grpc.Client(PEER_ENDPOINT, tlsCredentials, {
        'grpc.ssl_target_name_override': PEER_NAME,
    });

    const certPath = await getFirstFileInDir(CERT_DIR_PATH);
    const credentials = await fs.readFile(certPath);
    const identity: Identity = { mspId: MSP_ID, credentials };

    const keyPath = await getFirstFileInDir(KEY_DIR_PATH);
    const privateKeyPem = await fs.readFile(keyPath);
    const privateKey = crypto.createPrivateKey(privateKeyPem);
    const signer: Signer = signers.newPrivateKeySigner(privateKey);

    const gateway = connect({
        client: grpcClient,
        identity,
        signer,
    });

    const network = gateway.getNetwork(CHANNEL_NAME);
    const didContract = network.getContract(DID_CHAINCODE_NAME);
    const auditContract = network.getContract(AUDIT_CHAINCODE_NAME);

    return {
        didContract,
        auditContract,
        close: () => {
            gateway.close();
            grpcClient.close();
        },
    };
}

function extractChaincodeError(error: unknown): { status: number; message: string } {
    const errObj = error as { message?: string; details?: Array<{ message?: string }> };
    const detailMsg = errObj.details?.[0]?.message || errObj.message || String(error);
    const lower = detailMsg.toLowerCase();

    if (lower.includes('not found') || lower.includes('não encontrado')) {
        return { status: 404, message: detailMsg };
    }
    if (lower.includes('access denied') || lower.includes('acesso negado')) {
        return { status: 403, message: detailMsg };
    }
    return { status: 400, message: detailMsg };
}

async function main(): Promise<void> {
    const { didContract, auditContract, close } = await initFabricContracts();
    const app = express();
    app.use(express.json());

    // ================= DID REGISTRY ROUTES (didregistry) =================
    app.post('/1.0/identifiers', async (req: Request, res: Response) => {
        try {
            const { id, publicKeyJwk, serviceEndpoint } = req.body;
            if (!id || !publicKeyJwk || !serviceEndpoint) {
                res.status(400).json({ error: 'Fields id, publicKeyJwk, and serviceEndpoint are required' });
                return;
            }
            const jwkString = typeof publicKeyJwk === 'string' ? publicKeyJwk : JSON.stringify(publicKeyJwk);
            await didContract.submitTransaction('CreateDID', id, jwkString, serviceEndpoint);

            const createdBytes = await didContract.evaluateTransaction('ResolveDID', id);
            res.status(201).json(JSON.parse(utf8Decoder.decode(createdBytes)));
        } catch (error) {
            const { status, message } = extractChaincodeError(error);
            res.status(status).json({ error: message });
        }
    });

    app.get('/1.0/identifiers/:did', async (req: Request, res: Response) => {
        try {
            const did = getDidParam(req);
            const resultBytes = await didContract.evaluateTransaction('ResolveDID', did);
            res.status(200).json(JSON.parse(utf8Decoder.decode(resultBytes)));
        } catch (error) {
            const { status, message } = extractChaincodeError(error);
            res.status(status).json({ error: message });
        }
    });

    app.put('/1.0/identifiers/:did', async (req: Request, res: Response) => {
        try {
            const did = getDidParam(req);
            const { publicKeyJwk, serviceEndpoint } = req.body;
            const jwkString = publicKeyJwk
                ? typeof publicKeyJwk === 'string'
                    ? publicKeyJwk
                    : JSON.stringify(publicKeyJwk)
                : '';

            await didContract.submitTransaction('UpdateDID', did, jwkString, serviceEndpoint || '');
            const updatedBytes = await didContract.evaluateTransaction('ResolveDID', did);
            res.status(200).json(JSON.parse(utf8Decoder.decode(updatedBytes)));
        } catch (error) {
            const { status, message } = extractChaincodeError(error);
            res.status(status).json({ error: message });
        }
    });

    app.delete('/1.0/identifiers/:did', async (req: Request, res: Response) => {
        try {
            const did = getDidParam(req);
            await didContract.submitTransaction('DeactivateDID', did);
            const deactivatedBytes = await didContract.evaluateTransaction('ResolveDID', did);
            res.status(200).json(JSON.parse(utf8Decoder.decode(deactivatedBytes)));
        } catch (error) {
            const { status, message } = extractChaincodeError(error);
            res.status(status).json({ error: message });
        }
    });

    app.get('/1.0/identifiers/:did/history', async (req: Request, res: Response) => {
        try {
            const did = getDidParam(req);
            const historyBytes = await didContract.evaluateTransaction('GetDIDHistory', did);
            res.status(200).json(JSON.parse(utf8Decoder.decode(historyBytes)));
        } catch (error) {
            const { status, message } = extractChaincodeError(error);
            res.status(status).json({ error: message });
        }
    });

    // ================= IMMUTABLE AUDIT LOG ROUTES (auditlogs) =================
    app.post('/1.0/audit-logs', async (req: Request, res: Response) => {
        try {
            const { logId, eventType, issuerDid, payloadHash, metadata } = req.body;
            if (!logId || !eventType || !payloadHash) {
                res.status(400).json({ error: 'Fields logId, eventType, and payloadHash are required' });
                return;
            }

            await auditContract.submitTransaction(
                'RecordLog',
                String(logId),
                String(eventType),
                String(issuerDid || ''),
                String(payloadHash),
                String(metadata || '')
            );

            res.status(201).json({
                recorded: true,
                logId,
                eventType,
                actorMSP: MSP_ID,
            });
        } catch (error) {
            const { status, message } = extractChaincodeError(error);
            res.status(status).json({ error: message });
        }
    });

    app.get('/1.0/audit-logs', async (_req: Request, res: Response) => {
        try {
            const logsBytes = await auditContract.evaluateTransaction('GetAllLogs');
            res.status(200).json(JSON.parse(utf8Decoder.decode(logsBytes)));
        } catch (error) {
            const { status, message } = extractChaincodeError(error);
            res.status(status).json({ error: message });
        }
    });

    const server = app.listen(PORT, () => {
        console.log(`[VDR & Audit Gateway - ${MSP_ID}] Listening on http://localhost:${PORT} -> Peer ${PEER_ENDPOINT}`);
    });

    process.on('SIGINT', () => {
        server.close();
        close();
        process.exit(0);
    });
}

main().catch((error) => {
    console.error('Failed to start VDR Gateway:', error);
    process.exit(1);
});