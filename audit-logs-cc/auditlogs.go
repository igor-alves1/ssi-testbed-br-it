package main

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

type AuditLogContract struct {
	contractapi.Contract
}

type AuditLog struct {
	LogID       string `json:"logId"`
	TxID        string `json:"txId"`
	EventType   string `json:"eventType"`   // CREDENTIAL_ISSUED, CREDENTIAL_VERIFIED, VERIFICATION_REJECTED
	ActorMSP    string `json:"actorMSP"`    // Org1MSP (Brasil) ou Org2MSP (Itália)
	IssuerDID   string `json:"issuerDid"`   // DID da instituição emissora
	PayloadHash string `json:"payloadHash"` // SHA-256 da VC ou VP (sem PII)
	Metadata    string `json:"metadata"`    // Metadados técnicos não sensíveis
	Timestamp   string `json:"timestamp"`   // Timestamp determinístico do bloco
}

func (c *AuditLogContract) RecordLog(
	ctx contractapi.TransactionContextInterface,
	logID string,
	eventType string,
	issuerDID string,
	payloadHash string,
	metadata string,
) error {
	if logID == "" || eventType == "" || payloadHash == "" {
		return fmt.Errorf("logId, eventType e payloadHash são obrigatórios")
	}

	key := "LOG~" + logID
	existing, err := ctx.GetStub().GetState(key)
	if err != nil {
		return fmt.Errorf("erro ao consultar estado do ledger: %v", err)
	}
	if existing != nil {
		return fmt.Errorf("acesso negado: log %s já existe e é imutável", logID)
	}

	actorMSP, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return fmt.Errorf("erro ao obter MSPID do chamador: %v", err)
	}

	txTimestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return fmt.Errorf("erro ao obter timestamp da transação: %v", err)
	}
	isoTime := time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339)

	entry := AuditLog{
		LogID:       logID,
		TxID:        ctx.GetStub().GetTxID(),
		EventType:   eventType,
		ActorMSP:    actorMSP,
		IssuerDID:   issuerDID,
		PayloadHash: payloadHash,
		Metadata:    metadata,
		Timestamp:   isoTime,
	}

	entryBytes, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("erro ao serializar log de auditoria: %v", err)
	}

	return ctx.GetStub().PutState(key, entryBytes)
}

func (c *AuditLogContract) GetAllLogs(ctx contractapi.TransactionContextInterface) ([]*AuditLog, error) {
	resultsIterator, err := ctx.GetStub().GetStateByRange("LOG~", "LOG~\x7f")
	if err != nil {
		return nil, fmt.Errorf("erro ao listar logs: %v", err)
	}
	defer resultsIterator.Close()

	logs := []*AuditLog{}
	for resultsIterator.HasNext() {
		queryResponse, err := resultsIterator.Next()
		if err != nil {
			return nil, err
		}

		var entry AuditLog
		if err := json.Unmarshal(queryResponse.Value, &entry); err != nil {
			return nil, err
		}
		logs = append(logs, &entry)
	}

	return logs, nil
}

func main() {
	chaincode, err := contractapi.NewChaincode(&AuditLogContract{})
	if err != nil {
		panic(fmt.Sprintf("erro ao criar chaincode auditlogs: %v", err))
	}

	if err := chaincode.Start(); err != nil {
		panic(fmt.Sprintf("erro ao iniciar chaincode auditlogs: %v", err))
	}
}
