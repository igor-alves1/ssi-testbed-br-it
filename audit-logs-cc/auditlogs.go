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
	EventType   string `json:"eventType"`   // CREDENTIAL_ISSUED, CREDENTIAL_VERIFIED, VERIFICATION_REJECTED, DID_DEACTIVATED
	ActorMSP    string `json:"actorMSP"`    // Org1MSP (Brazil) or Org2MSP (Italy)
	IssuerDID   string `json:"issuerDid"`   // Issuing institution DID
	PayloadHash string `json:"payloadHash"` // SHA-256 hash of VC or VP (zero PII)
	Metadata    string `json:"metadata"`    // Non-sensitive technical metadata
	Timestamp   string `json:"timestamp"`   // Deterministic block timestamp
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
		return fmt.Errorf("logId, eventType, and payloadHash are required")
	}

	key := "LOG~" + logID
	existing, err := ctx.GetStub().GetState(key)
	if err != nil {
		return fmt.Errorf("failed to query ledger state: %v", err)
	}
	if existing != nil {
		return fmt.Errorf("access denied: audit log %s already exists and is immutable", logID)
	}

	actorMSP, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return fmt.Errorf("failed to retrieve caller MSPID: %v", err)
	}

	txTimestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return fmt.Errorf("failed to retrieve transaction timestamp: %v", err)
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
		return fmt.Errorf("failed to serialize audit log: %v", err)
	}

	return ctx.GetStub().PutState(key, entryBytes)
}

func (c *AuditLogContract) GetAllLogs(ctx contractapi.TransactionContextInterface) ([]*AuditLog, error) {
	resultsIterator, err := ctx.GetStub().GetStateByRange("LOG~", "LOG~\x7f")
	if err != nil {
		return nil, fmt.Errorf("failed to list audit logs: %v", err)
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
		panic(fmt.Sprintf("failed to create auditlogs chaincode: %v", err))
	}

	if err := chaincode.Start(); err != nil {
		panic(fmt.Sprintf("failed to start auditlogs chaincode: %v", err))
	}
}