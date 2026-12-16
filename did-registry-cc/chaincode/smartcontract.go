package chaincode

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

// SmartContract manages the lifecycle and binational MSP governance of DIDs on the shared ledger
type SmartContract struct {
	contractapi.Contract
}

// VerificationMethod represents a W3C public key entry associated with a DID
type VerificationMethod struct {
	ID           string            `json:"id"`
	Type         string            `json:"type"`
	Controller   string            `json:"controller"`
	PublicKeyJwk map[string]string `json:"publicKeyJwk"`
}

// Service represents a network service endpoint associated with the DID
type Service struct {
	ID              string `json:"id"`
	Type            string `json:"type"`
	ServiceEndpoint string `json:"serviceEndpoint"`
}

// DIDDocument follows the W3C DID Core v1.0 data model
type DIDDocument struct {
	Context            []string             `json:"@context"`
	ID                 string               `json:"id"`
	Controller         string               `json:"controller"`
	VerificationMethod []VerificationMethod `json:"verificationMethod"`
	Authentication     []string             `json:"authentication"`
	AssertionMethod    []string             `json:"assertionMethod"`
	Service            []Service            `json:"service"`
}

// DIDDocumentMetadata tracks MSP ownership, versioning, and revocation status on Fabric
type DIDDocumentMetadata struct {
	OwnerMSP    string `json:"ownerMSP"`
	Created     string `json:"created"`
	Updated     string `json:"updated"`
	VersionID   int    `json:"versionId"`
	Deactivated bool   `json:"deactivated"`
}

// DIDResolutionResult is the W3C DID Resolution envelope returned on queries
type DIDResolutionResult struct {
	DIDDocument         DIDDocument         `json:"didDocument"`
	DIDDocumentMetadata DIDDocumentMetadata `json:"didDocumentMetadata"`
}

// HistoryRecord represents an immutable block state transition for auditing
type HistoryRecord struct {
	TxID      string               `json:"txId"`
	Timestamp string               `json:"timestamp"`
	Record    *DIDResolutionResult `json:"record"`
}

func didKey(id string) string {
	return "DID~" + id
}

func getDeterministicTimestamp(ctx contractapi.TransactionContextInterface) (string, error) {
	txTimestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return "", fmt.Errorf("failed to get transaction timestamp: %v", err)
	}
	return time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339), nil
}

// CreateDID anchors a new DID Document on the ledger bound to the caller's MSP
func (s *SmartContract) CreateDID(ctx contractapi.TransactionContextInterface, id string, publicKeyJwkJSON string, serviceEndpoint string) error {
	if !strings.HasPrefix(id, "did:fabric:") {
		return fmt.Errorf("invalid identifier: DID must start with 'did:fabric:'")
	}
	if strings.TrimSpace(publicKeyJwkJSON) == "" || strings.TrimSpace(serviceEndpoint) == "" {
		return fmt.Errorf("publicKeyJwk and serviceEndpoint are required")
	}

	exists, err := s.DIDExists(ctx, id)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("DID %s is already registered on the ledger", id)
	}

	var jwk map[string]string
	if err := json.Unmarshal([]byte(publicKeyJwkJSON), &jwk); err != nil {
		return fmt.Errorf("invalid publicKeyJwk (expected JSON object): %v", err)
	}

	clientMSPID, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return fmt.Errorf("failed to determine caller MSPID: %v", err)
	}

	now, err := getDeterministicTimestamp(ctx)
	if err != nil {
		return err
	}

	keyID := id + "#key-1"

	result := DIDResolutionResult{
		DIDDocument: DIDDocument{
			Context:    []string{"https://www.w3.org/ns/did/v1"},
			ID:         id,
			Controller: id,
			VerificationMethod: []VerificationMethod{
				{
					ID:           keyID,
					Type:         "JsonWebKey2020",
					Controller:   id,
					PublicKeyJwk: jwk,
				},
			},
			Authentication:  []string{keyID},
			AssertionMethod: []string{keyID},
			Service: []Service{
				{
					ID:              id + "#agent",
					Type:            "DIDCommMessaging",
					ServiceEndpoint: serviceEndpoint,
				},
			},
		},
		DIDDocumentMetadata: DIDDocumentMetadata{
			OwnerMSP:    clientMSPID,
			Created:     now,
			Updated:     now,
			VersionID:   1,
			Deactivated: false,
		},
	}

	bytes, err := json.Marshal(result)
	if err != nil {
		return err
	}

	return ctx.GetStub().PutState(didKey(id), bytes)
}

// ResolveDID queries a DID Document and its metadata (including deactivated DIDs)
func (s *SmartContract) ResolveDID(ctx contractapi.TransactionContextInterface, id string) (*DIDResolutionResult, error) {
	bytes, err := ctx.GetStub().GetState(didKey(id))
	if err != nil {
		return nil, fmt.Errorf("failed to read World State: %v", err)
	}
	if bytes == nil {
		return nil, fmt.Errorf("DID %s not found", id)
	}

	var result DIDResolutionResult
	if err := json.Unmarshal(bytes, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// UpdateDID rotates the active public key (retaining historical keys) and updates the service endpoint
func (s *SmartContract) UpdateDID(ctx contractapi.TransactionContextInterface, id string, newPublicKeyJwkJSON string, newServiceEndpoint string) error {
	current, err := s.ResolveDID(ctx, id)
	if err != nil {
		return err
	}
	if current.DIDDocumentMetadata.Deactivated {
		return fmt.Errorf("operation denied: DID %s is permanently deactivated", id)
	}

	clientMSPID, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return err
	}
	if clientMSPID != current.DIDDocumentMetadata.OwnerMSP {
		return fmt.Errorf("access denied: only %s can update this DID (caller: %s)", current.DIDDocumentMetadata.OwnerMSP, clientMSPID)
	}

	now, err := getDeterministicTimestamp(ctx)
	if err != nil {
		return err
	}

	nextVersion := current.DIDDocumentMetadata.VersionID + 1

	if strings.TrimSpace(newPublicKeyJwkJSON) != "" {
		var newJwk map[string]string
		if err := json.Unmarshal([]byte(newPublicKeyJwkJSON), &newJwk); err != nil {
			return fmt.Errorf("invalid newPublicKeyJwk: %v", err)
		}
		newKeyID := fmt.Sprintf("%s#key-%d", id, nextVersion)
		current.DIDDocument.VerificationMethod = append(current.DIDDocument.VerificationMethod, VerificationMethod{
			ID:           newKeyID,
			Type:         "JsonWebKey2020",
			Controller:   id,
			PublicKeyJwk: newJwk,
		})
		current.DIDDocument.Authentication = []string{newKeyID}
		current.DIDDocument.AssertionMethod = []string{newKeyID}
	}

	if strings.TrimSpace(newServiceEndpoint) != "" && len(current.DIDDocument.Service) > 0 {
		current.DIDDocument.Service[0].ServiceEndpoint = newServiceEndpoint
	}

	current.DIDDocumentMetadata.Updated = now
	current.DIDDocumentMetadata.VersionID = nextVersion

	bytes, err := json.Marshal(current)
	if err != nil {
		return err
	}

	return ctx.GetStub().PutState(didKey(id), bytes)
}

// DeactivateDID irreversibly marks the DID as deactivated (enforcing MSP ownership governance)
func (s *SmartContract) DeactivateDID(ctx contractapi.TransactionContextInterface, id string) error {
	current, err := s.ResolveDID(ctx, id)
	if err != nil {
		return err
	}
	if current.DIDDocumentMetadata.Deactivated {
		return fmt.Errorf("DID %s is already deactivated", id)
	}

	clientMSPID, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return err
	}
	if clientMSPID != current.DIDDocumentMetadata.OwnerMSP {
		return fmt.Errorf("access denied: only %s can deactivate this DID (caller: %s)", current.DIDDocumentMetadata.OwnerMSP, clientMSPID)
	}

	now, err := getDeterministicTimestamp(ctx)
	if err != nil {
		return err
	}

	current.DIDDocumentMetadata.Deactivated = true
	current.DIDDocumentMetadata.Updated = now
	current.DIDDocumentMetadata.VersionID++

	bytes, err := json.Marshal(current)
	if err != nil {
		return err
	}

	return ctx.GetStub().PutState(didKey(id), bytes)
}

// GetDIDHistory returns the complete immutable block history for a DID
func (s *SmartContract) GetDIDHistory(ctx contractapi.TransactionContextInterface, id string) ([]HistoryRecord, error) {
	iterator, err := ctx.GetStub().GetHistoryForKey(didKey(id))
	if err != nil {
		return nil, fmt.Errorf("failed to query key history: %v", err)
	}
	defer iterator.Close()

	var history []HistoryRecord
	for iterator.HasNext() {
		response, err := iterator.Next()
		if err != nil {
			return nil, err
		}

		var res DIDResolutionResult
		if len(response.Value) > 0 {
			if err := json.Unmarshal(response.Value, &res); err != nil {
				return nil, err
			}
		}

		ts := time.Unix(response.Timestamp.Seconds, int64(response.Timestamp.Nanos)).UTC().Format(time.RFC3339)
		history = append(history, HistoryRecord{
			TxID:      response.TxId,
			Timestamp: ts,
			Record:    &res,
		})
	}

	return history, nil
}

// DIDExists checks whether a DID is already present in the World State
func (s *SmartContract) DIDExists(ctx contractapi.TransactionContextInterface, id string) (bool, error) {
	bytes, err := ctx.GetStub().GetState(didKey(id))
	if err != nil {
		return false, err
	}
	return bytes != nil, nil
}