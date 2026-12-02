package chaincode

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

// SmartContract gerencia o ciclo de vida de DIDs no ledger compartilhado
type SmartContract struct {
	contractapi.Contract
}

// VerificationMethod representa uma chave pública associada ao DID (padrão W3C)
type VerificationMethod struct {
	ID           string            `json:"id"`
	Type         string            `json:"type"`
	Controller   string            `json:"controller"`
	PublicKeyJwk map[string]string `json:"publicKeyJwk"`
}

// Service representa o endpoint de rede do agente SSI (ex: ACA-Py / Credo)
type Service struct {
	ID              string `json:"id"`
	Type            string `json:"type"`
	ServiceEndpoint string `json:"serviceEndpoint"`
}

// DIDDocument segue o modelo de dados W3C DID Core v1.0
type DIDDocument struct {
	Context            []string             `json:"@context"`
	ID                 string               `json:"id"`
	Controller         string               `json:"controller"`
	VerificationMethod []VerificationMethod `json:"verificationMethod"`
	Authentication     []string             `json:"authentication"`
	AssertionMethod    []string             `json:"assertionMethod"`
	Service            []Service            `json:"service"`
}

// DIDDocumentMetadata guarda controle de governança, versão e estado no Fabric
type DIDDocumentMetadata struct {
	OwnerMSP    string `json:"ownerMSP"`
	Created     string `json:"created"`
	Updated     string `json:"updated"`
	VersionID   int    `json:"versionId"`
	Deactivated bool   `json:"deactivated"`
}

// DIDResolutionResult é o envelope retornado nas consultas (padrão W3C DID Resolution)
type DIDResolutionResult struct {
	DIDDocument         DIDDocument         `json:"didDocument"`
	DIDDocumentMetadata DIDDocumentMetadata `json:"didDocumentMetadata"`
}

// HistoryRecord representa um estado histórico para auditoria imutável
type HistoryRecord struct {
	TxID      string               `json:"txId"`
	Timestamp string               `json:"timestamp"`
	Record    *DIDResolutionResult `json:"record"`
}

// didKey aplica o prefixo interno no World State para evitar colisão futura com Schemas/StatusLists
func didKey(id string) string {
	return "DID~" + id
}

// getDeterministicTimestamp extrai o carimbo de tempo da proposta (idêntico em todos os Peers)
func getDeterministicTimestamp(ctx contractapi.TransactionContextInterface) (string, error) {
	txTimestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return "", fmt.Errorf("falha ao obter timestamp da transação: %v", err)
	}
	return time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339), nil
}

// CreateDID registra um novo DID Document no ledger e vincula à organização emissora (MSP)
func (s *SmartContract) CreateDID(ctx contractapi.TransactionContextInterface, id string, publicKeyJwkJSON string, serviceEndpoint string) error {
	if !strings.HasPrefix(id, "did:fabric:") {
		return fmt.Errorf("identificador inválido: o DID deve começar com 'did:fabric:'")
	}
	if strings.TrimSpace(publicKeyJwkJSON) == "" || strings.TrimSpace(serviceEndpoint) == "" {
		return fmt.Errorf("publicKeyJwk e serviceEndpoint são obrigatórios")
	}

	exists, err := s.DIDExists(ctx, id)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("o DID %s já está registrado no ledger", id)
	}

	var jwk map[string]string
	if err := json.Unmarshal([]byte(publicKeyJwkJSON), &jwk); err != nil {
		return fmt.Errorf("publicKeyJwk inválido (esperado objeto JSON): %v", err)
	}

	clientMSPID, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return fmt.Errorf("falha ao identificar MSP do chamador: %v", err)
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

// ResolveDID consulta um DID Document e seus metadados (retorna inclusive se estiver desativado)
func (s *SmartContract) ResolveDID(ctx contractapi.TransactionContextInterface, id string) (*DIDResolutionResult, error) {
	bytes, err := ctx.GetStub().GetState(didKey(id))
	if err != nil {
		return nil, fmt.Errorf("erro ao ler o World State: %v", err)
	}
	if bytes == nil {
		return nil, fmt.Errorf("DID %s não encontrado", id)
	}

	var result DIDResolutionResult
	if err := json.Unmarshal(bytes, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// UpdateDID rotaciona a chave pública ativa (mantendo chaves antigas para auditoria) e atualiza o endpoint
func (s *SmartContract) UpdateDID(ctx contractapi.TransactionContextInterface, id string, newPublicKeyJwkJSON string, newServiceEndpoint string) error {
	current, err := s.ResolveDID(ctx, id)
	if err != nil {
		return err
	}
	if current.DIDDocumentMetadata.Deactivated {
		return fmt.Errorf("operação negada: o DID %s está permanentemente desativado", id)
	}

	clientMSPID, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return err
	}
	if clientMSPID != current.DIDDocumentMetadata.OwnerMSP {
		return fmt.Errorf("acesso negado: apenas %s pode atualizar este DID (chamador: %s)", current.DIDDocumentMetadata.OwnerMSP, clientMSPID)
	}

	now, err := getDeterministicTimestamp(ctx)
	if err != nil {
		return err
	}

	nextVersion := current.DIDDocumentMetadata.VersionID + 1

	if strings.TrimSpace(newPublicKeyJwkJSON) != "" {
		var newJwk map[string]string
		if err := json.Unmarshal([]byte(newPublicKeyJwkJSON), &newJwk); err != nil {
			return fmt.Errorf("newPublicKeyJwk inválido: %v", err)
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

// DeactivateDID marca o DID como revogado/desativado de forma irreversível (governança por MSP)
func (s *SmartContract) DeactivateDID(ctx contractapi.TransactionContextInterface, id string) error {
	current, err := s.ResolveDID(ctx, id)
	if err != nil {
		return err
	}
	if current.DIDDocumentMetadata.Deactivated {
		return fmt.Errorf("o DID %s já está desativado", id)
	}

	clientMSPID, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return err
	}
	if clientMSPID != current.DIDDocumentMetadata.OwnerMSP {
		return fmt.Errorf("acesso negado: apenas %s pode desativar este DID (chamador: %s)", current.DIDDocumentMetadata.OwnerMSP, clientMSPID)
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

// GetDIDHistory retorna todas as alterações registradas nos blocos para auditoria
func (s *SmartContract) GetDIDHistory(ctx contractapi.TransactionContextInterface, id string) ([]HistoryRecord, error) {
	iterator, err := ctx.GetStub().GetHistoryForKey(didKey(id))
	if err != nil {
		return nil, fmt.Errorf("falha ao consultar histórico: %v", err)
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

// DIDExists verifica se o DID já está cadastrado no World State
func (s *SmartContract) DIDExists(ctx contractapi.TransactionContextInterface, id string) (bool, error) {
	bytes, err := ctx.GetStub().GetState(didKey(id))
	if err != nil {
		return false, err
	}
	return bytes != nil, nil
}