package tdx_guest

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/pkg/errors"
)

// PcsClient is client for Intel® SGX and Intel® TDX Provisioning Certification Service
// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs
type PcsClient struct {
	baseUrl string
	now     time.Time
	request Request
}

type Request func(url string) ([]byte, http.Header, error)

func NewPcsClient(baseUrl string, now time.Time, request Request) PcsClient {
	if request == nil {
		request = defaultRequest
	}
	return PcsClient{baseUrl: baseUrl, now: now, request: request}
}

func (client *PcsClient) GetRootCrl() (*x509.RevocationList, error) {
	const rootCaCrlUrl = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
	body, _, err := client.request(rootCaCrlUrl)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		return nil, errors.Wrap(err, "parse crl failed")
	}
	err = verifyCrl(crl, rootCa, client.now)
	if err != nil {
		return nil, errors.Wrap(err, "verify crl failed")
	}
	return crl, nil
}

// GetPckCrl is Get Revocation List V4.
// Retrieve X.509 Certificate Revocation List with revoked SGX PCK Certificates.
// CRL is issued by Intel SGX Processor CA or Platform CA.
// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs-revocation-v4
func (client *PcsClient) GetPckCrl(commonName string) (*x509.RevocationList, error) {
	var ca string
	switch commonName {
	case "Intel SGX PCK Platform CA":
		ca = "platform"
	case "Intel SGX PCK Processor CA":
		ca = "processor"
	default:
		return nil, errors.Errorf("invalid common name %s", ca)
	}

	body, header, err := client.request(fmt.Sprintf("%s/sgx/certification/v4/pckcrl?ca=%s", client.baseUrl, ca))
	if err != nil {
		return nil, errors.WithStack(err)
	}

	block, _ := pem.Decode(body)
	if block == nil {
		return nil, errors.Wrap(err, "parse crl failed")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, errors.Wrap(err, "parse crl failed")
	}

	const headerName = "SGX-PCK-CRL-Issuer-Chain"
	err = client.verifyResponse(header.Get(headerName), commonName, func(cert *x509.Certificate) error {
		return verifyCrl(crl, cert, client.now)
	})
	if err != nil {
		return nil, errors.Wrap(err, "verify crl failed")
	}
	return crl, nil
}

// GetTcbInfo is Get TDX TCB Info V4.
// Retrieve TDX TCB information for given FMSPC.
// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs-tcb-info-tdx-v4
func (client *PcsClient) GetTcbInfo(fmspc [6]byte) (*TcbInfo, error) {
	body, header, err := client.request(fmt.Sprintf("%s/tdx/certification/v4/tcb?fmspc=%x", client.baseUrl, fmspc))
	if err != nil {
		return nil, errors.WithStack(err)
	}

	var resp struct {
		TcbInfo   json.RawMessage `json:"tcbInfo"`
		Signature string          `json:"signature"`
	}
	if err = json.Unmarshal(body, &resp); err != nil {
		return nil, errors.Wrap(err, "parse tcb info failed")
	}

	const headerName = "Tcb-Info-Issuer-Chain"
	const commonName = "Intel SGX TCB Signing"
	err = client.verifySignedResponse(header.Get(headerName), commonName, resp.TcbInfo, resp.Signature)
	if err != nil {
		return nil, errors.Wrap(err, "verify tcb info failed")
	}
	var tcbInfo TcbInfo
	if err = json.Unmarshal(resp.TcbInfo, &tcbInfo); err != nil {
		return nil, errors.Wrap(err, "parse tcb info failed")
	}

	// check tcb info
	if tcbInfo.ID != "SGX" && tcbInfo.ID != "TDX" {
		return nil, errors.Errorf("unsupported tcb info id %s", resp.TcbInfo)
	}
	if tcbInfo.Version != 2 && tcbInfo.Version != 3 {
		return nil, errors.Errorf("unsupported tcb info version %d", tcbInfo.Version)
	}
	if tcbInfo.IssueDate.After(client.now) {
		return nil, errors.New("tcb info is not yet valid")
	}
	if tcbInfo.NextUpdate.Before(client.now) {
		return nil, errors.New("tcb info is expired")
	}
	// 4.1.2.7.4
	if tcbInfo.TcbType != 0 {
		return nil, errors.Errorf("unsupported tcb info type %d", tcbInfo.TcbType)
	}

	return &tcbInfo, nil
}

// GetQeIdentity is Enclave Identity V4.
// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs-enclave-identity-v4
func (client *PcsClient) GetQeIdentity() (*EnclaveIdentity, error) {
	body, header, err := client.request(fmt.Sprintf("%s/tdx/certification/v4/qe/identity", client.baseUrl))
	if err != nil {
		return nil, errors.WithStack(err)
	}

	var resp struct {
		EnclaveIdentity json.RawMessage `json:"enclaveIdentity"`
		Signature       string          `json:"signature"`
	}
	if err = json.Unmarshal(body, &resp); err != nil {
		return nil, errors.Wrap(err, "parse qe identity failed")
	}

	const headerName = "SGX-Enclave-Identity-Issuer-Chain"
	const commonName = "Intel SGX TCB Signing"
	err = client.verifySignedResponse(header.Get(headerName), commonName, resp.EnclaveIdentity, resp.Signature)
	if err != nil {
		return nil, errors.Wrap(err, "verify qe identity failed")
	}

	var enclaveIdentity EnclaveIdentity
	if err = json.Unmarshal(resp.EnclaveIdentity, &enclaveIdentity); err != nil {
		return nil, errors.Wrap(err, "parse qe identity failed")
	}
	// 4.1.2.5.15: check enclave identity
	if enclaveIdentity.Version != 2 {
		return nil, errors.Errorf("invalid version %d for tdx tee", enclaveIdentity.Version)
	}
	if enclaveIdentity.ID != "TD_QE" {
		return nil, errors.New("enclave identity is not generated for tdx and does not match quote's tee")
	}

	return &enclaveIdentity, nil
}

func defaultRequest(url string) ([]byte, http.Header, error) {
	response, err := http.Get(url)
	if err != nil {
		return nil, nil, errors.Wrap(err, "request failed")
	}
	if response.StatusCode != http.StatusOK {
		return nil, nil, errors.Errorf("request failed, status %d", response.StatusCode)
	}
	defer func() { _ = response.Body.Close() }()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, nil, errors.Wrap(err, "read response failed")
	}
	return body, response.Header, nil
}

func (client *PcsClient) verifySignedResponse(chainPemHeader, certCN string, signed []byte, signatureHex string) error {
	return client.verifyResponse(chainPemHeader, certCN, func(cert *x509.Certificate) error {
		signature, err := hex.DecodeString(signatureHex)
		if err != nil {
			return errors.Wrap(err, "decode signature failed")
		}
		signature, err = signatureToDer(signature)
		if err != nil {
			return errors.Wrap(err, "decode signature failed")
		}
		err = cert.CheckSignature(x509.ECDSAWithSHA256, signed, signature)
		if err != nil {
			return errors.Wrap(err, "verify signature failed")
		}
		return nil
	})
}

func (client *PcsClient) verifyResponse(chainPemHeader, certCN string, verifier func(cert *x509.Certificate) error) error {
	chainPem, err := url.QueryUnescape(chainPemHeader)
	if err != nil {
		return errors.Wrap(err, "decode chain failed")
	}
	chain, err := parseCertChain([]byte(chainPem))
	if err != nil {
		return errors.Wrap(err, "parse chain failed")
	}
	if len(chain) != 2 {
		return errors.New("invalid chain length")
	}
	cert, rootCert := chain[0], chain[1]
	if !rootCa.Equal(rootCert) {
		return errors.New("invalid root cert")
	}
	err = verifyCert(cert, rootCert, certCN, nil, client.now)
	if err != nil {
		return errors.Wrap(err, "invalid cert")
	}
	return verifier(cert)
}

// TcbInfo
// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs-tcb-info-model-v3
type TcbInfo struct {
	ID                      string              `json:"id"`
	Version                 int                 `json:"version"`
	IssueDate               time.Time           `json:"issueDate"`
	NextUpdate              time.Time           `json:"nextUpdate"`
	Fmspc                   HexBytes            `json:"fmspc"`
	PceID                   HexBytes            `json:"pceId"`
	TcbType                 int                 `json:"tcbType"`
	TcbEvaluationDataNumber int                 `json:"tcbEvaluationDataNumber"`
	TdxModule               TdxModule           `json:"tdxModule"`
	TdxModuleIdentities     []TdxModuleIdentity `json:"tdxModuleIdentities"`
	TcbLevels               []TcbLevel          `json:"tcbLevels"`
}

type TdxModule struct {
	MrSigner       HexBytes `json:"mrsigner"`
	Attributes     HexBytes `json:"attributes"`
	AttributesMask HexBytes `json:"attributesMask"`
}

type TdxModuleIdentity struct {
	TdxModule
	ID        string     `json:"id"`
	TcbLevels []TcbLevel `json:"tcbLevels"`
}

type TcbStatus string

const (
	TcbStatusUpToDate                          TcbStatus = "UpToDate"
	TcbStatusConfigurationNeeded               TcbStatus = "ConfigurationNeeded"
	TcbStatusOutOfDate                         TcbStatus = "OutOfDate"
	TcbStatusOutOfDateConfigurationNeeded      TcbStatus = "OutOfDateConfigurationNeeded"
	TcbStatusConfigurationAndSWHardeningNeeded TcbStatus = "ConfigurationAndSWHardeningNeeded"
	TcbStatusSWHardeningNeeded                 TcbStatus = "SWHardeningNeeded"
	TcbStatusRevoked                           TcbStatus = "Revoked"
)

type TcbLevel struct {
	Tcb         Tcb       `json:"tcb"`
	TcbDate     time.Time `json:"tcbDate"`
	TcbStatus   TcbStatus `json:"tcbStatus"`
	AdvisoryIDs []string  `json:"advisoryIDs"`
}

type Tcb struct {
	IsvSvn           uint16           `json:"isvsvn"` // TDX SEAM module's ISV SVN, Wrong "isvnsvn" in document
	SgxTcbComponents [16]TcbComponent `json:"sgxtcbcomponents"`
	PceSvn           int              `json:"pcesvn"`
	TdxTcbComponents [16]TcbComponent `json:"tdxtcbcomponents"`
}

type TcbComponent struct {
	Svn      uint8  `json:"svn"`
	Category string `json:"category"`
	Type     string `json:"type"`
}

// EnclaveIdentity
// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs-enclave-identity-model-v2
type EnclaveIdentity struct {
	ID                      string     `json:"id"`
	Version                 int        `json:"version"`
	IssueDate               time.Time  `json:"issueDate"`
	NextUpdate              time.Time  `json:"nextUpdate"`
	TcbEvaluationDataNumber int        `json:"tcbEvaluationDataNumber"`
	MiscSelect              HexUint32  `json:"miscselect"`
	MiscSelectMask          HexUint32  `json:"miscSelectMask"`
	Attributes              HexBytes   `json:"attributes"`
	AttributesMask          HexBytes   `json:"attributesMask"`
	MrSigner                HexBytes   `json:"mrsigner"`
	IsvProdID               uint16     `json:"isvprodid"`
	TcbLevels               []TcbLevel `json:"tcbLevels"`
}
