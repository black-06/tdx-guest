package tdx_guest

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"time"

	"github.com/pkg/errors"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// PcsClient is client for Intel® SGX and Intel® TDX Provisioning Certification Service
// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs
type PcsClient struct {
	baseUrl string
}

// GetPckCrl is Get Revocation List V4.
// Retrieve X.509 Certificate Revocation List with revoked SGX PCK Certificates.
// CRL is issued by Intel SGX Processor CA or Platform CA.
// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs-revocation-v4
func (client *PcsClient) GetPckCrl(ca string) (*x509.RevocationList, error) {
	body, header, err := client.request(fmt.Sprintf("%s/sgx/certification/v4/pckcrl?ca=%s", client.baseUrl, ca))
	if err != nil {
		return nil, errors.WithStack(err)
	}

	block, _ := pem.Decode(body)
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, errors.Wrap(err, "parse crl failed")
	}

	const headerName = "SGX-PCK-CRL-Issuer-Chain"
	chainPem, err := url.QueryUnescape(header.Get(headerName))
	if err != nil {
		return nil, errors.Wrap(err, "decode chain failed")
	}
	cert, err := ParseAndVerifyCertByChain([]byte(chainPem))
	if err != nil {
		return nil, errors.Wrap(err, "parse chain failed")
	}
	err = VerifyCrl(crl, cert)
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
	err = client.verifyResponse(header.Get(headerName), resp.TcbInfo, resp.Signature)
	if err != nil {
		return nil, errors.Wrap(err, "verify tcb info failed")
	}

	var tcbInfo TcbInfo
	if err = json.Unmarshal(resp.TcbInfo, &tcbInfo); err != nil {
		return nil, errors.Wrap(err, "parse tcb info failed")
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
	err = client.verifyResponse(header.Get(headerName), resp.EnclaveIdentity, resp.Signature)
	if err != nil {
		return nil, errors.Wrap(err, "verify qe identity failed")
	}

	var enclaveIdentity EnclaveIdentity
	if err = json.Unmarshal(resp.EnclaveIdentity, &enclaveIdentity); err != nil {
		return nil, errors.Wrap(err, "parse qe identity failed")
	}
	return &enclaveIdentity, nil
}

func (client *PcsClient) request(url string) ([]byte, http.Header, error) {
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

func (client *PcsClient) verifyResponse(chainPemHeader string, signed []byte, signatureHex string) error {
	chainPem, err := url.QueryUnescape(chainPemHeader)
	if err != nil {
		return errors.Wrap(err, "decode chain failed")
	}
	cert, err := ParseAndVerifyCertByChain([]byte(chainPem))
	if err != nil {
		return errors.Wrap(err, "parse chain failed")
	}

	signature, err := hex.DecodeString(signatureHex)
	if err != nil {
		return errors.Wrap(err, "decode signature failed")
	}
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(new(big.Int).SetBytes(signature[:32]))
		b.AddASN1BigInt(new(big.Int).SetBytes(signature[32:]))
	})
	signature, err = b.Bytes()
	if err != nil {
		return errors.Wrap(err, "decode signature failed")
	}

	return cert.CheckSignature(x509.ECDSAWithSHA256, signed, signature)
}

// TcbInfo
// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs-tcb-info-model-v3
type TcbInfo struct {
	ID                      string              `json:"id"`
	Version                 int                 `json:"version"`
	IssueDate               time.Time           `json:"issueDate"`
	NextUpdate              time.Time           `json:"nextUpdate"`
	Fmspc                   string              `json:"fmspc"`
	PceID                   string              `json:"pceId"`
	TcbType                 int                 `json:"tcbType"`
	TcbEvaluationDataNumber int                 `json:"tcbEvaluationDataNumber"`
	TdxModule               TdxModule           `json:"tdxModule"`
	TdxModuleIdentities     []TdxModuleIdentity `json:"tdxModuleIdentities"`
	TcbLevels               []TcbLevel          `json:"tcbLevels"`
}

type TdxModule struct {
	MrSigner       string `json:"mrsigner"`
	Attributes     string `json:"attributes"`
	AttributesMask string `json:"attributesMask"`
}

type TdxModuleIdentity struct {
	ID             string     `json:"id"`
	MrSigner       string     `json:"mrsigner"`
	Attributes     string     `json:"attributes"`
	AttributesMask string     `json:"attributesMask"`
	TcbLevels      []TcbLevel `json:"tcbLevels"`
}

type TcbLevel struct {
	Tcb         Tcb       `json:"tcb"`
	TcbDate     time.Time `json:"tcbDate"`
	TcbStatus   string    `json:"tcbStatus"`
	AdvisoryIDs []string  `json:"advisoryIDs"`
}

type Tcb struct {
	IsvSvn           int            `json:"isvsvn"` // TDX SEAM module's ISV SVN, Wrong "isvnsvn" in document
	SgxTcbComponents []TcbComponent `json:"sgxtcbcomponents"`
	PceSvn           int            `json:"pcesvn"`
	TdxTcbComponents []TcbComponent `json:"tdxtcbcomponents"`
}

type TcbComponent struct {
	Svn      int    `json:"svn"`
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
	MiscSelect              string     `json:"miscselect"`
	MiscSelectMask          string     `json:"miscSelectMask"`
	Attributes              string     `json:"attributes"`
	AttributesMask          string     `json:"attributesMask"`
	MrSigner                string     `json:"mrsigner"`
	IsvProdID               int        `json:"isvprodid"`
	TcbLevels               []TcbLevel `json:"tcbLevels"`
}
