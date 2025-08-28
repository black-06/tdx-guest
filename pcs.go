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
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, errors.Wrap(err, "parse crl failed")
	}

	const headerName = "SGX-PCK-CRL-Issuer-Chain"
	err = client.verifyResponse(header.Get(headerName), commonName, func(cert *x509.Certificate) error {
		return verifyCrl(crl, cert)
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
	err = verifyCert(cert, rootCert, certCN, nil)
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
