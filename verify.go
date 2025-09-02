package tdx_guest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/pkg/errors"
)

type VerifyOptions struct {
	GetCollateral bool // download the collateral from intel pcs and check.
	CheckCrl      bool // download the crl (certificate revocation list) and check if quote pck cert is revoked.
	PcsClient     PcsClient
}

func DefaultVerifyOptions() VerifyOptions {
	const pcsBaseUrl = "https://api.trustedservices.intel.com"
	return VerifyOptions{
		GetCollateral: false,
		CheckCrl:      false,
		PcsClient:     NewPcsClient(pcsBaseUrl, time.Now(), defaultRequest),
	}
}

// VerifyQuote verifies the TDX quote using the pck certificate, tcb info, and qe identity.
// Supported quote formats - QuoteV4, QuoteV5.
// https://github.com/intel/SGX-TDX-DCAP-QuoteVerificationLibrary/tree/v1.1.8886 (qvl)
func VerifyQuote(quoteRaw []byte, options VerifyOptions) (*SgxQuote, error) {
	// 4.1.2.5.1, 4.1.2.5.2: check parameters
	// 4.1.2.5.3: parse quote, check format
	quote, err := parseQuote(quoteRaw)
	if err != nil {
		return nil, errors.Wrap(err, "parse quote failed")
	}
	err = verifyQuote(quote, options)
	if err != nil {
		return nil, errors.Wrap(err, "verify quote failed")
	}
	return quote, nil
}

func verifyQuote(quote *SgxQuote, options VerifyOptions) error {
	// 4.1.2.5.4, 4.1.2.5.6, 4.1.2.5.7, 4.1.2.5.8 in parsePckCert
	pckCert, err := parsePckCert(quote.SignatureData.Data.Data, options)
	if err != nil {
		return errors.Wrap(err, "parse pck cert failed")
	}

	if options.GetCollateral {
		// 4.1.2.5.5: parse pck cert extension
		pckExt, err := parsePckExtension(pckCert)
		if err != nil {
			return errors.Wrap(err, "parse pck cert extension failed")
		}
		// 4.1.2.5.9: get tcb info
		tcbInfo, err := options.PcsClient.GetTcbInfo(pckExt.Fmspc)
		if err != nil {
			return errors.Wrap(err, "get tcb info failed")
		}
		// 4.1.2.5.10: check tcb info id and version by tee type
		if tcbInfo.Version >= 3 {
			if tcbInfo.ID == "TDX" && quote.Header.TeeType != TeeTypeTdx {
				return errors.New("tcb info is generated for tdx and does not match quote's tee")
			}
			if tcbInfo.ID == "SGX" && quote.Header.TeeType != TeeTypeSgx {
				return errors.New("tcb info is generated for sgx and does not match quote's tee")
			}
		} else if quote.Header.TeeType == TeeTypeTdx {
			return errors.Errorf("invalid tcb info version %d for tdx tee", tcbInfo.Version)
		}
		// 4.1.2.5.11: check pck extension by tcb info
		if !bytes.Equal(pckExt.Fmspc[:], tcbInfo.Fmspc) {
			return errors.Errorf("fmspc in pck cert %x does not match fmspc in tcb info %x", tcbInfo.Fmspc, pckExt.Fmspc)
		}
		if !bytes.Equal(pckExt.PceID[:], tcbInfo.PceID) {
			return errors.Errorf("pceid in pck cert %x does not match pceid in tcb info %x", tcbInfo.PceID, tcbInfo.PceID)
		}

		if tcbInfo.Version >= 3 && tcbInfo.ID == "TDX" {
			// 4.1.2.5.12
			var tdxModule TdxModule
			if moduleVersion := quote.ReportBody.TeeTcbSvn[1]; moduleVersion > 0 {
				moduleIdentityId := fmt.Sprintf("TDX_%02x", moduleVersion)
				moduleIdentity, ok := find(tcbInfo.TdxModuleIdentities, func(identity TdxModuleIdentity) bool {
					return strings.EqualFold(identity.ID, moduleIdentityId)
				})
				if !ok {
					return errors.New("tdx module identity not found")
				}
				tdxModule = moduleIdentity.TdxModule
			} else {
				tdxModule = tcbInfo.TdxModule
			}

			// 4.1.2.5.12.1
			if !bytes.Equal(quote.ReportBody.MrSignerSeam[:], tdxModule.MrSigner) {
				return errors.Errorf("mr signer in quote %x does not match mr signer in tcb info %x", quote.ReportBody.MrSignerSeam, tdxModule.MrSigner)
			}
			// 4.1.2.5.12.2
			// attributes mask is not used in qvl, is it a bug?
			if !bytes.Equal(quote.ReportBody.SeamAttributes[:], tdxModule.Attributes) {
				return errors.Errorf("attributes in quote %x does not match attributes in tcb info %x", quote.ReportBody.SeamAttributes, tdxModule.Attributes)
			}
		}

		// 4.1.2.5.18
		err = verifyTcbLevel(tcbInfo.TcbLevels, pckExt.Tcb, quote.ReportBody.TeeTcbSvn)
		if err != nil {
			return errors.Wrap(err, "verify tcb level failed")
		}
	}

	// 4.1.2.5.13: verify qe report
	qeReportSignature, err := signatureToDer(quote.SignatureData.Data.QeReportSignature[:])
	if err != nil {
		return errors.Wrap(err, "decode qe report signature failed")
	}
	err = pckCert.CheckSignature(x509.ECDSAWithSHA256, quote.SignatureData.Data.qeReportSigned, qeReportSignature)
	if err != nil {
		return errors.Wrap(err, "verify qe report failed")
	}

	// 4.1.2.5.14: verify attestation key and qe auth data
	hasher := sha256.New()
	hasher.Write(quote.SignatureData.AttestationKey[:])
	hasher.Write(quote.SignatureData.Data.QeAuthData.Data)
	if !bytes.Equal(quote.SignatureData.Data.QeReport.ReportData[:32], hasher.Sum(nil)) {
		return errors.New("qe report data does not match with value of sha256 calculated over the concatenation of ecdsa attestation key and qe authenticated data")
	}

	if options.GetCollateral {
		// 4.1.2.5.15 in GetQeIdentity
		qeIdentity, err := options.PcsClient.GetQeIdentity()
		if err != nil {
			return errors.Wrap(err, "get qe identity failed")
		}
		// 4.1.2.5.16
		err = verifyQeReport(quote.SignatureData.Data.QeReport, qeIdentity)
		if err != nil {
			return errors.Wrap(err, "verify qe report failed")
		}
	}

	// 4.1.2.5.17: verify quote signature
	pubKey := ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(quote.SignatureData.AttestationKey[:32]),
		Y:     new(big.Int).SetBytes(quote.SignatureData.AttestationKey[32:]),
	}
	if !pubKey.Curve.IsOnCurve(pubKey.X, pubKey.Y) {
		return errors.New("invalid attestation key")
	}
	signedHash := sha256.Sum256(quote.signed)
	signature, err := signatureToDer(quote.SignatureData.Signature[:])
	if err != nil {
		return errors.Wrap(err, "decode quote signature failed")
	}
	ok := ecdsa.VerifyASN1(&pubKey, signedHash[:], signature)
	if !ok {
		return errors.New("verify quote signature failed")
	}
	return nil
}

func verifyQeReport(qeReport EnclaveReport, qeIdentity *EnclaveIdentity) error {
	// 4.1.2.9.5
	if miscSelect := qeReport.MiscSelect & uint32(qeIdentity.MiscSelectMask); miscSelect != uint32(qeIdentity.MiscSelect) {
		return errors.Errorf("misc select in qe report %v does not match misc select in qe identity %v", miscSelect, qeIdentity.MiscSelect)
	}
	// 4.1.2.9.6
	if attributes := applyMask(qeReport.Attributes[:], qeIdentity.AttributesMask); !bytes.Equal(attributes, qeIdentity.Attributes) {
		return errors.Errorf("attributes in qe report %x does not match attributes in qe identity %x", attributes, qeIdentity.Attributes)
	}
	// 4.1.2.9.7
	if !bytes.Equal(qeReport.MrSigner[:], qeIdentity.MrSigner) {
		return errors.Errorf("mr signer in qe report %x does not match mr signer in qe identity %x", qeReport.MrSigner, qeIdentity.MrSigner)
	}
	// 4.1.2.9.8
	if qeReport.IsvProdID != qeIdentity.IsvProdID {
		return errors.Errorf("isv prod id in qe report %v does not match isv prod id in qe identity %v", qeReport.IsvProdID, qeIdentity.IsvProdID)
	}
	// 4.1.2.9.9, 4.1.2.9.10
	tcbLevel, ok := find(qeIdentity.TcbLevels, func(level TcbLevel) bool { return qeReport.IsvSvn >= level.Tcb.IsvSvn })
	if !ok {
		return errors.New("tcb level not found")
	}
	if tcbLevel.TcbStatus != TcbStatusUpToDate {
		return errors.Errorf("tcb status is %s", tcbLevel.TcbStatus)
	}
	return nil
}

// In qvl, here status is very complicated.
// We refer to the implementation of github.com/google/go-tdx-guest and only check TcbStatusUpToDate.
// https://github.com/google/go-tdx-guest/blob/v0.3.1/verify/verify.go#L940-L964
func verifyTcbLevel(tcbLevels []TcbLevel, pckTcb PckTcb, teeTcbSvn [16]byte) error {
	tcbLevel, ok := matchTcbLevels(tcbLevels, pckTcb, teeTcbSvn)
	if !ok {
		return errors.New("matching tcb level not found")
	}
	if tcbLevel.TcbStatus != TcbStatusUpToDate {
		return errors.Errorf("tdx tcb status is %s", tcbLevel.TcbStatus)
	}

	if teeTcbSvn[1] > 0 {
		isvSvn := uint16(teeTcbSvn[0])
		tcbLevel, ok = find(tcbLevels, func(level TcbLevel) bool { return isvSvn >= level.Tcb.IsvSvn })
		if !ok {
			return errors.New("tdx module tcb level not found")
		}
		if tcbLevel.TcbStatus != TcbStatusUpToDate {
			return errors.Errorf("tdx module tcb status is %s", tcbLevel.TcbStatus)
		}
	}
	return nil
}

func matchTcbLevels(tcbLevels []TcbLevel, pckTcb PckTcb, teeTcbSvn [16]byte) (TcbLevel, bool) {
loop:
	for _, tcbLevel := range tcbLevels {
		// 4.1.2.5.18.1: cpu svn in pck is higher or equal
		for i := 0; i < 16; i++ {
			if pckTcb.Components[i] < tcbLevel.Tcb.SgxTcbComponents[i].Svn {
				continue loop
			}
		}
		// 4.1.2.5.18.2
		if pckTcb.PceSvn < tcbLevel.Tcb.PceSvn {
			continue loop
		}
		// 4.1.2.5.18.3: check if teeTcbSvn is nil, we skip.

		// svn in quote body is higher or equal
		index := 0
		if teeTcbSvn[1] > 0 {
			index = 2
		}
		for i := index; i < 16; i++ {
			if teeTcbSvn[i] < tcbLevel.Tcb.TdxTcbComponents[i].Svn {
				continue loop
			}
		}
		return tcbLevel, true
	}
	return TcbLevel{}, false
}
