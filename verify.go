package tdx_guest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"math/big"

	"github.com/pkg/errors"
)

type VerifyOptions struct {
	CheckCrl   bool
	PcsBaseUrl string
}

func VerifyQuote(quote *SgxQuote, options VerifyOptions) error {
	pckCert, err := parsePckCert(quote.SignatureData.Data.Data, options)
	if err != nil {
		return errors.Wrap(err, "parse pck cert failed")
	}
	// 4.1.2.4.12
	// Verify QE Report
	qeReportSignature, err := signatureToDer(quote.SignatureData.Data.QeReportSignature[:])
	if err != nil {
		return errors.Wrap(err, "decode qe report signature failed")
	}
	err = pckCert.CheckSignature(x509.ECDSAWithSHA256, quote.SignatureData.Data.QeReportSigned, qeReportSignature)
	if err != nil {
		return errors.Wrap(err, "verify qe report failed")
	}

	// 4.1.2.4.13
	// Verify Attestation Key and QE Auth Data
	hasher := sha256.New()
	hasher.Write(quote.SignatureData.AttestationKey[:])
	hasher.Write(quote.SignatureData.Data.QeAuthData.Data)
	if !bytes.Equal(quote.SignatureData.Data.QeReport.ReportData[:32], hasher.Sum(nil)) {
		return errors.New("qe report data does not match with value of sha256 calculated over the concatenation of ecdsa attestation key and qe authenticated data")
	}

	// 4.12.2.4.16
	// Verify quote signature
	pubKey := ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(quote.SignatureData.AttestationKey[:32]),
		Y:     new(big.Int).SetBytes(quote.SignatureData.AttestationKey[32:]),
	}
	if !pubKey.Curve.IsOnCurve(pubKey.X, pubKey.Y) {
		return errors.New("invalid attestation key")
	}
	signedHash := sha256.Sum256(quote.Signed)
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

func parsePckCert(pckChainPem []byte, options VerifyOptions) (*x509.Certificate, error) {
	chain, err := parseCertChain(pckChainPem)
	if err != nil {
		return nil, errors.Wrap(err, "parse pck chain failed")
	}
	if len(chain) != 3 {
		return nil, errors.New("invalid pck chain length")
	}
	pckCert, intermediateCert, rootCert := chain[0], chain[1], chain[2]
	if !rootCa.Equal(rootCert) {
		return nil, errors.New("invalid root cert")
	}

	var intermediateCrl, rootCrl *x509.RevocationList
	if options.CheckCrl {
		client := PcsClient{baseUrl: options.PcsBaseUrl}
		rootCrl, err = client.GetRootCrl()
		if err != nil {
			return nil, errors.Wrap(err, "get root crl failed")
		}
		intermediateCrl, err = client.GetPckCrl(intermediateCert.Subject.CommonName)
		if err != nil {
			return nil, errors.Wrap(err, "get intermediate crl failed")
		}
	}

	err = verifyCert(intermediateCert, rootCert, intermediateCert.Subject.CommonName, rootCrl)
	if err != nil {
		return nil, errors.Wrap(err, "verify intermediate cert failed")
	}
	err = verifyCert(pckCert, intermediateCert, "Intel SGX PCK Certificate", intermediateCrl)
	if err != nil {
		return nil, errors.Wrap(err, "verify pck cert failed")
	}
	return pckCert, nil
}
