package tdx_guest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"

	"github.com/pkg/errors"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

var (
	rootCa     *x509.Certificate
	rootCaPool *x509.CertPool
)

func init() {
	// https://api.portal.trustedservices.intel.com/content/documentation.html#pcs
	// Download the Provisioning Certification Root CA Certificate for API v4 from
	// https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem
	block, _ := pem.Decode([]byte("-----BEGIN CERTIFICATE-----\nMIICjzCCAjSgAwIBAgIUImUM1lqdNInzg7SVUr9QGzknBqwwCgYIKoZIzj0EAwIw\naDEaMBgGA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENv\ncnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJ\nBgNVBAYTAlVTMB4XDTE4MDUyMTEwNDUxMFoXDTQ5MTIzMTIzNTk1OVowaDEaMBgG\nA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENvcnBvcmF0\naW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYT\nAlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC6nEwMDIYZOj/iPWsCzaEKi7\n1OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlKOB\nuzCBuDAfBgNVHSMEGDAWgBQiZQzWWp00ifODtJVSv1AbOScGrDBSBgNVHR8ESzBJ\nMEegRaBDhkFodHRwczovL2NlcnRpZmljYXRlcy50cnVzdGVkc2VydmljZXMuaW50\nZWwuY29tL0ludGVsU0dYUm9vdENBLmRlcjAdBgNVHQ4EFgQUImUM1lqdNInzg7SV\nUr9QGzknBqwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwCgYI\nKoZIzj0EAwIDSQAwRgIhAOW/5QkR+S9CiSDcNoowLuPRLsWGf/Yi7GSX94BgwTwg\nAiEA4J0lrHoMs+Xo5o/sX6O9QWxHRAvZUGOdRQ7cvqRXaqI=\n-----END CERTIFICATE-----"))
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic(fmt.Sprintf("parse root certificate failed, err: %v", err))
	}

	rootCa = certificate
	rootCaPool = x509.NewCertPool()
	rootCaPool.AddCert(rootCa)
}

func parseCertChain(chainPem []byte) ([]*x509.Certificate, error) {
	if len(chainPem) == 0 {
		return nil, errors.New("empty chain")
	}
	var chain []*x509.Certificate
	for block, rest := pem.Decode(chainPem); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.Wrap(err, "x509: parse cert failed")
		}
		chain = append(chain, cert)
	}
	return chain, nil
}

func verifyCert(cert, parent *x509.Certificate, certCN string, parentCrl *x509.RevocationList, now time.Time) error {
	if cert == nil {
		return errors.New("x509: cert is nil")
	}
	if parent == nil {
		return errors.New("x509: parent cert is nil")
	}
	if parentCrl != nil {
		for _, revoked := range parentCrl.RevokedCertificateEntries {
			if revoked.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return errors.New("x509: cert is revoked")
			}
		}
	}

	if cert.Subject.CommonName != certCN {
		return errors.Errorf("x509: invalid subject common name, expected %s, actual %s", certCN, cert.Subject.CommonName)
	}
	if cert.Version != 3 {
		return errors.Errorf("x509: invalid version, expected 3, actual %v", cert.Version)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return errors.Errorf("x509: invalid signature algorithm, expected ECDSAWithSHA256, actual %s", cert.SignatureAlgorithm)
	}
	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || cert.PublicKeyAlgorithm != x509.ECDSA {
		return errors.Errorf("x509: invalid public key algorithm, expected ECDSA, actual %s", cert.PublicKeyAlgorithm)
	}
	if curveName := publicKey.Curve.Params().Name; curveName != "P-256" {
		return errors.Errorf("x509: invalid cert public key curve, expected P-256, actual %s", curveName)
	}

	if !bytes.Equal(cert.RawIssuer, parent.RawSubject) {
		return errors.New("x509: issuer name does not match subject from issuing cert")
	}
	if now.Before(cert.NotBefore) {
		return errors.New("x509: cert is not yet valid")
	}
	if now.After(cert.NotAfter) {
		return errors.New("x509: cert is expired")
	}
	err := cert.CheckSignatureFrom(parent)
	return errors.Wrap(err, "x509: verify cert failed")
}

func verifyCrl(crl *x509.RevocationList, cert *x509.Certificate, now time.Time) error {
	if !bytes.Equal(crl.RawIssuer, cert.RawSubject) {
		return errors.New("x509: issuer name does not match subject from issuing cert")
	}
	if crl.ThisUpdate.After(now) {
		return errors.New("x509: crl is not yet valid")
	}
	if crl.NextUpdate.Before(now) {
		return errors.New("x509: crl is expired")
	}
	if err := crl.CheckSignatureFrom(cert); err != nil {
		return err
	}
	return nil
}

// signatureToDer converts the signature to DER format, see ecdsa.encodeSignature
func signatureToDer(signature []byte) ([]byte, error) {
	if len(signature) != 64 {
		return nil, errors.Errorf("invalid signature size %d, expected 64", len(signature))
	}
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(new(big.Int).SetBytes(signature[:32]))
		b.AddASN1BigInt(new(big.Int).SetBytes(signature[32:]))
	})
	return b.Bytes()
}
