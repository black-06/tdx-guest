package tdx_guest

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/pkg/errors"
)

var (
	rootCa     *x509.Certificate
	rootCaPool *x509.CertPool
)

func init() {
	block, _ := pem.Decode([]byte("-----BEGIN CERTIFICATE-----\nMIICjzCCAjSgAwIBAgIUImUM1lqdNInzg7SVUr9QGzknBqwwCgYIKoZIzj0EAwIw\naDEaMBgGA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENv\ncnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJ\nBgNVBAYTAlVTMB4XDTE4MDUyMTEwNDUxMFoXDTQ5MTIzMTIzNTk1OVowaDEaMBgG\nA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENvcnBvcmF0\naW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYT\nAlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC6nEwMDIYZOj/iPWsCzaEKi7\n1OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlKOB\nuzCBuDAfBgNVHSMEGDAWgBQiZQzWWp00ifODtJVSv1AbOScGrDBSBgNVHR8ESzBJ\nMEegRaBDhkFodHRwczovL2NlcnRpZmljYXRlcy50cnVzdGVkc2VydmljZXMuaW50\nZWwuY29tL0ludGVsU0dYUm9vdENBLmRlcjAdBgNVHQ4EFgQUImUM1lqdNInzg7SV\nUr9QGzknBqwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwCgYI\nKoZIzj0EAwIDSQAwRgIhAOW/5QkR+S9CiSDcNoowLuPRLsWGf/Yi7GSX94BgwTwg\nAiEA4J0lrHoMs+Xo5o/sX6O9QWxHRAvZUGOdRQ7cvqRXaqI=\n-----END CERTIFICATE-----"))
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic(fmt.Sprintf("parse root certificate failed, err: %v", err))
	}

	rootCa = certificate
	rootCaPool = x509.NewCertPool()
	rootCaPool.AddCert(rootCa)
}

func ParseAndVerifyCertByChain(chainPem []byte) (*x509.Certificate, error) {
	// parse
	var (
		cert *x509.Certificate
		pool = x509.NewCertPool()
	)
	var chain []*x509.Certificate
	for block, rest := pem.Decode(chainPem); block != nil; block, rest = pem.Decode(rest) {
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.Wrap(err, "parse cert failed")
		}
		if cert == nil {
			cert = certificate
		} else {
			pool.AddCert(certificate)
		}
		chain = append(chain, cert)
	}
	// verify
	_, err := cert.Verify(x509.VerifyOptions{Intermediates: pool, Roots: rootCaPool})
	if err != nil {
		return nil, errors.Wrap(err, "verify cert failed")
	}
	return cert, nil
}

func VerifyCrl(crl *x509.RevocationList, cert *x509.Certificate) error {
	now := time.Now()
	if crl.ThisUpdate.After(now) {
		return errors.New("x509: crl is not yet valid")
	}
	if crl.NextUpdate.Before(now) {
		return errors.New("x509: crl has expired")
	}
	if crl.Issuer.String() != cert.Subject.String() {
		return errors.New("x509: crl issuer name does not match subject from issuing certificate")
	}
	if err := crl.CheckSignatureFrom(cert); err != nil {
		return err
	}
	return nil
}
