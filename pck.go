package tdx_guest

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"

	"github.com/pkg/errors"
)

// parsePckCert parse the pem cert from the tdx quote.
// The quote should contain a cert chain with 3 certs: pck, pck intermediate and root ca.
// https://api.portal.trustedservices.intel.com/content/documentation.html#pck-certs-and-crls-spec-v4
// https://api.trustedservices.intel.com/documents/Intel_SGX_PCK_Certificate_CRL_Spec-1.5.pdf
func parsePckCert(pckChainPem []byte, options VerifyOptions) (*x509.Certificate, error) {
	// 4.1.2.5.4: parse pck cert, check format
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
		client := NewPcsClient(options.PcsBaseUrl, options.Now)
		rootCrl, err = client.GetRootCrl()
		if err != nil {
			return nil, errors.Wrap(err, "get root crl failed")
		}
		// 4.1.2.5.6: parse pck crl
		// 4.1.2.5.7: check pck crl issuer
		intermediateCrl, err = client.GetPckCrl(intermediateCert.Subject.CommonName)
		if err != nil {
			return nil, errors.Wrap(err, "get intermediate crl failed")
		}
	}

	err = verifyCert(intermediateCert, rootCert, intermediateCert.Subject.CommonName, rootCrl, options.Now)
	if err != nil {
		return nil, errors.Wrap(err, "verify intermediate cert failed")
	}
	// 4.1.2.5.8: check if pck cert is revoked
	err = verifyCert(pckCert, intermediateCert, "Intel SGX PCK Certificate", intermediateCrl, options.Now)
	if err != nil {
		return nil, errors.Wrap(err, "verify pck cert failed")
	}
	return pckCert, nil
}

func parsePckExtension(cert *x509.Certificate) (*PckExtension, error) {
	ext, ok := find(cert.Extensions, func(ext pkix.Extension) bool { return ext.Id.Equal(oidSgxExtension) })
	if !ok {
		return nil, errors.New("sgx extension not found")
	}

	var sgxExt PckExtension
	if err := unmarshalPckExtension(ext.Value, &sgxExt); err != nil {
		return nil, errors.Wrap(err, "parse sgx extension failed")
	}
	return &sgxExt, nil
}

var (
	oidSgxExtension       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}
	oidPpid               = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 1}
	oidTcb                = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2}
	oidTcbComp01Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 1}
	oidTcbComp02Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 2}
	oidTcbComp03Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 3}
	oidTcbComp04Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 4}
	oidTcbComp05Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 5}
	oidTcbComp06Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 6}
	oidTcbComp07Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 7}
	oidTcbComp08Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 8}
	oidTcbComp09Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 9}
	oidTcbComp10Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 10}
	oidTcbComp11Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 11}
	oidTcbComp12Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 12}
	oidTcbComp13Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 13}
	oidTcbComp14Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 14}
	oidTcbComp15Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 15}
	oidTcbComp16Svn       = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 16}
	oidTcbPceSvn          = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 17}
	oidTcbCpuSvn          = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 2, 18}
	oidPceId              = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 3}
	oidFmspc              = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 4}
	oidSgxType            = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 5}
	oidPlatformInstanceId = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 6}
	oidConfiguration      = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 7}
	oidDynamicPlatform    = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 7, 1}
	oidCachedKeys         = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 7, 2}
	oidSmtEnabled         = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 7, 3}
)

type value struct {
	Oid   asn1.ObjectIdentifier
	Value asn1.RawValue
}

type PckExtension struct {
	Ppid               [16]byte
	Tcb                PckTcb
	PceID              [2]byte
	Fmspc              [6]byte
	SgxType            int
	PlatformInstanceID [16]byte
	Configuration      PckConfiguration
}

func unmarshalPckExtension(bytes []byte, sgxExt *PckExtension) error {
	var values []value
	if _, err := asn1.Unmarshal(bytes, &values); err != nil || len(values) != 7 {
		return errors.Wrap(err, "unmarshal failed")
	}
	for _, v := range values {
		switch {
		case v.Oid.Equal(oidPpid):
			copy(sgxExt.Ppid[:], v.Value.Bytes)
		case v.Oid.Equal(oidTcb):
			if err := unmarshalPckTcb(v.Value.FullBytes, &sgxExt.Tcb); err != nil {
				return errors.Wrap(err, "parse tcb failed")
			}
		case v.Oid.Equal(oidPceId):
			copy(sgxExt.PceID[:], v.Value.Bytes)
		case v.Oid.Equal(oidFmspc):
			copy(sgxExt.Fmspc[:], v.Value.Bytes)
		case v.Oid.Equal(oidSgxType):
			var sgxType asn1.Enumerated
			if _, err := asn1.Unmarshal(v.Value.FullBytes, &sgxType); err != nil {
				return errors.Wrap(err, "parse sgx type failed")
			}
			sgxExt.SgxType = int(sgxType)
		case v.Oid.Equal(oidPlatformInstanceId):
			copy(sgxExt.PlatformInstanceID[:], v.Value.Bytes)
		case v.Oid.Equal(oidConfiguration):
			if err := unmarshalPckConfiguration(v.Value.FullBytes, &sgxExt.Configuration); err != nil {
				return errors.Wrap(err, "parse tcb failed")
			}
		default:
			return errors.Errorf("unknown oid %s", v.Oid)
		}
	}
	return nil
}

type PckTcb struct {
	Components [16]byte // SGX TCB Comp01 SVN ... SGX TCB Comp16 SVN
	PceSvn     int
	CpuSvn     [16]byte
}

func unmarshalPckTcb(bytes []byte, tcb *PckTcb) error {
	var values []value
	if _, err := asn1.Unmarshal(bytes, &values); err != nil || len(values) != 18 {
		return errors.Wrap(err, "unmarshal failed")
	}
	for _, v := range values {
		oidIdx := v.Oid[len(v.Oid)-1] - 1
		switch {
		case oidIdx < 16:
			if len(v.Value.Bytes) != 1 {
				return errors.New("parse tcb component failed")
			}
			tcb.Components[oidIdx] = v.Value.Bytes[0]
		case v.Oid.Equal(oidTcbPceSvn):
			if _, err := asn1.Unmarshal(v.Value.FullBytes, &tcb.PceSvn); err != nil {
				return errors.Wrap(err, "parse tcb pce svn failed")
			}
		case v.Oid.Equal(oidTcbCpuSvn):
			copy(tcb.CpuSvn[:], v.Value.Bytes)
		default:
			return errors.Errorf("unknown oid %s", v.Oid)
		}
	}
	return nil
}

type PckConfiguration struct {
	DynamicPlatform bool
	CachedKeys      bool
	SmtEnabled      bool
}

func unmarshalPckConfiguration(bytes []byte, configuration *PckConfiguration) error {
	var values []value
	if _, err := asn1.Unmarshal(bytes, &values); err != nil || len(values) != 3 {
		return errors.Wrap(err, "unmarshal failed")
	}
	for _, v := range values {
		switch {
		case v.Oid.Equal(oidDynamicPlatform):
			if _, err := asn1.Unmarshal(v.Value.FullBytes, &configuration.DynamicPlatform); err != nil {
				return errors.Wrap(err, "parse dynamic platform failed")
			}
		case v.Oid.Equal(oidCachedKeys):
			if _, err := asn1.Unmarshal(v.Value.FullBytes, &configuration.CachedKeys); err != nil {
				return errors.Wrap(err, "parse cached keys failed")
			}
		case v.Oid.Equal(oidSmtEnabled):
			if _, err := asn1.Unmarshal(v.Value.FullBytes, &configuration.SmtEnabled); err != nil {
				return errors.Wrap(err, "parse smt enabled failed")
			}
		default:
			return errors.Errorf("unknown oid %s", v.Oid)
		}
	}
	return nil
}
