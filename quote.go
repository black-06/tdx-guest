package tdx_guest

import (
	"bytes"
	"encoding/binary"
	"io"
	"unsafe"

	"github.com/pkg/errors"
)

// parseQuote parses the TDX quote.
// Supported quote formats - QuoteV4, QuoteV5.
func parseQuote(raw []byte) (*SgxQuote, error) {
	if len(raw) == 0 {
		return nil, errors.New("quote bytes is nil")
	}
	r := reader{bytes: raw, index: 0}
	header, err := r.readSgxQuoteHeader()
	if err != nil {
		return nil, errors.Wrap(err, "read header failed")
	}
	if header.AttKeyType != 2 { // ECDSA_256_WITH_P256_CURVE
		return nil, errors.Errorf("unsupported attestation key type %d", header.AttKeyType)
	}
	if header.TeeType != TeeTypeSgx && header.TeeType != TeeTypeTdx {
		return nil, errors.Errorf("unsupported tee type %d", header.TeeType)
	}
	intelQeVendorId := []byte{0x93, 0x9A, 0x72, 0x33, 0xF7, 0x9C, 0x4C, 0xA9, 0x94, 0x0A, 0x0D, 0xB3, 0x95, 0x7F, 0x06, 0x07}
	if !bytes.Equal(header.VendorId[:], intelQeVendorId) {
		return nil, errors.Errorf("invalid vendor id, expected %v, actual %v", intelQeVendorId, header.VendorId[:])
	}
	var quote SgxQuote
	quote.Header = *header
	switch header.Version {
	case 4: // quote v4
		report10, err := r.readSgxReport2Body()
		if err != nil {
			return nil, errors.Wrap(err, "read report body failed")
		}
		quote.ReportBody.SgxReport2Body = *report10

	case 5: // quote v5
		typ, err := r.readUint16()
		if err != nil {
			return nil, errors.Wrap(err, "read type failed")
		}
		quote.Type = ReportBodyType(typ)
		quote.Size, err = r.readUint32()
		if err != nil {
			return nil, errors.Wrap(err, "read size failed")
		}
		idx := r.index
		switch quote.Type {
		case ReportBodyTypeTdx10:
			if header.TeeType != TeeTypeTdx {
				return nil, errors.New("conflicting tee type and body type")
			}
			report10, err := r.readSgxReport2Body()
			if err != nil {
				return nil, errors.Wrap(err, "read report body failed")
			}
			quote.ReportBody.SgxReport2Body = *report10
		case ReportBodyTypeTdx15:
			if header.TeeType != TeeTypeTdx {
				return nil, errors.New("conflicting tee type and body type")
			}
			report15, err := r.readSgxReport2BodyV15()
			if err != nil {
				return nil, errors.Wrap(err, "read report body failed")
			}
			quote.ReportBody = *report15
		default:
			return nil, errors.Errorf("unsupported quote v5 body type %d", quote.Type)
		}
		if r.index-idx != int(quote.Size) {
			return nil, errors.Errorf("invalid body size, expected %d, actual %d", quote.Size, r.index-idx)
		}
	default:
		return nil, errors.Errorf("unsupported quote version %d", header.Version)
	}
	quote.signed = raw[:r.index]
	quote.SignatureDataLen, err = r.readUint32()
	if err != nil {
		return nil, errors.Wrap(err, "read signature data len failed")
	}
	idx := r.index
	signatureData, err := r.readEcdsa256BitQuoteV4AuthData()
	if err != nil {
		return nil, errors.Wrap(err, "read signature data failed")
	}
	if r.index-idx != int(quote.SignatureDataLen) {
		return nil, errors.Errorf("invalid signature data size, expected %d, actual %d", quote.SignatureDataLen, r.index-idx)
	}
	if signatureData.Type != 6 { // PCK_ID_QE_REPORT_CERTIFICATION_DATA
		return nil, errors.Errorf("unsupported certification data type %d", signatureData.Type)
	}
	if signatureData.Data.Type < 1 || signatureData.Data.Type > 5 {
		return nil, errors.Errorf("unsupported qe report certification data type %d", signatureData.Data.Type)
	}
	quote.SignatureData = *signatureData
	return &quote, nil
}

type ReportBodyType uint16

const (
	ReportBodyTypeSgxEnclave ReportBodyType = 1
	ReportBodyTypeTdx10      ReportBodyType = 2
	ReportBodyTypeTdx15      ReportBodyType = 3
)

// SgxQuote is mixed struct of sgx_quote4_t and sgx_quote5_t.
//
// sgx_quote4_t: https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/common/inc/sgx_quote_4.h#L141-L154
//
//	type SgxQuoteV4 struct {
//		Header           SgxQuoteHeader             // < 0:   The quote header.
//		ReportBody       SgxReport2Body             // < 48:  The REPORT of the TD that is attesting remotely.
//		SignatureDataLen uint32                     // < 632: The length of the signature_data.  Varies depending on the type of sign_type.
//		SignatureData    Ecdsa256BitQuoteV4AuthData // < 636: Contains the variable length containing the quote signature and support data for the signature.
//	}
//
// sgx_quote5_t: https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/common/inc/sgx_quote_5.h#L106-L128
//
//	type SgxQuoteV5 struct {
//		Header           SgxQuoteHeader             // < 0:   The quote header.
//		Type             ReportBodyType             // < 48:  Determines type of Quote body (TEE report), Architecturally supported values:
//		                                            //        1 (SGX Enclave Report)
//		                                            //        2 (TD Report for TDX 1.0)
//		                                            //        3 (TD Report for TDX 1.5)
//		Size             uint32                     // < 50:  Size of Quote Body field.
//		ReportBody       Union:                     // < 54:  Quote Body. Its content depends on the value of Quote Body Type:
//		                     SgxReportBody          //        Type 1
//		                     SgxReport2Body         //        Type 2
//		                     SgxReport2BodyV15      //        Type 3
//		SignatureDataLen uint32                     // < _:   The length of the signature data.
//		SignatureData    Ecdsa256BitQuoteV4AuthData // < _:   The quote signature data.
//	}
type SgxQuote struct {
	Header           SgxQuoteHeader
	Type             ReportBodyType
	Size             uint32
	ReportBody       SgxReport2BodyV15
	signed           []byte
	SignatureDataLen uint32
	SignatureData    Ecdsa256BitQuoteV4AuthData
}

type reader struct {
	bytes []byte
	index int
}

// len returns the number of bytes of the unread portion of the
// slice.
func (r *reader) len() int {
	if r.index >= len(r.bytes) {
		return 0
	}
	return len(r.bytes) - r.index
}

func (r *reader) readBytes(n int) ([]byte, error) {
	if n > r.len() {
		return nil, io.EOF
	}
	idx := r.index + n
	bs := r.bytes[r.index:idx]
	r.index = idx
	return bs, nil
}

func (r *reader) readUint16() (uint16, error) {
	bs, err := r.readBytes(2)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint16(bs), nil
}

func (r *reader) readUint32() (uint32, error) {
	bs, err := r.readBytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(bs), nil
}

type TeeType uint32

const (
	TeeTypeSgx TeeType = 0x00000000
	TeeTypeTdx TeeType = 0x00000081
)

// SgxQuoteHeader is the quote header.
// It is designed to compatible with earlier versions of the quote.
// sgx_quote4_header_t, https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/common/inc/sgx_quote_4.h#L112-L120
// sgx_quote5_header_t, https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/common/inc/sgx_quote_5.h#L82
type SgxQuoteHeader struct {
	Version    uint16   // < 0:  The version this quote structure.
	AttKeyType uint16   // < 2:  sgx_attestation_algorithm_id_t.  Describes the type of signature in the signature_data[] field.
	TeeType    TeeType  // < 4:  Type of Trusted Execution Environment for which the Quote has been generated. Supported values: 0 (SGX), 0x81(TDX)
	Reserved   uint32   // < 8:  Reserved field.
	VendorId   [16]byte // < 12: Unique identifier of QE Vendor.
	UserData   [20]byte // < 28: Custom attestation key owner data.
}

func (r *reader) readSgxQuoteHeader() (*SgxQuoteHeader, error) {
	const size = int(unsafe.Sizeof(SgxQuoteHeader{}))
	bs, err := r.readBytes(size)
	if err != nil {
		return nil, err
	}
	return (*SgxQuoteHeader)(unsafe.Pointer(&bs[0])), nil
}

type TeeTcbSvn [16]byte // https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/common/inc/sgx_quote_4.h#L63-L67

// https://github.com/intel/linux-sgx/blob/main/common/inc/sgx_report2.h#L55-L66
type (
	TeeMeasurement = [48]byte
	TeeReportData  = [64]byte
	TeeAttributes  = [8]byte
)

// SgxReport2Body is SGX Report2 body.
// sgx_report2_body_t, https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/common/inc/sgx_quote_4.h#L123-L137
// TDReport10, https://github.com/intel/SGX-TDX-DCAP-QuoteVerificationLibrary/blob/v1.1.7988/Src/AttestationLibrary/src/QuoteVerification/QuoteStructures.h#L82-L103
type SgxReport2Body struct {
	TeeTcbSvn      TeeTcbSvn         // <  0:  TEE_TCB_SVN Array
	MrSeam         TeeMeasurement    // < 16:  Measurement of the SEAM module
	MrSignerSeam   TeeMeasurement    // < 64:  Measurement of a 3rd party SEAM module’s signer (SHA384 hash). The value is 0’ed for Intel SEAM module
	SeamAttributes TeeAttributes     // < 112: MBZ: TDX 1.0
	TdAttributes   TeeAttributes     // < 120: TD's attributes
	XFam           TeeAttributes     // < 128: TD's XFAM
	MrTd           TeeMeasurement    // < 136: Measurement of the initial contents of the TD
	MrConfigId     TeeMeasurement    // < 184: Software defined ID for non-owner-defined configuration on the guest TD. e.g., runtime or OS configuration
	MrOwner        TeeMeasurement    // < 232: Software defined ID for the guest TD's owner
	MrOwnerConfig  TeeMeasurement    // < 280: Software defined ID for owner-defined configuration of the guest TD, e.g., specific to the workload rather than the runtime or OS
	RtMr           [4]TeeMeasurement // < 328: Array of 4(TDX1: NUM_RTMRS is 4) runtime extendable measurement registers
	ReportData     TeeReportData     // < 520: Additional report data
}

func (r *reader) readSgxReport2Body() (*SgxReport2Body, error) {
	const size = int(unsafe.Sizeof(SgxReport2Body{}))
	bs, err := r.readBytes(size)
	if err != nil {
		return nil, err
	}
	return (*SgxReport2Body)(unsafe.Pointer(&bs[0])), nil
}

// SgxReport2BodyV15 is SGX Report2 body for quote v5.
// sgx_report2_body_v1_5_t, https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/common/inc/sgx_quote_5.h#L85-L102
// TDReport15, https://github.com/intel/SGX-TDX-DCAP-QuoteVerificationLibrary/blob/v1.1.7988/Src/AttestationLibrary/src/QuoteVerification/QuoteStructures.h#L105-L112
type SgxReport2BodyV15 struct {
	SgxReport2Body
	TeeTcbSvn2  TeeTcbSvn      // < 584: Array of TEE TCB SVNs (for TD preserving).
	MrServiceTd TeeMeasurement // < 600: If is one or more bound or pre-bound service TDs, SERVTD_HASH is the SHA384 hash of the TDINFO_STRUCTs of those service TDs bound. Else, SERVTD_HASH is 0..
}

func (r *reader) readSgxReport2BodyV15() (*SgxReport2BodyV15, error) {
	const size = int(unsafe.Sizeof(SgxReport2BodyV15{}))
	bs, err := r.readBytes(size)
	if err != nil {
		return nil, err
	}
	return (*SgxReport2BodyV15)(unsafe.Pointer(&bs[0])), nil
}

// Ecdsa256BitQuoteV4AuthData
// https://github.com/intel/SGX-TDX-DCAP-QuoteVerificationLibrary/blob/v1.1.7988/Src/AttestationLibrary/src/QuoteVerification/QuoteStructures.h#L166-L173
type Ecdsa256BitQuoteV4AuthData struct {
	Signature      [64]byte
	AttestationKey [64]byte
	Type           uint16
	ParsedDataSize uint32
	Data           QeReportCertificationData
}

func (r *reader) readEcdsa256BitQuoteV4AuthData() (*Ecdsa256BitQuoteV4AuthData, error) {
	signature, err := r.readBytes(64)
	if err != nil {
		return nil, errors.Wrap(err, "read signature failed")
	}
	key, err := r.readBytes(64)
	if err != nil {
		return nil, errors.Wrap(err, "read attestation key failed")
	}
	typ, err := r.readUint16()
	if err != nil {
		return nil, errors.Wrap(err, "read type failed")
	}
	dataSize, err := r.readUint32()
	if err != nil {
		return nil, errors.Wrap(err, "read parsed data size failed")
	}
	idx := r.index
	data, err := r.readQeReportCertificationData()
	if err != nil {
		return nil, errors.Wrap(err, "read data failed")
	}
	if r.index-idx != int(dataSize) {
		return nil, errors.Errorf("invalid data size, expected %d, actual %d", dataSize, r.index-idx)
	}
	return &Ecdsa256BitQuoteV4AuthData{
		Signature:      *(*[64]byte)(unsafe.Pointer(&signature[0])),
		AttestationKey: *(*[64]byte)(unsafe.Pointer(&key[0])),
		Type:           typ,
		ParsedDataSize: dataSize,
		Data:           *data,
	}, nil
}

type QeReportCertificationData struct {
	QeReport          EnclaveReport
	qeReportSigned    []byte
	QeReportSignature [64]byte
	QeAuthData        QeAuthData
	Type              uint16
	ParsedDataSize    uint32
	Data              []byte
}

func (r *reader) readQeReportCertificationData() (*QeReportCertificationData, error) {
	report, reportSigned, err := r.readEnclaveReport()
	if err != nil {
		return nil, errors.Wrap(err, "read qe report failed")
	}
	signature, err := r.readBytes(64)
	if err != nil {
		return nil, errors.Wrap(err, "read qe report signature failed")
	}
	authData, err := r.readQeAuthData()
	if err != nil {
		return nil, errors.Wrap(err, "read qe auth data failed")
	}
	typ, err := r.readUint16()
	if err != nil {
		return nil, errors.Wrap(err, "read type failed")
	}
	dataSize, err := r.readUint32()
	if err != nil {
		return nil, errors.Wrap(err, "read parsed data size failed")
	}
	data, err := r.readBytes(int(dataSize))
	if err != nil {
		return nil, errors.Wrap(err, "read data failed")
	}
	return &QeReportCertificationData{
		QeReport:          *report,
		qeReportSigned:    reportSigned,
		QeReportSignature: *(*[64]byte)(unsafe.Pointer(&signature[0])),
		QeAuthData:        *authData,
		Type:              typ,
		ParsedDataSize:    dataSize,
		Data:              data,
	}, nil
}

type QeAuthData struct {
	ParsedDataSize uint16
	Data           []byte
}

func (r *reader) readQeAuthData() (*QeAuthData, error) {
	dataSize, err := r.readUint16()
	if err != nil {
		return nil, errors.Wrap(err, "read parsed data size failed")
	}
	data, err := r.readBytes(int(dataSize))
	if err != nil {
		return nil, errors.Wrap(err, "read data failed")
	}
	return &QeAuthData{
		ParsedDataSize: dataSize,
		Data:           data,
	}, nil
}

type EnclaveReport struct {
	CpuSvn     [16]byte
	MiscSelect uint32
	Reserved1  [28]byte
	Attributes [16]byte
	MrEnclave  [32]byte
	Reserved2  [32]byte
	MrSigner   [32]byte
	Reserved3  [96]byte
	IsvProdID  uint16
	IsvSvn     uint16
	Reserved4  [60]byte
	ReportData [64]byte
}

func (r *reader) readEnclaveReport() (*EnclaveReport, []byte, error) {
	const size = int(unsafe.Sizeof(EnclaveReport{}))
	bs, err := r.readBytes(size)
	if err != nil {
		return nil, nil, err
	}
	return (*EnclaveReport)(unsafe.Pointer(&bs[0])), bs, nil
}
