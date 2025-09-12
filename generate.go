//go:build linux

package tdx_guest

import (
	"encoding/binary"
	"unsafe"

	"github.com/pkg/errors"
	"golang.org/x/sys/unix"
)

// GetQuote generates a TDX quote for the given user data.
// Supported quote formats - QuoteV5.
func GetQuote(data [reportDataSize]byte) ([]byte, error) {
	const devicePath = "/dev/tdx_guest"
	fd, err := unix.Open(devicePath, unix.O_RDWR|unix.O_SYNC, 0)
	if err != nil {
		return nil, errors.Wrap(err, "open tdx guest device failed")
	}
	defer func() { _ = unix.Close(fd) }()
	device := uintptr(fd)

	report, err := getTdxReport(device, data)
	if err != nil {
		return nil, errors.Wrap(err, "get tdx report failed")
	}
	quote, err := getTdxQuote(device, report)
	if err != nil {
		return nil, errors.Wrap(err, "get tdx quote failed")
	}
	return quote, nil
}

const (
	reportDataSize = 64
	reportSize     = 1024

	// ioctl
	iocWrite = 1
	iocRead  = 2

	iocTypeBits = 8
	iocNrBits   = 8
	iocSizeBits = 14

	iocNrShift   = 0
	iocTypeShift = iocNrShift + iocNrBits
	iocSizeShift = iocTypeShift + iocTypeBits
	iocDirShift  = iocSizeShift + iocSizeBits

	// iowr(typ, nr, size)     = ioc(iocRead | iocWrite, typ, nr, size)
	// ioc(dir, typ, nr, size) = (dir << iocDirShift) | (typ << iocTypeShift) | (nr << iocNrShift) | (size << iocSizeShift)

	// tdxCmdGetReport = iowr('T', 1, struct tdx_report_req)
	// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/tdx_attest/tdx_attest.c#L68
	tdxCmdGetReport = ((iocRead | iocWrite) << iocDirShift) | ('T' << iocTypeShift) | (1 << iocNrShift) | (unsafe.Sizeof(TdxReportReq{}) << iocSizeShift)
	// tdxCmdGetQuote = ior('T', 4, struct tdx_quote_req)
	// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/tdx_attest/tdx_attest.c#L76
	tdxCmdGetQuote = ((iocRead) << iocDirShift) | ('T' << iocTypeShift) | (4 << iocNrShift) | (unsafe.Sizeof(TdxQuoteReq{}) << iocSizeShift)
)

// TdxReportReq is tdx_report_req,
// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/tdx_attest/tdx_attest.c#L98-L101
type TdxReportReq struct {
	ReportData [reportDataSize]byte
	TdReport   [reportSize]byte
}

// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/tdx_attest/tdx_attest.c#L194-L219
func getTdxReport(device uintptr, data [reportDataSize]byte) ([reportSize]byte, error) {
	req := TdxReportReq{ReportData: data}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, device, tdxCmdGetReport, uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		return req.TdReport, errno
	}
	return req.TdReport, nil
}

// QgsMsgHeader is qgs_msg_header_t,
// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/qgs_msg_lib/inc/qgs_msg_lib.h#L73-L79
type QgsMsgHeader struct {
	MajorVersion uint16
	MinorVersion uint16
	Type         uint32
	Size         uint32 // size of the whole message, include this header, in byte
	ErrorCode    uint32 // used in response only
}

// QgsMsgGetQuoteReq is qgs_msg_get_quote_req_t,
// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/qgs_msg_lib/inc/qgs_msg_lib.h#L81-L86
type QgsMsgGetQuoteReq struct {
	Header       QgsMsgHeader     // header.type = GET_QUOTE_REQ (0)
	ReportSize   uint32           // cannot be 0
	IdListSize   uint32           // length of id_list, in byte, can be 0
	ReportIdList [reportSize]byte // report followed by id list
}

// QgsMsgGetQuoteResp is qgs_msg_get_quote_resp_t,
// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/qgs_msg_lib/inc/qgs_msg_lib.h#L88-L93
type QgsMsgGetQuoteResp struct {
	Header         QgsMsgHeader // header.type = GET_QUOTE_RESP
	SelectedIdSize uint32       // can be 0 in case only one id is sent in request
	QuoteSize      uint32       // length of quote_data, in byte
	// ignore flexible array member "id_quote" // selected id followed by quote
}

// TdxQuoteHdr is tdx_quote_hdr,
// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/tdx_attest/tdx_attest.c#L108-L119
type TdxQuoteHdr struct {
	Version uint64           // Quote version, filled by TD
	Status  uint64           // Status code of Quote request, filled by VMM
	InLen   uint32           // Length of TDREPORT, filled by TD
	OutLen  uint32           // Length of Quote, filled by VMM
	Data    [reqBufSize]byte // Actual Quote data or TDREPORT on input
}

const (
	reqBufSize = 4 * 4 * 1024 // 4 pages
)

// TdxQuoteReq is tdx_quote_req,
// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/tdx_attest/tdx_attest.c#L121-L124
type TdxQuoteReq struct {
	Buf uint64
	Len uint64
}

func getTdxQuote(device uintptr, report [reportSize]byte) ([]byte, error) {
	const (
		headerSize        = 4
		msgSize           = uint32(unsafe.Sizeof(QgsMsgGetQuoteReq{}))
		QgsMsgLibMajorVer = 1
		QgsMsgLibMinorVer = 1
		// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/qgs_msg_lib/inc/qgs_msg_lib.h#L63-L71
		qgsMsgTypeGetQuoteReq  = 0
		qgsMsgTypeGetQuoteResp = 1
	)

	// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/qgs_msg_lib/qgs_msg_lib.cpp#L94-L101
	req := QgsMsgGetQuoteReq{
		Header: QgsMsgHeader{
			MajorVersion: QgsMsgLibMajorVer,
			MinorVersion: QgsMsgLibMinorVer,
			Type:         qgsMsgTypeGetQuoteReq,
			Size:         msgSize,
			ErrorCode:    0,
		},
		ReportSize:   reportSize,
		IdListSize:   0,
		ReportIdList: report,
	}
	// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/tdx_attest/tdx_attest.c#L619-L622
	hdr := TdxQuoteHdr{
		Version: 1,
		Status:  0,
		InLen:   headerSize + msgSize,
		OutLen:  0,
		Data:    [reqBufSize]byte{},
	}
	// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/tdx_attest/tdx_attest.c#L611-L616
	binary.BigEndian.PutUint32(hdr.Data[:headerSize], msgSize)
	copy(hdr.Data[headerSize:], (*[msgSize]byte)(unsafe.Pointer(&req))[:])

	// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/tdx_attest/tdx_attest.c#L755-L800
	arg := TdxQuoteReq{
		Buf: uint64(uintptr(unsafe.Pointer(&hdr))),
		Len: reqBufSize,
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, device, tdxCmdGetQuote, uintptr(unsafe.Pointer(&arg)))
	if errno != 0 {
		return nil, errors.Wrap(errno, "system call ioctl failed")
	}
	if hdr.Status != 0 || hdr.OutLen <= headerSize {
		switch hdr.Status {
		case 0xFFFFFFFFFFFFFFFF: // GET_QUOTE_IN_FLIGHT
			return nil, errors.New("device driver return busy")
		case 0x8000000000000001: // GET_QUOTE_SERVICE_UNAVAILABLE
			return nil, errors.New("request feature is not supported")
		default:
			return nil, errors.New("unexpected error")
		}
	}

	bodySize := binary.BigEndian.Uint32(hdr.Data[:headerSize])
	if bodySize != hdr.OutLen-headerSize {
		return nil, errors.New("unexpected error")
	}

	// https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22/QuoteGeneration/quote_wrapper/qgs_msg_lib/qgs_msg_lib.cpp#L603-L630
	resp := (*QgsMsgGetQuoteResp)(unsafe.Pointer(&hdr.Data[headerSize]))
	// Only major version is checked, minor change is deemed as compatible.
	if resp.Header.MajorVersion != QgsMsgLibMajorVer {
		return nil, errors.New("invalid qgs msg version")
	}
	if resp.Header.Type != qgsMsgTypeGetQuoteResp {
		return nil, errors.New("invalid qgs msg type")
	}
	const qgsRespSize = uint32(unsafe.Sizeof(QgsMsgGetQuoteResp{}))
	if resp.Header.Size != bodySize || qgsRespSize+resp.SelectedIdSize+resp.QuoteSize != bodySize {
		return nil, errors.New("invalid qgs msg size")
	}
	if resp.Header.ErrorCode != 0 {
		return nil, errors.Errorf("invalid qgs msg code: %d", resp.Header.ErrorCode)
	}
	return hdr.Data[headerSize+qgsRespSize+resp.SelectedIdSize : hdr.OutLen], nil
}
