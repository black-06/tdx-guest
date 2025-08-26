package tdx_guest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

var client = PcsClient{baseUrl: "https://api.trustedservices.intel.com"}

func TestGetPckCrl(t *testing.T) {
	crl, err := client.GetPckCrl("platform")
	assert.NoError(t, err)
	assert.NotEmpty(t, crl)
	assert.Equal(t, "Intel SGX PCK Platform CA", crl.Issuer.CommonName)
}

func TestGetTcbInfo(t *testing.T) {
	tcbInfo, err := client.GetTcbInfo([6]byte{0x00, 0x80, 0x6F, 0x05, 0x00, 0x00})
	assert.NoError(t, err)
	assert.NotEmpty(t, tcbInfo)
	assert.Equal(t, "00806f050000", tcbInfo.Fmspc)
}

func TestGetQeIdentity(t *testing.T) {
	qeIdentity, err := client.GetQeIdentity()
	assert.NoError(t, err)
	assert.NotEmpty(t, qeIdentity)
}
