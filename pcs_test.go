package tdx_guest

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

var client = NewPcsClient("https://api.trustedservices.intel.com", time.Now(), defaultRequest)

func TestGetPckCrl(t *testing.T) {
	crl, err := client.GetPckCrl("Intel SGX PCK Platform CA")
	assert.NoError(t, err)
	assert.NotEmpty(t, crl)

	crl, err = client.GetPckCrl("Intel SGX PCK Processor CA")
	assert.NoError(t, err)
	assert.NotEmpty(t, crl)
}

func TestGetTcbInfo(t *testing.T) {
	fmspc := [6]byte{0x90, 0xC0, 0x6F, 0x00, 0x00, 0x00}
	tcbInfo, err := client.GetTcbInfo(fmspc)
	assert.NoError(t, err)
	assert.NotEmpty(t, tcbInfo)
	assert.True(t, bytes.Equal(fmspc[:], tcbInfo.Fmspc))
	assert.Equal(t, "TDX", tcbInfo.ID)
}

func TestGetQeIdentity(t *testing.T) {
	qeIdentity, err := client.GetQeIdentity()
	assert.NoError(t, err)
	assert.NotEmpty(t, qeIdentity)
}
