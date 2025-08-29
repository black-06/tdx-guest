package tdx_guest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParsePckCert(t *testing.T) {
	pckCert, err := parsePckCert(pckChainPem, DefaultVerifyOptions())
	assert.NoError(t, err)
	assert.NotEmpty(t, pckCert)

	options := DefaultVerifyOptions()
	options.CheckCrl = true
	pckCert, err = parsePckCert(pckChainPem, options)
	assert.NoError(t, err)
	assert.NotEmpty(t, pckCert)
}

func TestParsePckExtension(t *testing.T) {
	pckCert, err := parsePckCert(pckChainPem, DefaultVerifyOptions())
	assert.NoError(t, err)
	assert.NotEmpty(t, pckCert)

	extension, err := parsePckExtension(pckCert)
	assert.NoError(t, err)
	assert.NotEmpty(t, extension)
}
