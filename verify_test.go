package tdx_guest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestVerifyQuote(t *testing.T) {
	err := VerifyQuote(quoteV5Bytes, DefaultVerifyOptions())
	assert.NoError(t, err)

	options := DefaultVerifyOptions()
	options.CheckCrl = true
	options.GetCollateral = true
	err = VerifyQuote(quoteV5Bytes, options)
	assert.NoError(t, err)
}
