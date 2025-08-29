//go:build !linux

package tdx_guest

import (
	"github.com/pkg/errors"
)

// GetQuote generates a TDX quote for the given user data.
func GetQuote(data [64]byte) ([]byte, error) {
	return nil, errors.New("only supported on linux")
}
