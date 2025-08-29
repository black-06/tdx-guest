package tdx_guest

import (
	"encoding/binary"
	"encoding/hex"
	"strconv"

	"github.com/pkg/errors"
)

// find search an element in a slice based on a predicate. It returns element and true if element was found.
func find[T any](collection []T, predicate func(item T) bool) (T, bool) {
	for i := range collection {
		if predicate(collection[i]) {
			return collection[i], true
		}
	}

	var result T
	return result, false
}

func decodeHexBytes(s []byte) ([]byte, error) {
	unquoted, err := strconv.Unquote(string(s))
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(unquoted)
}

type HexBytes []byte

// UnmarshalJSON for hex bytes converts hex encoded string to bytes
func (p *HexBytes) UnmarshalJSON(s []byte) error {
	val, err := decodeHexBytes(s)
	if err != nil {
		return err
	}
	*p = val
	return nil
}

type HexUint32 uint32

func (p *HexUint32) UnmarshalJSON(s []byte) error {
	val, err := decodeHexBytes(s)
	if err != nil {
		return err
	}
	if len(val) != 4 {
		return errors.New("invalid bytes size")
	}
	*p = HexUint32(binary.LittleEndian.Uint32(val))
	return nil
}

func applyMask(value, mask []byte) []byte {
	if len(value) != len(mask) {
		return nil
	}
	result := make([]byte, len(value))
	for i := range result {
		result[i] = value[i] & mask[i]
	}
	return result
}
