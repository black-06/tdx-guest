# TDX Guest

It's a golang library to generate and verify Intel TDX Quote V5.

Similar Go libraries are [go-tdx-qpl](https://github.com/edgelesssys/go-tdx-qpl)
and [go-tdx-guest](https://github.com/google/go-tdx-guest), which only support quote V4.
But their code and documentation also provided me with some reference and assistance.

### `GetQuote(data [64]byte) ([]byte, error)`

The func uses "/dev/tdx_guest" device to get a TDX Quote V5.
It's based
on [SGXDataCenterAttestationPrimitives DCAP_1.22](https://github.com/intel/SGXDataCenterAttestationPrimitives/blob/DCAP_1.22).

### `VerifyQuote(quoteRaw []byte, options VerifyOptions) (*SgxQuote, error)`

It verifies the TDX Quote V4 or V5.
It's based on [QVL v1.1.8886](https://github.com/intel/SGX-TDX-DCAP-QuoteVerificationLibrary/tree/v1.1.8886)

#### VerifyOptions

- `GetCollateral`: download the collateral from intel pcs and check.
- `CheckCrl`: download the crl (certificate revocation list) and check if quote pck cert is revoked.

`GetCollateral` and `CheckCrl` are false by default `DefaultVerifyOptions()`.



