# Changelog

## 1.0.0

- First release: Ed448 signatures (RFC 8032) and X448 key agreement (RFC 7748), built from RustCrypto `ed448-goldilocks` 0.14.0-pre.15 and `x448` 0.14.0-pre.12 and compiled to WebAssembly.
- Ed448 signing and verification take an optional context string of up to 255 bytes. Verification is strict: non-canonical encodings and small-order public keys are refused.
- X448 refuses public keys that give the all-zero shared secret.
- Secret keys are wiped from WebAssembly memory after every call.
- Tested against the RFC 8032, RFC 7748 and Wycheproof test vectors.
