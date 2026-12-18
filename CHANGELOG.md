## 0.1.1

- Validate EC JWK coordinates and private scalars, and validate peer public
  points before ECDH on both backends.
- Report JWE key-recovery and content-authentication failures uniformly. Use
  a random fallback key to attempt content authentication after failed unwraps.
- Blind portable RSA-OAEP private operations and check OAEP padding without
  an early exit on the first decoded byte.

## 0.1.0

- Added compact JWS signing and verification for HMAC, RSA PKCS#1 v1.5, RSA-PSS,
  and ECDSA algorithms.
- Added signed JWT creation, verification, claim validation, and decode helpers.
- Added JWS JSON Serialization with flattened and general syntax, multiple
  signatures, protected/unprotected headers, and verification result metadata.
- Added JWE compact and JSON serialization with direct, RSA-OAEP, ECDH-ES,
  AES-KW, AES-GCM-KW, and PBES2 key management plus AES-GCM and AES-CBC-HMAC
  content encryption.
- Added encrypted JWT creation/decryption helpers with shared claims validation
  and explicit algorithm allowlists.
- Added JWT and JWE benchmark coverage against the Dart `jose` package.
- Added JWK parsing/serialization, key metadata, key generation, and secret
  generation.
- Added `RemoteJwks` for fetching, caching, and resolving public verification
  keys from remote JWKS endpoints.
- Added typed errors and algorithm allowlists.
- Added a WebCrypto/BoringSSL backend with cached key imports.
- Optimized Base64url and HMAC paths for benchmark performance.
- Replaced the sample package with the initial `dose` implementation.
