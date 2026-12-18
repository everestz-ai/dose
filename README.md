# dose

**Fast, cross-platform JOSE for Dart and Flutter.**

Dart Object Signing and Encryption: a work-in-progress implementation of the
JWS, JWE, JWT, JWK, and JWKS standards, designed for Dart VM, server, Flutter,
and web applications.

`dose` combines high-throughput cryptographic operations with a small,
type-safe API: sign and encrypt JWTs, use compact or JSON JWS/JWE
serializations, and choose WebCrypto/BoringSSL or the portable pure-Dart
backend. Benchmarks compare it directly with Dart `jose` and
`dart_jsonwebtoken`.

> **Experimental:** `dose` is under active development. Do not use it to protect
> production authentication or encryption flows without an independent security
> review.

EC keys are checked for curve membership, coordinate range and length, and
private/public consistency before ECDH. JWE encrypted-key recovery failures and
content-authentication failures both surface as `JWEDecryptionFailed`, so
callers cannot distinguish an invalid encrypted key from a bad ciphertext or
authentication tag.

RSA-OAEP uses the native WebCrypto path when complete RSA private parameters
are available. Keys containing only `n`, `e`, and `d` use the blinded portable
implementation; its timing behavior and the other custom constructions still
require independent cryptographic review.

## Features

- **Compact JWS** — sign and verify arbitrary payloads with HMAC, RSA
  PKCS#1 v1.5, RSA-PSS, or ECDSA (`HS256/384/512`, `RS256/384/512`,
  `PS256/384/512`, `ES256/384/512`).
- **JWS JSON Serialization** — produce and verify flattened and general
  JSON serializations with protected/unprotected headers and multiple
  signatures.
- **Signed JWTs** — create and verify tokens with built-in validation for
  `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `typ`, `requiredClaims`,
  `maxTokenAge`, and clock tolerance.
- **JWE** — compact and flattened/general JSON encryption with `dir`,
  RSA-OAEP, ECDH-ES, AES Key Wrap, AES-GCM Key Wrap, PBES2, AES-GCM, and
  AES-CBC-HMAC.
- **Encrypted JWTs** — create and validate encrypted JWT Claims Sets using
  explicit key-management and content-encryption algorithm allowlists.
- **JWK support** — parse and serialize `oct`, RSA, EC, and OKP key material,
  preserving `kid`, `alg`, `use`, `key_ops`, and `x5c` metadata.
- **Remote JWKS** — fetch and cache public verification keys from an HTTPS
  JWKS endpoint, with automatic key-rotation handling.
- **Key generation** — cryptographically secure symmetric secrets and RSA/EC
  key pairs.
- **Safety controls** — typed errors with stable codes, algorithm allowlists,
  key metadata enforcement, EC/RSA parameter validation, and uniform JWE
  decryption/authentication failures.
- **Cross-platform crypto** — WebCrypto by default (BoringSSL on native,
  browser Web Crypto on the web), with a pure-Dart PointyCastle backend.

EdDSA and PEM/DER key formats are still being implemented.

## Installation

```yaml
dependencies:
  dose: ^0.1.1
```

```sh
dart pub add dose
```

## Usage

```dart
import 'package:dose/dose.dart';

Future<void> main() async {
  final key = generateSecret(256);

  final token = await Jwt.sign(
    {'sub': 'user-123'},
    key: key,
    algorithm: JwsAlgorithm.hs256,
  );

  final result = await jwtVerify(
    token,
    key: key,
    algorithms: {JwsAlgorithm.hs256},
    issuer: 'https://issuer.example',
    audience: 'my-api',
  );

  print(result.payload['sub']); // user-123
}
```

### Encrypted JWTs

```dart
final key = generateSecret(256);

final token = await Jwt.encrypt(
  {'sub': 'user-123'},
  key: key,
  algorithm: JweAlgorithm.dir,
  encryption: JweEncryption.a256gcm,
);

final result = await jwtDecrypt(
  token,
  key: key,
  algorithms: {JweAlgorithm.dir},
  encryptions: {JweEncryption.a256gcm},
);
```

For asymmetric encryption, use an RSA or EC recipient key with
`JweAlgorithm.rsaOaep256`, `JweAlgorithm.ecdhEsA256kw`, or another supported
algorithm. `JweJsonEncrypt` provides flattened and general JSON encryption,
while `JwsJsonSign` and `jwsJsonVerify` provide JWS JSON serialization.

Integration guides and API examples live in the agent skill:
[skills/dose-setup/SKILL.md](skills/dose-setup/SKILL.md). It covers JWT/JWS
signing and verification, key generation, JWK import/export, remote JWKS, claim
validation, error handling, and security guidance.

## Development

```sh
dart pub get
dart analyze
dart test
dart run bin/dose.dart
```

See [benchmark/README.md](benchmark/README.md) for reproducible JWT/JWE
comparisons with the Dart `jose` package and `dart_jsonwebtoken`.

## Benchmarks

AOT reference run on December 18, 2026, on Windows 11 x64 with an Intel Core
i7-13700K, Dart 3.15.0-214.0.dev, `jose` 0.3.8 (Dart), and
`dart_jsonwebtoken` 3.4.2. Each operation was measured for 1.5 seconds with
warmed keys and identical payloads and verification tokens.

| Algorithm | Operation | dose | jose (Dart) | dart_jsonwebtoken |
|---|---|---:|---:|---:|
| HS256 | sign | **116,040** | 32,725 | 35,638 |
| HS256 | verify | **137,966** | 25,408 | 37,563 |
| RS256 | sign | **892** | 201 | 286 |
| RS256 | verify | **21,994** | 5,363 | 5,948 |
| ES256 | sign | **13,243** | 124 | 127 |
| ES256 | verify | **7,443** | 87 | 87 |

Numbers are operations per second; higher is better. In this run, `dose` led
every measured case.

JWE has a separate comparison in
[benchmark/RESULTS_JWE.md](benchmark/RESULTS_JWE.md), covering `dir`, AES-KW,
and RSA-OAEP with AES-GCM and AES-CBC-HMAC. See
[benchmark/RESULTS.md](benchmark/RESULTS.md) for the full comparison and
[benchmark/README.md](benchmark/README.md) to reproduce it.
