---
name: dose-setup
description: >-
  Integrate the experimental `dose` Dart library for JWS, JWE, signed and
  encrypted JWTs into Dart or Flutter projects. Use when the user asks to sign,
  verify, encrypt, or decrypt JWTs/JWS/JWE with `package:dose`, add token auth,
  generate/import/export JWK keys, choose algorithms, select keys by `kid`,
  handle typed errors, or migrate from `dart_jsonwebtoken`. Includes JWS and JWE
  JSON serializations and remote JWKS fetching/caching with `RemoteJwks`.
  EdDSA and PEM/DER key formats are not implemented; do not invent APIs for
  those features.
---

# Integrating `dose` into Dart and Flutter

`dose` is an experimental Dart implementation of JWS, JWE, JWT, JWK, and JWKS.
It is not a complete implementation and has not had an independent security
review. State that plainly before the user relies on it for production
authentication.

## Supported now

- Compact JWS signing/verification:
  - HMAC: `HS256`, `HS384`, `HS512`
  - RSA PKCS#1 v1.5: `RS256`, `RS384`, `RS512`
  - RSA-PSS: `PS256`, `PS384`, `PS512`
  - ECDSA: `ES256`, `ES384`, `ES512`
- JWS JSON Serialization with flattened and general syntax.
- JWE compact and flattened/general JSON serialization:
  - Key management: `dir`, `RSA-OAEP`, `RSA-OAEP-256`, `RSA-OAEP-384`,
    `RSA-OAEP-512`, `ECDH-ES`, `ECDH-ES+A128KW/A192KW/A256KW`,
    `A128KW/A192KW/A256KW`, `A128GCMKW/A192GCMKW/A256GCMKW`, and PBES2.
  - Content encryption: `A128GCM`, `A192GCM`, `A256GCM`,
    `A128CBC-HS256`, `A192CBC-HS384`, and `A256CBC-HS512`.
- Signed and encrypted JWT creation and verification with claims validation.
- JWK parsing/serialization for `oct`, RSA, EC, and OKP key material.
- Remote JWKS fetching and caching with `RemoteJwks`, including key rotation
  by `kid`.
- Symmetric secret generation and RSA/EC key-pair generation.
- Typed errors, algorithm allowlists, and key metadata checks.
- WebCrypto by default, with a pure-Dart PointyCastle backend.

## Not implemented

Never claim support for or invent APIs for:

- EdDSA/Ed25519 signing
- PEM, DER, PKCS#8, SPKI, or X.509 key import/export
- Detached or unencoded JWS payloads
- JWE compression (`zip`), `RSA1_5`, or `none` algorithms

If the user needs one of these, say so and recommend a reviewed alternative or
keep that part outside `dose`.

## Integration workflow

1. Determine whether the application issues tokens, verifies them, or both.
2. Choose HMAC only when one trust domain can safely share a secret. Otherwise
   use RSA or EC and keep the private key on the issuer.
3. Decide where keys live. Never hard-code production secrets or private keys.
4. Add the dependency and implement signing/verification with an explicit
   algorithm allowlist.
5. Warn about the experimental security status before production use.

## Installation

If published in the user's environment:

```sh
dart pub add dose
# Flutter:
flutter pub add dose
```

Then:

```dart
import 'package:dose/dose.dart';
```

Do not assume a particular Git URL or published version.

## Example

A runnable example is available at
[example/example.dart](../../example/example.dart). It covers signed JWTs,
JWS JSON serialization, and compact JWE encryption/decryption.

```sh
dart run example/example.dart
```

## Quick start: shared-secret JWTs

Use this pattern only when the same trusted service both signs and verifies.

```dart
import 'package:dose/dose.dart';

Future<void> main() async {
  final key = generateSecret(
    256,
    keyId: 'key-1',
    algorithm: 'HS256',
    use: 'sig',
  );

  final token = await JwtClaimsBuilder({'sub': 'user-123'})
      .setIssuer('https://issuer.example')
      .setAudience('my-api')
      .setIssuedAt()
      .setExpirationTime('15 minutes')
      .setHeader('kid', 'key-1')
      .sign(key, algorithm: JwsAlgorithm.hs256);

  final result = await jwtVerify(
    token,
    key: key,
    algorithms: {JwsAlgorithm.hs256},
    issuer: 'https://issuer.example',
    audience: 'my-api',
    typ: 'JWT',
  );

  print(result.payload['sub']); // user-123
}
```

Important details:

- `Jwt.sign`/`jwtSign` do not automatically add `iat` or `exp`; set them
  explicitly when needed.
- Set `algorithms` on every verification call. Never trust the token's `alg`
  as the only algorithm policy.
- Only use `result.payload` after verification and claim validation succeed.
- `Jwt.sign(key: ..., algorithm: ...)` is available for callers that already
  have a complete claims map. `JwtClaimsBuilder` is safer for registered claims.

## Public-key JWTs

Use RSA or EC when the verifier should not possess signing capability.

```dart
final pair = await generateKeyPair(
  JwsAlgorithm.es256,
  keyId: 'ec-key-1',
);

final token = await Jwt.sign(
  {'sub': 'user-123'},
  key: pair.privateKey,
  algorithm: JwsAlgorithm.es256,
  header: {'kid': 'ec-key-1'},
);

final result = await jwtVerify(
  token,
  key: pair.publicKey,
  algorithms: {JwsAlgorithm.es256},
);
```

For RSA:

```dart
final pair = await generateKeyPair(
  JwsAlgorithm.rs256,
  rsaModulusLength: 3072,
  keyId: 'rsa-key-1',
);
```

`dose` rejects RSA keys smaller than 2048 bits. RSA key generation can block
the UI isolate in Flutter; move expensive generation off the UI isolate when
necessary.

`Jwt.sign` sets `typ: JWT` by default and forces `alg` from the `algorithm`
argument. Extra protected header parameters go in `header:`.

Key metadata such as `kid` does **not** automatically appear in the token
header. Set it with `header:` or `JwtClaimsBuilder.setHeader()` when verifiers
need it.

## Encrypted JWTs

Use `Jwt.encrypt`/`jwtEncrypt` and `Jwt.decrypt`/`jwtDecrypt` for compact
encrypted JWTs. Always provide both key-management and content-encryption
allowlists when decrypting.

```dart
final key = generateSecret(256, use: 'enc');

final token = await Jwt.encrypt(
  {'sub': 'user-123'},
  key: key,
  algorithm: JweAlgorithm.dir,
  encryption: JweEncryption.a256gcm,
  header: {'kid': 'shared-1'},
);

final result = await jwtDecrypt(
  token,
  key: key,
  algorithms: {JweAlgorithm.dir},
  encryptions: {JweEncryption.a256gcm},
  issuer: 'https://issuer.example',
  audience: 'my-api',
);
```

For asymmetric encryption, use an RSA recipient key with
`JweAlgorithm.rsaOaep256`, or an EC key with `JweAlgorithm.ecdhEsA256kw`.
Use `JweJsonEncrypt.flattened` or `JweJsonEncrypt.general` for JWE JSON
serialization and `Jwe.decrypt` for either compact or JSON input.

For a nested signed-then-encrypted JWT, use the compact JWS as the JWE
plaintext and mark it with `cty: JWT`:

```dart
final signed = await Jwt.sign(
  {'sub': 'user-123'},
  key: signingKey,
  algorithm: JwsAlgorithm.rs256,
);
final nested = await Jwe.encrypt(
  utf8.encode(signed),
  key: encryptionKey,
  algorithm: JweAlgorithm.rsaOaep256,
  encryption: JweEncryption.a256gcm,
  header: {'cty': 'JWT'},
);
```

## Claims and verification options

`JwtClaimsBuilder` supports:

- `setIssuer(String)`
- `setSubject(String)`
- `setAudience(String)` or `setAudience(List<String>)`
- `setJwtId(String)`
- `setIssuedAt([value])` — defaults to now
- `setNotBefore(value)`
- `setExpirationTime(value)`
- `setHeader(name, value)`

Time setters accept a `DateTime`, a NumericDate number, or a duration string
such as `'30 minutes'` or `'1 day'`. `Jwt.sign` also converts `DateTime` values
in `iat`, `nbf`, and `exp` to epoch seconds.

`jwtVerify` and `Jwt.verify` accept:

- Exactly one of `key` or `keyResolver`.
- `algorithms` — allowed `JwsAlgorithm` values.
- `issuer` / `issuerAnyOf`, `subject`, `audience` / `audienceAnyOf` — expected
  claims. Supplying one makes that claim required.
- `typ` — expected type. `JWT` matches `application/jwt`, case-insensitively.
- `requiredClaims` — additional required claim names.
- `maxTokenAge` — maximum age based on `iat`.
- `clockTolerance` — clock skew for time checks.
- `currentDate` — deterministic time for tests.
- `crit` — application-understood critical headers.
- `backend` — override the crypto backend.

## Selecting keys by `kid`

Resolve keys from a trusted, preloaded key set. Do not trust a key embedded in
an untrusted token header.

```dart
final trustedKeys = <String, DoseKey>{
  'rsa-key-1': Jwk.fromJson(rsaPublicJwk).toKey(),
};

final result = await jwtVerify(
  token,
  algorithms: {JwsAlgorithm.rs256},
  keyResolver: (header, token) async {
    final kid = header['kid'];
    if (kid is! String) {
      throw const JWKInvalid('Missing "kid" header');
    }
    final key = trustedKeys[kid];
    if (key == null) {
      throw const JWKSNoMatchingKey();
    }
    return key;
  },
);
```

For a remote JWKS endpoint, use `RemoteJwks`:

```dart
final jwks = RemoteJwks(
  Uri.parse('https://issuer.example/.well-known/jwks.json'),
);

final result = await jwtVerify(
  token,
  algorithms: {JwsAlgorithm.rs256},
  keyResolver: jwks.resolveKey,
);
```

`RemoteJwks` requires HTTPS by default, caches keys in memory for 10 minutes,
refreshes on an unknown `kid` at most once per 30 seconds, and rejects
symmetric or private keys. Call `jwks.close()` when finished if it created its
own HTTP client. Never use a token header such as `jku` or `x5u` as the JWKS
URL.

`Jwk.fromJson` expects one JWK object, not a `{ "keys": [...] }` JWKS wrapper;
extract the matching key before calling it.

## JWK and key management

```dart
import 'dart:convert';

final publicJwk = Jwk.fromKey(pair.publicKey).toJson();
final encoded = jsonEncode(publicJwk);

// Only when deliberately exporting private material:
final privateJwk = Jwk.fromKey(pair.privateKey).toJson(includePrivate: true);

final imported = Jwk.fromJson(
  Map<String, Object?>.from(jsonDecode(encoded) as Map),
).toKey();
```

Notes:

- `Jwk.fromJson` returns a `Jwk`; call `.toKey()` to obtain the `DoseKey`.
  `.key` is the same key, and `.parameters` is the original JWK map.
- `toJson()` omits private/secret material by default, except symmetric `oct`
  keys cannot be represented publicly.
- `RsaPrivateKey`, `EcPrivateKey`, and `OkpPrivateKey` expose `toPublic()`.
- Metadata (`kid`, `alg`, `use`, `key_ops`, `x5c`) is preserved when available.
  A mismatching `alg`, non-`sig` use, or missing required `key_ops` causes
  rejection.
- OKP key material can be represented, but EdDSA signing is not implemented.
- There is no PEM/DER/PKCS#8/SPKI/X.509 support. Do not pass PEM strings to
  `Jwk.fromJson`.

## Low-level compact JWS

Use this for arbitrary payloads rather than JWT claims.

```dart
import 'dart:convert';

final token = await CompactSign(utf8.encode('hello'))
    .setProtectedHeader({'alg': 'HS256', 'kid': 'key-1'})
    .sign(key);

final verified = await compactVerify(
  token,
  key: key,
  algorithms: {JwsAlgorithm.hs256},
);

print(utf8.decode(verified.payload)); // hello
```

`verifyCompact` is an alias for `compactVerify`. Compact signing requires
`alg` in the protected header.

## JWS JSON serialization

```dart
final jws = await JwsJsonSign.flattened(utf8.encode('hello'))
    .setProtectedHeader({'alg': 'HS256', 'kid': 'key-1'})
    .setUnprotectedHeader({'purpose': 'example'})
    .sign(key);

final verified = await jwsJsonVerify(
  jws,
  key: key,
  algorithms: {JwsAlgorithm.hs256},
);
```

Use `JwsJsonSign.general(payload).addSignature(...)` for multiple signatures.
Unencoded/detached payloads remain unsupported.

## Error handling

All library errors extend `DoseError` and expose a stable `code`.

```dart
try {
  final result = await jwtVerify(
    token,
    key: key,
    algorithms: {JwsAlgorithm.hs256},
  );
  // Use the verified claims.
  print(result.payload['sub']);
} on JWTExpired catch (e) {
  // e.code == 'ERR_JWT_EXPIRED'; e.claim is 'exp' or 'iat'.
} on JWTClaimValidationFailed catch (e) {
  // Signature passed, but e.claim failed for e.reason.
} on JWSSignatureVerificationFailed {
  // Bad signature, tampered token, or wrong key.
} on DoseAlgNotAllowed {
  // Token algorithm is outside the allowlist.
} on JWKSNoMatchingKey {
  // Key resolver found no matching key.
} on DoseError catch (e) {
  // Use e.code and e.message for a fallback.
}
```

Catch `JWTExpired` before `JWTClaimValidationFailed`, because it is a
subclass. Other common codes include `ERR_JWS_INVALID`, `ERR_JWE_INVALID`,
`ERR_JWE_DECRYPTION_FAILED`, `ERR_JWT_INVALID`, `ERR_JWK_INVALID`,
`ERR_JWKS_INVALID`, `ERR_JWKS_NO_MATCHING_KEY`,
`ERR_JWKS_MULTIPLE_MATCHING_KEYS`, `ERR_JWKS_TIMEOUT`, and
`ERR_DOSE_NOT_SUPPORTED`.

Treat `JWEDecryptionFailed` as a single authentication failure: it covers
encrypted-key recovery as well as content-authentication errors. Use
`Jwe.decrypt` for untrusted JWE inputs.

`decodeJwt` and `decodeProtectedHeader` do not verify signatures, decrypt
content, or validate claims. Never use their output for authorization
decisions.

## Backends, deployment, and platform notes

- Default: `WebCryptoBackend` — BoringSSL on native platforms and browser Web
  Crypto on the web.
- Pure Dart: pass `backend: PointyCastleCryptoBackend()` to signing and
  verification calls. This is slower for RSA/EC and should be used only when
  native assets are unavailable or portability requires it.
- Key generation uses PointyCastle.
- WebCrypto operations in browsers require a secure context (HTTPS or
  localhost).
- For native server deployment, use `dart build cli` and deploy the complete
  generated bundle. A plain `dart compile exe` may omit native assets required
  by `webcrypto`:

  ```sh
  dart build cli -t bin/server.dart -o build/server
  ```

  The bundle under `build/server/bundle/` contains both `bin/` and the native
  libraries in `lib/`.

- Exercise RSA/EC on every target platform. Browser and curve support can vary,
  especially for P-521/ES512.

## Security checklist

Before finishing an integration:

- [ ] Every verification/decryption path sets explicit algorithm allowlists;
      JWE decryption sets both `algorithms` and `encryptions`.
- [ ] Expected issuer/audience/subject and time claims are validated where
      appropriate.
- [ ] Tokens have a bounded lifetime; long-lived bearer tokens are avoided.
- [ ] `kid` selects only from trusted keys or a trusted `RemoteJwks` endpoint,
      never token-controlled remote content.
- [ ] HMAC secrets are random, at least the hash size, and never embedded in a
      Flutter/web client.
- [ ] Private keys stay on the issuer or in a platform key store. Verification
      clients receive only public keys where possible.
- [ ] Private JWK export uses `includePrivate: true` only for deliberate secure
      transfer/backup.
- [ ] TLS is used, and tokens/secrets are not written to logs.
- [ ] `decodeJwt`/`decodeProtectedHeader` output is never treated as
      authenticated.
- [ ] The user understands that `dose` is experimental and needs independent
      security review before production use.

## Testing the integration

Include tests for:

- Successful sign/verify.
- Tampered signature or payload.
- Expired `exp` and future `nbf`.
- Wrong issuer, audience, subject, or `typ`.
- Missing required claims.
- Algorithm outside the allowlist.
- Unknown `kid` and wrong key type.
- Deterministic time using `currentDate`.

Example:

```dart
import 'package:dose/dose.dart';
import 'package:test/test.dart';

void main() {
  final key = generateSecret(256, algorithm: 'HS256');
  final now = DateTime.utc(2026, 1, 1);

  test('signs and verifies a token', () async {
    final token = await JwtClaimsBuilder({'sub': 'user'})
        .setIssuedAt(now)
        .setExpirationTime(now.add(const Duration(minutes: 5)))
        .sign(key, algorithm: JwsAlgorithm.hs256);

    final result = await jwtVerify(
      token,
      key: key,
      algorithms: {JwsAlgorithm.hs256},
      currentDate: now.add(const Duration(minutes: 1)),
    );

    expect(result.payload['sub'], 'user');
  });

  test('rejects an expired token', () async {
    final token = await JwtClaimsBuilder({'sub': 'user'})
        .setExpirationTime(now)
        .sign(key, algorithm: JwsAlgorithm.hs256);

    await expectLater(
      jwtVerify(
        token,
        key: key,
        algorithms: {JwsAlgorithm.hs256},
        currentDate: now.add(const Duration(seconds: 1)),
      ),
      throwsA(isA<JWTExpired>()),
    );
  });
}
```

Run `dart analyze` and `dart test`, or `flutter analyze` and `flutter test`.
For performance-sensitive changes, use the reproducible suite in
`benchmark/README.md`; it compares `dose` with the Dart `jose` package and
`dart_jsonwebtoken`. Its warm-key local results are not a guarantee for cold
key imports. JWE has a separate comparison in `benchmark/RESULTS_JWE.md`.
Remote JWKS has a separate microbenchmark in
`benchmark/remote_jwks_benchmark.dart`.

## Migrating from another Dart JWT library

- `dart_jsonwebtoken` `SecretKey(text)` maps to
  `OctetKey(utf8.encode(text))`.
- Replace `JWT(...).sign(...)` with `Jwt.sign(...)` or
  `JwtClaimsBuilder(...).sign(...)`.
- Replace `JWT.verify(...)` with `jwtVerify(...)` and pass `algorithms`.
- Unlike libraries that auto-populate `iat`/`exp`, set these explicitly in
  `dose` unless the desired behavior is to omit them.
- Recheck claim-validation semantics; do not assume defaults match the old
  library.
