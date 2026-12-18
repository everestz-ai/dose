/// Core types shared by the `dose` library.
library;

/// JSON object used for headers and JWT claims.
typedef DoseJson = Map<String, Object?>;

/// Parsed protected header.
typedef DoseHeader = Map<String, Object?>;

/// Parsed JWT Claims Set.
typedef JwtClaims = Map<String, Object?>;

/// JSON Web Key key types.
enum DoseKeyType {
  /// Octet sequence (symmetric key).
  oct('oct'),

  /// RSA key.
  rsa('RSA'),

  /// Elliptic-curve key.
  ec('EC'),

  /// Octet key pair, used by Ed25519 and X25519.
  okp('OKP');

  new(this.name);

  /// JWK `kty` value.
  final String name;

  /// Resolves a JWK `kty` value.
  static DoseKeyType? fromName(String name) {
    for (final value in values) {
      if (value.name == name) return value;
    }
    return null;
  }
}

/// JWS algorithm families.
enum JwsAlgorithmFamily {
  /// HMAC with SHA-2.
  hmac,

  /// RSASSA-PKCS1-v1_5.
  rsaPkcs1,

  /// RSA-PSS.
  rsaPss,

  /// ECDSA.
  ecdsa,

  /// Edwards-curve signatures.
  eddsa,
}

/// JWS `alg` header values supported by `dose`.
enum JwsAlgorithm {
  /// HMAC using SHA-256.
  hs256('HS256', JwsAlgorithmFamily.hmac, DoseKeyType.oct, 256),

  /// HMAC using SHA-384.
  hs384('HS384', JwsAlgorithmFamily.hmac, DoseKeyType.oct, 384),

  /// HMAC using SHA-512.
  hs512('HS512', JwsAlgorithmFamily.hmac, DoseKeyType.oct, 512),

  /// RSASSA-PKCS1-v1_5 using SHA-256.
  rs256('RS256', JwsAlgorithmFamily.rsaPkcs1, DoseKeyType.rsa, 256),

  /// RSASSA-PKCS1-v1_5 using SHA-384.
  rs384('RS384', JwsAlgorithmFamily.rsaPkcs1, DoseKeyType.rsa, 384),

  /// RSASSA-PKCS1-v1_5 using SHA-512.
  rs512('RS512', JwsAlgorithmFamily.rsaPkcs1, DoseKeyType.rsa, 512),

  /// RSA-PSS using SHA-256.
  ps256(
    'PS256',
    JwsAlgorithmFamily.rsaPss,
    DoseKeyType.rsa,
    256,
    saltLength: 32,
  ),

  /// RSA-PSS using SHA-384.
  ps384(
    'PS384',
    JwsAlgorithmFamily.rsaPss,
    DoseKeyType.rsa,
    384,
    saltLength: 48,
  ),

  /// RSA-PSS using SHA-512.
  ps512(
    'PS512',
    JwsAlgorithmFamily.rsaPss,
    DoseKeyType.rsa,
    512,
    saltLength: 64,
  ),

  /// ECDSA using P-256 and SHA-256.
  es256('ES256', JwsAlgorithmFamily.ecdsa, DoseKeyType.ec, 256, curve: 'P-256'),

  /// ECDSA using P-384 and SHA-384.
  es384('ES384', JwsAlgorithmFamily.ecdsa, DoseKeyType.ec, 384, curve: 'P-384'),

  /// ECDSA using P-521 and SHA-512.
  es512('ES512', JwsAlgorithmFamily.ecdsa, DoseKeyType.ec, 512, curve: 'P-521'),

  /// EdDSA using Ed25519.
  eddsa(
    'EdDSA',
    JwsAlgorithmFamily.eddsa,
    DoseKeyType.okp,
    0,
    curve: 'Ed25519',
  ),

  /// Ed25519 algorithm identifier used by newer specifications.
  ed25519(
    'Ed25519',
    JwsAlgorithmFamily.eddsa,
    DoseKeyType.okp,
    0,
    curve: 'Ed25519',
  );

  new(
    this.name,
    this.family,
    this.keyType,
    this.hashBits, {
    this.curve,
    this.saltLength,
  });

  /// JWS `alg` value.
  final String name;

  /// Algorithm family.
  final JwsAlgorithmFamily family;

  /// Required JWK key type.
  final DoseKeyType keyType;

  /// Hash output size in bits.
  final int hashBits;

  /// Required curve for EC/OKP algorithms.
  final String? curve;

  /// PSS salt length in bytes.
  final int? saltLength;

  /// Resolves a JWS `alg` value.
  static JwsAlgorithm? fromName(String name) {
    for (final value in values) {
      if (value.name == name) return value;
    }
    return null;
  }
}

/// JWE key-management algorithm families.
enum JweKeyManagementFamily {
  /// Direct use of a shared content-encryption key.
  direct,

  /// RSAES-OAEP.
  rsaOaep,

  /// ECDH-ES direct key agreement.
  ecdhEs,

  /// ECDH-ES with AES key wrapping.
  ecdhEsKw,

  /// AES key wrapping.
  aesKw,

  /// AES-GCM key wrapping.
  aesGcmKw,

  /// PBES2 password-based key wrapping.
  pbes2,
}

/// JWE `alg` header values targeted for parity with the reference implementation.
enum JweAlgorithm {
  /// Direct encryption.
  dir('dir', JweKeyManagementFamily.direct, DoseKeyType.oct),

  /// RSAES-OAEP with SHA-1.
  rsaOaep('RSA-OAEP', JweKeyManagementFamily.rsaOaep, DoseKeyType.rsa, 1),

  /// RSAES-OAEP with SHA-256.
  rsaOaep256(
    'RSA-OAEP-256',
    JweKeyManagementFamily.rsaOaep,
    DoseKeyType.rsa,
    256,
  ),

  /// RSAES-OAEP with SHA-384.
  rsaOaep384(
    'RSA-OAEP-384',
    JweKeyManagementFamily.rsaOaep,
    DoseKeyType.rsa,
    384,
  ),

  /// RSAES-OAEP with SHA-512.
  rsaOaep512(
    'RSA-OAEP-512',
    JweKeyManagementFamily.rsaOaep,
    DoseKeyType.rsa,
    512,
  ),

  /// ECDH-ES direct key agreement.
  ecdhEs('ECDH-ES', JweKeyManagementFamily.ecdhEs, DoseKeyType.ec),

  /// ECDH-ES with A128KW.
  ecdhEsA128kw(
    'ECDH-ES+A128KW',
    JweKeyManagementFamily.ecdhEsKw,
    DoseKeyType.ec,
    128,
  ),

  /// ECDH-ES with A192KW.
  ecdhEsA192kw(
    'ECDH-ES+A192KW',
    JweKeyManagementFamily.ecdhEsKw,
    DoseKeyType.ec,
    192,
  ),

  /// ECDH-ES with A256KW.
  ecdhEsA256kw(
    'ECDH-ES+A256KW',
    JweKeyManagementFamily.ecdhEsKw,
    DoseKeyType.ec,
    256,
  ),

  /// AES-128 key wrap.
  a128kw('A128KW', JweKeyManagementFamily.aesKw, DoseKeyType.oct, 128),

  /// AES-192 key wrap.
  a192kw('A192KW', JweKeyManagementFamily.aesKw, DoseKeyType.oct, 192),

  /// AES-256 key wrap.
  a256kw('A256KW', JweKeyManagementFamily.aesKw, DoseKeyType.oct, 256),

  /// AES-128-GCM key wrap.
  a128gcmkw('A128GCMKW', JweKeyManagementFamily.aesGcmKw, DoseKeyType.oct, 128),

  /// AES-192-GCM key wrap.
  a192gcmkw('A192GCMKW', JweKeyManagementFamily.aesGcmKw, DoseKeyType.oct, 192),

  /// AES-256-GCM key wrap.
  a256gcmkw('A256GCMKW', JweKeyManagementFamily.aesGcmKw, DoseKeyType.oct, 256),

  /// PBES2 with HMAC-SHA-256 and A128KW.
  pbes2Hs256A128kw(
    'PBES2-HS256+A128KW',
    JweKeyManagementFamily.pbes2,
    DoseKeyType.oct,
    128,
  ),

  /// PBES2 with HMAC-SHA-384 and A192KW.
  pbes2Hs384A192kw(
    'PBES2-HS384+A192KW',
    JweKeyManagementFamily.pbes2,
    DoseKeyType.oct,
    192,
  ),

  /// PBES2 with HMAC-SHA-512 and A256KW.
  pbes2Hs512A256kw(
    'PBES2-HS512+A256KW',
    JweKeyManagementFamily.pbes2,
    DoseKeyType.oct,
    256,
  );

  new(
    this.name,
    this.family,
    this.keyType, [
    this.keyBits = 0,
  ]);

  /// JWE `alg` value.
  final String name;

  /// Key-management family.
  final JweKeyManagementFamily family;

  /// Expected key type.
  final DoseKeyType keyType;

  /// Key size in bits where applicable.
  final int keyBits;

  /// Resolves a JWE `alg` value.
  static JweAlgorithm? fromName(String name) {
    for (final value in values) {
      if (value.name == name) return value;
    }
    return null;
  }
}

/// JWE content-encryption algorithms.
enum JweEncryption {
  /// AES-128-GCM.
  a128gcm('A128GCM', 128),

  /// AES-192-GCM.
  a192gcm('A192GCM', 192),

  /// AES-256-GCM.
  a256gcm('A256GCM', 256),

  /// AES-128-CBC with HMAC-SHA-256.
  a128cbcHs256('A128CBC-HS256', 256),

  /// AES-192-CBC with HMAC-SHA-384.
  a192cbcHs384('A192CBC-HS384', 384),

  /// AES-256-CBC with HMAC-SHA-512.
  a256cbcHs512('A256CBC-HS512', 512);

  new(this.name, this.cekBits);

  /// JWE `enc` value.
  final String name;

  /// Content-encryption key size in bits.
  final int cekBits;

  /// Resolves a JWE `enc` value.
  static JweEncryption? fromName(String name) {
    for (final value in values) {
      if (value.name == name) return value;
    }
    return null;
  }
}
