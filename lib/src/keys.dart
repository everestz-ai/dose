/// Key types used by `dose`.
library;

import 'dart:typed_data';

import 'package:dose/src/types.dart';

/// Base class for all keys accepted by `dose`.
sealed class DoseKey {
  /// Creates a key with optional JWK metadata.
  new({
    this.keyId,
    this.algorithm,
    this.use,
    Set<String>? keyOps,
    List<String>? certificates,
  }) : keyOps = keyOps == null ? const {} : Set.unmodifiable(keyOps),
       certificates = certificates == null
           ? null
           : List.unmodifiable(certificates);

  /// JWK `kid` parameter.
  final String? keyId;

  /// JWK `alg` parameter.
  final String? algorithm;

  /// JWK `use` parameter, usually `sig` or `enc`.
  final String? use;

  /// JWK `key_ops` parameter.
  final Set<String> keyOps;

  /// JWK `x5c` certificate chain.
  final List<String>? certificates;

  /// JWK key type.
  DoseKeyType get keyType;

  /// Whether this key contains secret/private material.
  bool get isPrivate;
}

/// Symmetric key (`kty: oct`).
final class OctetKey extends DoseKey {
  /// Creates a symmetric key from raw [bytes].
  new(
    List<int> bytes, {
    super.keyId,
    super.algorithm,
    super.use,
    super.keyOps,
    super.certificates,
  }) : _bytes = Uint8List.fromList(bytes);

  final Uint8List _bytes;

  /// Raw secret bytes.
  Uint8List get bytes => Uint8List.fromList(_bytes);

  @override
  DoseKeyType get keyType => DoseKeyType.oct;

  @override
  bool get isPrivate => true;
}

/// RSA public key (`kty: RSA`).
base class RsaPublicKey extends DoseKey {
  /// Creates an RSA public key.
  new(
    this.modulus,
    this.exponent, {
    super.keyId,
    super.algorithm,
    super.use,
    super.keyOps,
    super.certificates,
  });

  /// RSA modulus.
  final BigInt modulus;

  /// RSA public exponent.
  final BigInt exponent;

  /// Modulus size in bits.
  int get modulusBits => modulus.bitLength;

  @override
  DoseKeyType get keyType => DoseKeyType.rsa;

  @override
  bool get isPrivate => false;
}

/// RSA private key.
final class RsaPrivateKey extends RsaPublicKey {
  /// Creates an RSA private key.
  new(
    super.modulus,
    super.exponent,
    this.privateExponent, {
    this.primeP,
    this.primeQ,
    this.exponentP,
    this.exponentQ,
    this.coefficient,
    super.keyId,
    super.algorithm,
    super.use,
    super.keyOps,
    super.certificates,
  });

  /// RSA private exponent.
  final BigInt privateExponent;

  /// First prime factor.
  final BigInt? primeP;

  /// Second prime factor.
  final BigInt? primeQ;

  /// `d mod (p - 1)`.
  final BigInt? exponentP;

  /// `d mod (q - 1)`.
  final BigInt? exponentQ;

  /// `q^-1 mod p`.
  final BigInt? coefficient;

  @override
  bool get isPrivate => true;

  /// Returns the corresponding public key.
  RsaPublicKey toPublic() => RsaPublicKey(
    modulus,
    exponent,
    keyId: keyId,
    algorithm: algorithm,
    use: use,
    keyOps: keyOps,
    certificates: certificates,
  );
}

/// Elliptic-curve public key (`kty: EC`).
base class EcPublicKey extends DoseKey {
  /// Creates an EC public key.
  new(
    this.curve,
    this.x,
    this.y, {
    super.keyId,
    super.algorithm,
    super.use,
    super.keyOps,
    super.certificates,
  });

  /// JWK curve name, such as `P-256`.
  final String curve;

  /// Public point x coordinate.
  final BigInt x;

  /// Public point y coordinate.
  final BigInt y;

  @override
  DoseKeyType get keyType => DoseKeyType.ec;

  @override
  bool get isPrivate => false;
}

/// Elliptic-curve private key.
final class EcPrivateKey extends EcPublicKey {
  /// Creates an EC private key.
  new(
    super.curve,
    super.x,
    super.y,
    this.privateExponent, {
    super.keyId,
    super.algorithm,
    super.use,
    super.keyOps,
    super.certificates,
  });

  /// EC private scalar.
  final BigInt privateExponent;

  @override
  bool get isPrivate => true;

  /// Returns the corresponding public key.
  EcPublicKey toPublic() => EcPublicKey(
    curve,
    x,
    y,
    keyId: keyId,
    algorithm: algorithm,
    use: use,
    keyOps: keyOps,
    certificates: certificates,
  );
}

/// Octet key pair public key (`kty: OKP`).
base class OkpPublicKey extends DoseKey {
  /// Creates an OKP public key.
  new(
    this.curve,
    List<int> publicBytes, {
    super.keyId,
    super.algorithm,
    super.use,
    super.keyOps,
    super.certificates,
  }) : _publicBytes = Uint8List.fromList(publicBytes);

  /// JWK curve name, such as `Ed25519` or `X25519`.
  final String curve;

  final Uint8List _publicBytes;

  /// Raw public key bytes.
  Uint8List get publicBytes => Uint8List.fromList(_publicBytes);

  @override
  DoseKeyType get keyType => DoseKeyType.okp;

  @override
  bool get isPrivate => false;
}

/// Octet key pair private key.
final class OkpPrivateKey extends OkpPublicKey {
  /// Creates an OKP private key.
  new(
    super.curve,
    super.publicBytes,
    List<int> privateBytes, {
    super.keyId,
    super.algorithm,
    super.use,
    super.keyOps,
    super.certificates,
  }) : _privateBytes = Uint8List.fromList(privateBytes);

  final Uint8List _privateBytes;

  /// Raw private key or seed bytes.
  Uint8List get privateBytes => Uint8List.fromList(_privateBytes);

  @override
  bool get isPrivate => true;

  /// Returns the corresponding public key.
  OkpPublicKey toPublic() => OkpPublicKey(
    curve,
    publicBytes,
    keyId: keyId,
    algorithm: algorithm,
    use: use,
    keyOps: keyOps,
    certificates: certificates,
  );
}

/// Resolves a key for a JWS/JWE operation.
///
/// For compact serializations, [protectedHeader] contains the protected
/// header. For JWS/JWE JSON serializations, it contains the union of the
/// protected, shared unprotected, and per-recipient headers. Unprotected
/// headers are not authenticated until the operation completes, so callers
/// should only use them as hints for selecting a trusted key.
typedef DoseKeyResolver = Future<DoseKey> Function(
  DoseHeader protectedHeader,
  String token,
);

/// An asymmetric key pair produced by `generateKeyPair`.
final class DoseKeyPair {
  /// Creates a key pair.
  const new({
    required this.privateKey,
    required this.publicKey,
  });

  /// Private key.
  final DoseKey privateKey;

  /// Public key.
  final DoseKey publicKey;
}
