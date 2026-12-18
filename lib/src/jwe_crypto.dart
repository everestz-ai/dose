/// Cryptographic backend contracts for JSON Web Encryption.
library;

import 'dart:typed_data';

import 'package:dose/src/errors.dart';
import 'package:dose/src/jwk.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';

/// Result of a JWE key-management operation.
final class JweKeyManagementResult {
  /// Creates a key-management result.
  const new({
    required this.encryptedKey,
    required this.headerParameters,
    this.cek,
  });

  /// Content-encryption key produced by a direct key-agreement mode.
  final Uint8List? cek;

  /// Wrapped or encrypted content-encryption key.
  final Uint8List encryptedKey;

  /// Additional per-recipient header parameters, such as `epk`, `iv`, or `tag`.
  final DoseJson headerParameters;
}

/// Result of JWE content encryption.
final class JweContentCiphertext {
  /// Creates a content-encryption result.
  const new({
    required this.ciphertext,
    required this.iv,
    required this.tag,
  });

  /// Encrypted plaintext.
  final Uint8List ciphertext;

  /// Initialization vector.
  final Uint8List iv;

  /// Authentication tag.
  final Uint8List tag;
}

/// A backend capable of performing JWE cryptographic operations.
abstract interface class JweCryptoBackend {
  /// Human-readable backend name.
  String get name;

  /// JWE key-management algorithms supported by this backend.
  Set<JweAlgorithm> get supportedJweAlgorithms;

  /// JWE content-encryption algorithms supported by this backend.
  Set<JweEncryption> get supportedJweEncryptions;

  /// Returns cryptographically secure random bytes.
  Uint8List randomBytes(int length);

  /// Wraps [cek] for the recipient, or establishes a direct CEK when [cek] is
  /// null.
  Future<JweKeyManagementResult> encryptKey({
    required JweAlgorithm algorithm,
    required JweEncryption encryption,
    required DoseKey key,
    required Uint8List? cek,
    required DoseJson header,
  });

  /// Recovers the content-encryption key for a recipient.
  ///
  /// This is a backend primitive. Use `Jwe.decrypt` for untrusted tokens to
  /// authenticate the content and receive uniform decryption failures.
  Future<Uint8List> decryptKey({
    required JweAlgorithm algorithm,
    required JweEncryption encryption,
    required DoseKey key,
    required Uint8List encryptedKey,
    required DoseJson header,
  });

  /// Encrypts [plaintext] and computes the authentication tag.
  Future<JweContentCiphertext> encryptContent({
    required JweEncryption encryption,
    required Uint8List cek,
    required Uint8List plaintext,
    required Uint8List aad,
    required Uint8List iv,
  });

  /// Authenticates and decrypts [ciphertext].
  Future<Uint8List> decryptContent({
    required JweEncryption encryption,
    required Uint8List cek,
    required Uint8List ciphertext,
    required Uint8List aad,
    required Uint8List iv,
    required Uint8List tag,
  });
}

/// Reads a public EC JWK from an ECDH-ES header.
EcPublicKey ecdhEphemeralKey(Object? value, String expectedCurve) {
  if (value is! Map<Object?, Object?>) {
    throw const JWEInvalid('ECDH-ES requires an "epk" header');
  }
  final json = <String, Object?>{};
  for (final entry in value.entries) {
    final name = entry.key;
    if (name is! String) {
      throw const JWEInvalid('JWK member names must be strings');
    }
    json[name] = entry.value;
  }
  if (json['kty'] != 'EC' || json.containsKey('d')) {
    throw const JWEInvalid('ECDH "epk" must be an EC public key');
  }
  if (json['crv'] != expectedCurve) {
    throw const JWEInvalid('ECDH "epk" curve does not match the key');
  }
  return Jwk.fromJson(json).toKey() as EcPublicKey;
}
