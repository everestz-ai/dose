/// Cryptographic backend abstractions and the portable PointyCastle backend.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:dose/src/base64url.dart';
import 'package:dose/src/binary.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/jwe_crypto.dart';
import 'package:dose/src/jwe_crypto_helpers.dart';
import 'package:dose/src/jwk.dart';
import 'package:dose/src/key_generation.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';
import 'package:pointycastle/export.dart';

/// A backend capable of performing cryptographic operations.
abstract interface class CryptoBackend {
  /// Human-readable backend name.
  String get name;

  /// JWS algorithms supported by this backend.
  Set<JwsAlgorithm> get supportedJwsAlgorithms;

  /// Signs [data] with [key].
  Future<Uint8List> sign(
    JwsAlgorithm algorithm,
    DoseKey key,
    List<int> data,
  );

  /// Verifies [signature] over [data].
  Future<bool> verify(
    JwsAlgorithm algorithm,
    DoseKey key,
    List<int> data,
    List<int> signature,
  );

  /// Returns cryptographically secure random bytes.
  Uint8List randomBytes(int length);
}

/// Portable crypto backend based on `package:pointycastle` and
/// `package:crypto`.
final class PointyCastleCryptoBackend
    implements CryptoBackend, JweCryptoBackend {
  /// Creates the backend.
  new();

  static const Set<JwsAlgorithm> _supported = {
    JwsAlgorithm.hs256,
    JwsAlgorithm.hs384,
    JwsAlgorithm.hs512,
    JwsAlgorithm.rs256,
    JwsAlgorithm.rs384,
    JwsAlgorithm.rs512,
    JwsAlgorithm.ps256,
    JwsAlgorithm.ps384,
    JwsAlgorithm.ps512,
    JwsAlgorithm.es256,
    JwsAlgorithm.es384,
    JwsAlgorithm.es512,
  };

  @override
  String get name => 'PointyCastle';

  @override
  Set<JwsAlgorithm> get supportedJwsAlgorithms => _supported;

  @override
  Future<Uint8List> sign(
    JwsAlgorithm algorithm,
    DoseKey key,
    List<int> data,
  ) async {
    final input = Uint8List.fromList(data);
    return switch (algorithm.family) {
      JwsAlgorithmFamily.hmac => _hmac(algorithm, _requireOctetKey(key), input),
      JwsAlgorithmFamily.rsaPkcs1 => _rsaSign(
        algorithm,
        _requireRsaPrivate(key),
        input,
      ),
      JwsAlgorithmFamily.rsaPss => _rsaPssSign(
        algorithm,
        _requireRsaPrivate(key),
        input,
      ),
      JwsAlgorithmFamily.ecdsa => _ecdsaSign(
        algorithm,
        _requireEcPrivate(key),
        input,
      ),
      JwsAlgorithmFamily.eddsa => throw const DoseNotSupported(
        'EdDSA is not available in the PointyCastle backend',
      ),
    };
  }

  @override
  Future<bool> verify(
    JwsAlgorithm algorithm,
    DoseKey key,
    List<int> data,
    List<int> signature,
  ) async {
    final input = Uint8List.fromList(data);
    final signatureBytes = Uint8List.fromList(signature);

    try {
      return switch (algorithm.family) {
        JwsAlgorithmFamily.hmac => constantTimeEquals(
          _hmac(algorithm, _requireOctetKey(key), input),
          signatureBytes,
        ),
        JwsAlgorithmFamily.rsaPkcs1 => _rsaVerify(
          algorithm,
          _requireRsaPublic(key),
          input,
          signatureBytes,
        ),
        JwsAlgorithmFamily.rsaPss => _rsaPssVerify(
          algorithm,
          _requireRsaPublic(key),
          input,
          signatureBytes,
        ),
        JwsAlgorithmFamily.ecdsa => _ecdsaVerify(
          algorithm,
          _requireEcPublic(key),
          input,
          signatureBytes,
        ),
        JwsAlgorithmFamily.eddsa => throw const DoseNotSupported(
          'EdDSA is not available in the PointyCastle backend',
        ),
      };
    } on DoseError {
      rethrow;
    } on Object {
      return false;
    }
  }

  @override
  Uint8List randomBytes(int length) {
    final random = Random.secure();
    return Uint8List.fromList(
      List<int>.generate(length, (_) => random.nextInt(256)),
    );
  }

  Uint8List _hmac(
    JwsAlgorithm algorithm,
    OctetKey key,
    Uint8List data,
  ) {
    final hash = switch (algorithm.hashBits) {
      256 => crypto.sha256,
      384 => crypto.sha384,
      512 => crypto.sha512,
      _ => throw const DoseNotSupported('Unsupported HMAC hash'),
    };
    final mac = crypto.Hmac(hash, key.bytes).convert(data).bytes;
    return Uint8List.fromList(mac);
  }

  Uint8List _rsaSign(
    JwsAlgorithm algorithm,
    RsaPrivateKey key,
    Uint8List data,
  ) {
    final private = RSAPrivateKey(
      key.modulus,
      key.privateExponent,
      key.primeP,
      key.primeQ,
    );
    final signer =
        RSASigner(_digest(algorithm.hashBits), _digestIdentifier(algorithm))
          ..init(
            true,
            PrivateKeyParameter<RSAPrivateKey>(private),
          );
    return Uint8List.fromList(signer.generateSignature(data).bytes);
  }

  bool _rsaVerify(
    JwsAlgorithm algorithm,
    RsaPublicKey key,
    Uint8List data,
    Uint8List signature,
  ) {
    final signer =
        RSASigner(
          _digest(algorithm.hashBits),
          _digestIdentifier(algorithm),
        )..init(
          false,
          PublicKeyParameter<RSAPublicKey>(
            RSAPublicKey(key.modulus, key.exponent),
          ),
        );
    return signer.verifySignature(data, RSASignature(signature));
  }

  Uint8List _rsaPssSign(
    JwsAlgorithm algorithm,
    RsaPrivateKey key,
    Uint8List data,
  ) {
    final signer = _pssSigner(algorithm);
    final random = FortunaRandom()..seed(KeyParameter(randomBytes(32)));
    final saltLength = algorithm.saltLength!;
    signer.init(
      true,
      ParametersWithSaltConfiguration(
        PrivateKeyParameter<RSAPrivateKey>(
          RSAPrivateKey(
            key.modulus,
            key.privateExponent,
            key.primeP,
            key.primeQ,
          ),
        ),
        random,
        saltLength,
      ),
    );
    return Uint8List.fromList(signer.generateSignature(data).bytes);
  }

  bool _rsaPssVerify(
    JwsAlgorithm algorithm,
    RsaPublicKey key,
    Uint8List data,
    Uint8List signature,
  ) {
    final signer = _pssSigner(algorithm);
    final random = FortunaRandom()..seed(KeyParameter(randomBytes(32)));
    signer.init(
      false,
      ParametersWithSaltConfiguration(
        PublicKeyParameter<RSAPublicKey>(
          RSAPublicKey(key.modulus, key.exponent),
        ),
        random,
        algorithm.saltLength!,
      ),
    );
    return signer.verifySignature(data, PSSSignature(signature));
  }

  PSSSigner _pssSigner(JwsAlgorithm algorithm) {
    final digest = _digest(algorithm.hashBits);
    return PSSSigner(RSAEngine(), digest, _digest(algorithm.hashBits));
  }

  Uint8List _ecdsaSign(
    JwsAlgorithm algorithm,
    EcPrivateKey key,
    Uint8List data,
  ) {
    _checkEcCurve(algorithm, key);
    if (key.privateExponent <= BigInt.zero) {
      throw const JWKInvalid('EC private key scalar must be positive');
    }

    final parameters = ECDomainParameters(pointyCastleCurveName(key.curve));
    final digest = _digest(algorithm.hashBits);
    final signer = ECDSASigner(digest, HMac(digest, _hmacBlockSize(algorithm)))
      ..init(
        true,
        PrivateKeyParameter(ECPrivateKey(key.privateExponent, parameters)),
      );
    final signature = (signer.generateSignature(data) as ECSignature).normalize(
      parameters,
    );
    final coordinateLength = curveCoordinateSize(key.curve);
    return concatBytes([
      bigIntToFixedLength(signature.r, coordinateLength),
      bigIntToFixedLength(signature.s, coordinateLength),
    ]);
  }

  bool _ecdsaVerify(
    JwsAlgorithm algorithm,
    EcPublicKey key,
    Uint8List data,
    Uint8List signature,
  ) {
    _checkEcCurve(algorithm, key);
    final coordinateLength = curveCoordinateSize(key.curve);
    if (signature.length != coordinateLength * 2) return false;

    final parameters = ECDomainParameters(pointyCastleCurveName(key.curve));
    final point = parameters.curve.createPoint(key.x, key.y);
    final public = ECPublicKey(point, parameters);
    final signer = ECDSASigner(_digest(algorithm.hashBits))
      ..init(false, PublicKeyParameter(public));
    final r = bigIntFromBytes(signature.sublist(0, coordinateLength));
    final s = bigIntFromBytes(signature.sublist(coordinateLength));
    return signer.verifySignature(data, ECSignature(r, s));
  }

  Digest _digest(int bits) => switch (bits) {
    256 => SHA256Digest(),
    384 => SHA384Digest(),
    512 => SHA512Digest(),
    _ => throw const DoseNotSupported('Unsupported digest'),
  };

  String _digestIdentifier(JwsAlgorithm algorithm) =>
      switch (algorithm.hashBits) {
        256 => '0609608648016503040201',
        384 => '0609608648016503040202',
        512 => '0609608648016503040203',
        _ => throw const DoseNotSupported('Unsupported RSA digest'),
      };

  int _hmacBlockSize(JwsAlgorithm algorithm) =>
      algorithm.hashBits == 256 ? 64 : 128;

  OctetKey _requireOctetKey(DoseKey key) {
    if (key is! OctetKey) {
      throw const JWKInvalid('Algorithm requires an octet sequence key');
    }
    return key;
  }

  RsaPrivateKey _requireRsaPrivate(DoseKey key) {
    if (key is! RsaPrivateKey) {
      throw const JWKInvalid('Signing requires an RSA private key');
    }
    if (key.primeP == null || key.primeQ == null) {
      throw const JWKInvalid('RSA private key is missing its prime factors');
    }
    if (key.modulusBits < 2048) {
      throw const JWKInvalid('RSA keys must be at least 2048 bits');
    }
    return key;
  }

  RsaPublicKey _requireRsaPublic(DoseKey key) {
    if (key is! RsaPublicKey) {
      throw const JWKInvalid('Algorithm requires an RSA key');
    }
    if (key.modulusBits < 2048) {
      throw const JWKInvalid('RSA keys must be at least 2048 bits');
    }
    return key;
  }

  EcPrivateKey _requireEcPrivate(DoseKey key) {
    if (key is! EcPrivateKey) {
      throw const JWKInvalid('Signing requires an EC private key');
    }
    return key;
  }

  EcPublicKey _requireEcPublic(DoseKey key) {
    if (key is! EcPublicKey) {
      throw const JWKInvalid('Algorithm requires an EC key');
    }
    return key;
  }

  void _checkEcCurve(JwsAlgorithm algorithm, EcPublicKey key) {
    if (key.curve != algorithm.curve) {
      throw JWKInvalid(
        '${algorithm.name} requires ${algorithm.curve}, got ${key.curve}',
      );
    }
  }

  @override
  Set<JweAlgorithm> get supportedJweAlgorithms => JweAlgorithm.values.toSet();

  @override
  Set<JweEncryption> get supportedJweEncryptions =>
      JweEncryption.values.toSet();

  @override
  Future<JweKeyManagementResult> encryptKey({
    required JweAlgorithm algorithm,
    required JweEncryption encryption,
    required DoseKey key,
    required Uint8List? cek,
    required DoseJson header,
  }) async {
    switch (algorithm.family) {
      case JweKeyManagementFamily.direct:
        final secret = _jweOctet(key);
        if (secret.bytes.length * 8 != encryption.cekBits) {
          throw JWKInvalid(
            '${algorithm.name} with ${encryption.name} requires a '
            '${encryption.cekBits}-bit key',
          );
        }
        return JweKeyManagementResult(
          cek: secret.bytes,
          encryptedKey: Uint8List(0),
          headerParameters: const {},
        );
      case JweKeyManagementFamily.rsaOaep:
        final publicKey = _jweRsaPublic(key);
        return JweKeyManagementResult(
          encryptedKey: _rsaOaepEncrypt(
            algorithm,
            publicKey,
            _requiredJweCek(cek),
          ),
          headerParameters: const {},
        );
      case JweKeyManagementFamily.ecdhEs:
        return await _ecdhEncrypt(
          algorithm,
          encryption,
          key,
          null,
          header,
          direct: true,
        );
      case JweKeyManagementFamily.ecdhEsKw:
        return await _ecdhEncrypt(
          algorithm,
          encryption,
          key,
          _requiredJweCek(cek),
          header,
          direct: false,
        );
      case JweKeyManagementFamily.aesKw:
        final kek = _jweOctet(key).bytes;
        _checkJweKeyBits(kek, algorithm.keyBits, algorithm.name);
        return JweKeyManagementResult(
          encryptedKey: aesKeyWrap(kek, _requiredJweCek(cek)),
          headerParameters: const {},
        );
      case JweKeyManagementFamily.aesGcmKw:
        final kek = _jweOctet(key).bytes;
        _checkJweKeyBits(kek, algorithm.keyBits, algorithm.name);
        final iv = _optionalHeaderBytes(header, 'iv') ?? randomBytes(12);
        if (iv.length != 12) {
          throw const JWEInvalid('AES-GCM key wrap IV must be 96 bits');
        }
        final encrypted = aesGcmEncrypt(
          key: kek,
          iv: iv,
          plaintext: _requiredJweCek(cek),
          aad: Uint8List(0),
        );
        return JweKeyManagementResult(
          encryptedKey: encrypted.ciphertext,
          headerParameters: {
            'iv': encodeBase64Url(iv),
            'tag': encodeBase64Url(encrypted.tag),
          },
        );
      case JweKeyManagementFamily.pbes2:
        final password = _jweOctet(key).bytes;
        final p2s = _optionalHeaderBytes(header, 'p2s') ?? randomBytes(16);
        if (p2s.length < 8) {
          throw const JWEInvalid('PBES2 salt must be at least 8 octets');
        }
        final p2c = _optionalPositiveInt(header, 'p2c') ?? 10000;
        final kek = _pbes2Key(algorithm, password, p2s, p2c);
        return JweKeyManagementResult(
          encryptedKey: aesKeyWrap(kek, _requiredJweCek(cek)),
          headerParameters: {
            'p2s': encodeBase64Url(p2s),
            'p2c': p2c,
          },
        );
    }
  }

  @override
  Future<Uint8List> decryptKey({
    required JweAlgorithm algorithm,
    required JweEncryption encryption,
    required DoseKey key,
    required Uint8List encryptedKey,
    required DoseJson header,
  }) async {
    switch (algorithm.family) {
      case JweKeyManagementFamily.direct:
        if (encryptedKey.isNotEmpty) {
          throw const JWEInvalid(
            'Direct JWE must not contain an encrypted key',
          );
        }
        final secret = _jweOctet(key);
        if (secret.bytes.length * 8 != encryption.cekBits) {
          throw JWKInvalid(
            '${algorithm.name} with ${encryption.name} requires a '
            '${encryption.cekBits}-bit key',
          );
        }
        return secret.bytes;
      case JweKeyManagementFamily.rsaOaep:
        if (encryptedKey.isEmpty) {
          throw const JWEInvalid('RSA-OAEP encrypted key is missing');
        }
        try {
          return _rsaOaepDecrypt(
            algorithm,
            _jweRsaPrivate(key),
            encryptedKey,
          );
        } on DoseError {
          rethrow;
        } on Object {
          throw const JWEDecryptionFailed();
        }
      case JweKeyManagementFamily.ecdhEs:
        return await _ecdhDecrypt(
          algorithm,
          encryption,
          key,
          encryptedKey,
          header,
          direct: true,
        );
      case JweKeyManagementFamily.ecdhEsKw:
        return await _ecdhDecrypt(
          algorithm,
          encryption,
          key,
          encryptedKey,
          header,
          direct: false,
        );
      case JweKeyManagementFamily.aesKw:
        final kek = _jweOctet(key).bytes;
        _checkJweKeyBits(kek, algorithm.keyBits, algorithm.name);
        return aesKeyUnwrap(kek, encryptedKey);
      case JweKeyManagementFamily.aesGcmKw:
        final kek = _jweOctet(key).bytes;
        _checkJweKeyBits(kek, algorithm.keyBits, algorithm.name);
        final iv = _requiredHeaderBytes(header, 'iv');
        final tag = _requiredHeaderBytes(header, 'tag');
        if (iv.length != 12 || tag.length != 16) {
          throw const JWEInvalid('Invalid AES-GCM key wrap parameters');
        }
        return aesGcmDecrypt(
          key: kek,
          iv: iv,
          ciphertext: encryptedKey,
          tag: tag,
          aad: Uint8List(0),
        );
      case JweKeyManagementFamily.pbes2:
        final password = _jweOctet(key).bytes;
        final p2s = _requiredHeaderBytes(header, 'p2s');
        final p2c = _requiredPositiveInt(header, 'p2c');
        if (p2s.length < 8) {
          throw const JWEInvalid('PBES2 salt must be at least 8 octets');
        }
        final kek = _pbes2Key(algorithm, password, p2s, p2c);
        return aesKeyUnwrap(kek, encryptedKey);
    }
  }

  @override
  Future<JweContentCiphertext> encryptContent({
    required JweEncryption encryption,
    required Uint8List cek,
    required Uint8List plaintext,
    required Uint8List aad,
    required Uint8List iv,
  }) async {
    _checkContentCek(encryption, cek);
    switch (encryption) {
      case JweEncryption.a128gcm:
      case JweEncryption.a192gcm:
      case JweEncryption.a256gcm:
        if (iv.length != 12) {
          throw const JWEInvalid('AES-GCM IV must be 96 bits');
        }
        final result = aesGcmEncrypt(
          key: cek,
          iv: iv,
          plaintext: plaintext,
          aad: aad,
        );
        return JweContentCiphertext(
          ciphertext: result.ciphertext,
          iv: iv,
          tag: result.tag,
        );
      case JweEncryption.a128cbcHs256:
      case JweEncryption.a192cbcHs384:
      case JweEncryption.a256cbcHs512:
        return _encryptCbcHmac(encryption, cek, plaintext, aad, iv);
    }
  }

  @override
  Future<Uint8List> decryptContent({
    required JweEncryption encryption,
    required Uint8List cek,
    required Uint8List ciphertext,
    required Uint8List aad,
    required Uint8List iv,
    required Uint8List tag,
  }) async {
    _checkContentCek(encryption, cek);
    switch (encryption) {
      case JweEncryption.a128gcm:
      case JweEncryption.a192gcm:
      case JweEncryption.a256gcm:
        if (iv.length != 12) {
          throw const JWEInvalid('AES-GCM IV must be 96 bits');
        }
        return aesGcmDecrypt(
          key: cek,
          iv: iv,
          ciphertext: ciphertext,
          tag: tag,
          aad: aad,
        );
      case JweEncryption.a128cbcHs256:
      case JweEncryption.a192cbcHs384:
      case JweEncryption.a256cbcHs512:
        return _decryptCbcHmac(encryption, cek, ciphertext, aad, iv, tag);
    }
  }

  Future<JweKeyManagementResult> _ecdhEncrypt(
    JweAlgorithm algorithm,
    JweEncryption encryption,
    DoseKey key,
    Uint8List? cek,
    DoseJson header, {
    required bool direct,
  }) async {
    final recipient = _jweEcPublic(key);
    final ephemeral = await generateKeyPair(
      _jwsAlgorithmForCurve(recipient.curve),
    );
    final ephemeralPrivate = ephemeral.privateKey as EcPrivateKey;
    final sharedSecret = _ecdhSecret(ephemeralPrivate, recipient);
    final keyBits = direct ? encryption.cekBits : algorithm.keyBits;
    final derived = concatKdf(
      sharedSecret: sharedSecret,
      otherInfo: ecdhOtherInfo(
        algorithm: direct ? encryption.name : algorithm.name,
        apu: _optionalHeaderBytes(header, 'apu') ?? Uint8List(0),
        apv: _optionalHeaderBytes(header, 'apv') ?? Uint8List(0),
        keyBits: keyBits,
      ),
      keyBits: keyBits,
    );
    final epk = Jwk.fromKey(ephemeral.publicKey).toJson();
    if (direct) {
      return JweKeyManagementResult(
        cek: derived,
        encryptedKey: Uint8List(0),
        headerParameters: {'epk': epk},
      );
    }
    return JweKeyManagementResult(
      encryptedKey: aesKeyWrap(derived, _requiredJweCek(cek)),
      headerParameters: {'epk': epk},
    );
  }

  Future<Uint8List> _ecdhDecrypt(
    JweAlgorithm algorithm,
    JweEncryption encryption,
    DoseKey key,
    Uint8List encryptedKey,
    DoseJson header, {
    required bool direct,
  }) async {
    final privateKey = _jweEcPrivate(key);
    final ephemeral = _ecdhEphemeralKey(header['epk'], privateKey.curve);
    final sharedSecret = _ecdhSecret(privateKey, ephemeral);
    final keyBits = direct ? encryption.cekBits : algorithm.keyBits;
    final derived = concatKdf(
      sharedSecret: sharedSecret,
      otherInfo: ecdhOtherInfo(
        algorithm: direct ? encryption.name : algorithm.name,
        apu: _optionalHeaderBytes(header, 'apu') ?? Uint8List(0),
        apv: _optionalHeaderBytes(header, 'apv') ?? Uint8List(0),
        keyBits: keyBits,
      ),
      keyBits: keyBits,
    );
    if (direct) {
      if (encryptedKey.isNotEmpty) {
        throw const JWEInvalid('Direct ECDH must not contain an encrypted key');
      }
      return derived;
    }
    return aesKeyUnwrap(derived, encryptedKey);
  }

  Uint8List _ecdhSecret(EcPrivateKey privateKey, EcPublicKey publicKey) {
    if (privateKey.curve != publicKey.curve) {
      throw const JWKInvalid('ECDH keys must use the same curve');
    }
    final parameters = ECDomainParameters(
      pointyCastleCurveName(privateKey.curve),
    );
    final private = ECPrivateKey(privateKey.privateExponent, parameters);
    final public = ECPublicKey(
      parameters.curve.createPoint(publicKey.x, publicKey.y),
      parameters,
    );
    final agreement = ECDHBasicAgreement()..init(private);
    return fixedLengthSecret(
      agreement.calculateAgreement(public),
      curveCoordinateSize(privateKey.curve),
    );
  }

  EcPublicKey _ecdhEphemeralKey(Object? value, String expectedCurve) {
    if (value is! Map) {
      throw const JWEInvalid('ECDH-ES requires an "epk" header');
    }
    final json = <String, Object?>{};
    for (final entry in value.entries) {
      if (entry.key is! String) {
        throw const JWEInvalid('JWK member names must be strings');
      }
      json[entry.key as String] = entry.value;
    }
    final jwk = Jwk.fromJson(json);
    final key = jwk.toKey();
    if (key is! EcPublicKey || key.isPrivate) {
      throw const JWEInvalid('ECDH "epk" must be an EC public key');
    }
    if (key.curve != expectedCurve) {
      throw const JWKInvalid('ECDH "epk" curve does not match the key');
    }
    return key;
  }

  Uint8List _pbes2Key(
    JweAlgorithm algorithm,
    Uint8List password,
    Uint8List p2s,
    int p2c,
  ) {
    final hashBits = switch (algorithm) {
      JweAlgorithm.pbes2Hs256A128kw => 256,
      JweAlgorithm.pbes2Hs384A192kw => 384,
      JweAlgorithm.pbes2Hs512A256kw => 512,
      _ => throw const DoseNotSupported('Unsupported PBES2 algorithm'),
    };
    return pbkdf2(
      password: password,
      salt: concatBytes([
        Uint8List.fromList(algorithm.name.codeUnits),
        Uint8List.fromList([0]),
        p2s,
      ]),
      iterations: p2c,
      keyBits: algorithm.keyBits,
      hashBits: hashBits,
    );
  }

  Uint8List _rsaOaepEncrypt(
    JweAlgorithm algorithm,
    RsaPublicKey key,
    Uint8List plaintext,
  ) {
    final cipher = _oaepCipher(algorithm)
      ..init(
        true,
        PublicKeyParameter<RSAPublicKey>(
          RSAPublicKey(key.modulus, key.exponent),
        ),
      );
    return Uint8List.fromList(cipher.process(plaintext));
  }

  Uint8List _rsaOaepDecrypt(
    JweAlgorithm algorithm,
    RsaPrivateKey key,
    Uint8List ciphertext,
  ) {
    if (key.primeP == null || key.primeQ == null) {
      return rsaOaepDecrypt(
        hashBits: _oaepHashBits(algorithm),
        modulus: key.modulus,
        privateExponent: key.privateExponent,
        ciphertext: ciphertext,
      );
    }
    final cipher = _oaepCipher(algorithm)
      ..init(
        false,
        PrivateKeyParameter<RSAPrivateKey>(
          RSAPrivateKey(
            key.modulus,
            key.privateExponent,
            key.primeP,
            key.primeQ,
          ),
        ),
      );
    return Uint8List.fromList(cipher.process(ciphertext));
  }

  int _oaepHashBits(JweAlgorithm algorithm) => switch (algorithm) {
    JweAlgorithm.rsaOaep => 160,
    JweAlgorithm.rsaOaep256 => 256,
    JweAlgorithm.rsaOaep384 => 384,
    JweAlgorithm.rsaOaep512 => 512,
    _ => throw const DoseNotSupported('Unsupported RSA-OAEP algorithm'),
  };

  OAEPEncoding _oaepCipher(JweAlgorithm algorithm) {
    final engine = RSAEngine();
    return switch (algorithm) {
      JweAlgorithm.rsaOaep => OAEPEncoding.withSHA1(engine),
      JweAlgorithm.rsaOaep256 => OAEPEncoding.withSHA256(engine),
      JweAlgorithm.rsaOaep384 => OAEPEncoding.withCustomDigest(
        SHA384Digest.new,
        engine,
      ),
      JweAlgorithm.rsaOaep512 => OAEPEncoding.withSHA512(engine),
      _ => throw const DoseNotSupported('Unsupported RSA-OAEP algorithm'),
    };
  }

  JweContentCiphertext _encryptCbcHmac(
    JweEncryption encryption,
    Uint8List cek,
    Uint8List plaintext,
    Uint8List aad,
    Uint8List iv,
  ) {
    if (iv.length != 16) {
      throw const JWEInvalid('AES-CBC IV must be 128 bits');
    }
    final macKey = Uint8List.sublistView(cek, 0, cek.length ~/ 2);
    final encKey = Uint8List.sublistView(cek, cek.length ~/ 2);
    final ciphertext = aesCbcEncrypt(key: encKey, iv: iv, plaintext: plaintext);
    final tag = _cbcHmacTag(encryption, macKey, aad, iv, ciphertext);
    return JweContentCiphertext(ciphertext: ciphertext, iv: iv, tag: tag);
  }

  Uint8List _decryptCbcHmac(
    JweEncryption encryption,
    Uint8List cek,
    Uint8List ciphertext,
    Uint8List aad,
    Uint8List iv,
    Uint8List tag,
  ) {
    if (iv.length != 16 || ciphertext.isEmpty || ciphertext.length % 16 != 0) {
      throw const JWEInvalid('Invalid AES-CBC-HMAC ciphertext');
    }
    final macKey = Uint8List.sublistView(cek, 0, cek.length ~/ 2);
    final encKey = Uint8List.sublistView(cek, cek.length ~/ 2);
    final expected = _cbcHmacTag(encryption, macKey, aad, iv, ciphertext);
    if (!constantTimeEquals(tag, expected)) {
      throw const JWEDecryptionFailed();
    }
    return aesCbcDecrypt(key: encKey, iv: iv, ciphertext: ciphertext);
  }

  Uint8List _cbcHmacTag(
    JweEncryption encryption,
    Uint8List macKey,
    Uint8List aad,
    Uint8List iv,
    Uint8List ciphertext,
  ) {
    final al = Uint8List(8);
    final aadBits = aad.length * 8;
    for (var i = 7, value = aadBits; i >= 0; i--, value >>= 8) {
      al[i] = value & 0xff;
    }
    final macInput = concatBytes([aad, iv, ciphertext, al]);
    final hashBits = switch (encryption) {
      JweEncryption.a128cbcHs256 => 256,
      JweEncryption.a192cbcHs384 => 384,
      JweEncryption.a256cbcHs512 => 512,
      _ => throw const DoseNotSupported('Unsupported CBC-HMAC algorithm'),
    };
    final mac = hmacSha(macKey, macInput, hashBits);
    return Uint8List.sublistView(mac, 0, mac.length ~/ 2);
  }

  OctetKey _jweOctet(DoseKey key) {
    if (key is! OctetKey) {
      throw const JWKInvalid('JWE algorithm requires an octet key');
    }
    return key;
  }

  RsaPublicKey _jweRsaPublic(DoseKey key) {
    if (key is! RsaPublicKey) {
      throw const JWKInvalid('JWE algorithm requires an RSA public key');
    }
    if (key.modulusBits < 2048) {
      throw const JWKInvalid('RSA keys must be at least 2048 bits');
    }
    return key;
  }

  RsaPrivateKey _jweRsaPrivate(DoseKey key) {
    if (key is! RsaPrivateKey) {
      throw const JWKInvalid('JWE decryption requires an RSA private key');
    }
    if (key.modulusBits < 2048) {
      throw const JWKInvalid('RSA keys must be at least 2048 bits');
    }
    return key;
  }

  EcPublicKey _jweEcPublic(DoseKey key) {
    if (key is! EcPublicKey) {
      throw const JWKInvalid('JWE algorithm requires an EC public key');
    }
    return key;
  }

  EcPrivateKey _jweEcPrivate(DoseKey key) {
    if (key is! EcPrivateKey) {
      throw const JWKInvalid('JWE decryption requires an EC private key');
    }
    return key;
  }

  Uint8List _requiredJweCek(Uint8List? cek) {
    if (cek == null) {
      throw const JWEInvalid('A content-encryption key is required');
    }
    return cek;
  }

  void _checkJweKeyBits(Uint8List key, int bits, String algorithm) {
    if (key.length * 8 != bits) {
      throw JWKInvalid('$algorithm requires a $bits-bit key');
    }
  }

  void _checkContentCek(JweEncryption encryption, Uint8List cek) {
    if (cek.length * 8 != encryption.cekBits) {
      throw JWKInvalid(
        '${encryption.name} requires a ${encryption.cekBits}-bit CEK',
      );
    }
  }

  Uint8List? _optionalHeaderBytes(DoseJson header, String name) {
    final value = header[name];
    if (value == null) return null;
    if (value is! String) {
      throw JWEInvalid('JWE "$name" header must be base64url');
    }
    try {
      return decodeBase64Url(value);
    } on FormatException catch (error) {
      throw JWEInvalid(
        'JWE "$name" header is not valid base64url',
        cause: error,
      );
    }
  }

  Uint8List _requiredHeaderBytes(DoseJson header, String name) {
    final value = _optionalHeaderBytes(header, name);
    if (value == null) {
      throw JWEInvalid('JWE "$name" header is missing');
    }
    return value;
  }

  int? _optionalPositiveInt(DoseJson header, String name) {
    final value = header[name];
    if (value == null) return null;
    if (value is! int || value <= 0) {
      throw JWEInvalid('JWE "$name" header must be a positive integer');
    }
    return value;
  }

  int _requiredPositiveInt(DoseJson header, String name) {
    final value = _optionalPositiveInt(header, name);
    if (value == null) {
      throw JWEInvalid('JWE "$name" header is missing');
    }
    return value;
  }

  JwsAlgorithm _jwsAlgorithmForCurve(String curve) => switch (curve) {
    'P-256' => JwsAlgorithm.es256,
    'P-384' => JwsAlgorithm.es384,
    'P-521' => JwsAlgorithm.es512,
    _ => throw const DoseNotSupported('Unsupported ECDH curve'),
  };
}
