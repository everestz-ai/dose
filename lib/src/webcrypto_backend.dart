/// Native/WebCrypto backend for `dose`.
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:dose/src/base64url.dart';
import 'package:dose/src/binary.dart';
import 'package:dose/src/crypto_backend.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/jwe_crypto.dart';
import 'package:dose/src/jwe_crypto_helpers.dart';
import 'package:dose/src/jwk.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';
import 'package:webcrypto/webcrypto.dart' as webcrypto;

final Expando<Map<String, Future<Object>>> _keyImports = Expando(
  'dose.keyImports',
);
final Expando<Map<JwsAlgorithm, crypto.Hmac>> _hmacs = Expando('dose.hmacs');

/// A crypto backend backed by `package:webcrypto`.
///
/// On native platforms this uses BoringSSL through FFI; on the web it uses the
/// browser's Web Crypto implementation.
final class WebCryptoBackend implements CryptoBackend, JweCryptoBackend {
  /// Creates a WebCrypto backend.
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
  String get name => 'WebCrypto';

  @override
  Set<JwsAlgorithm> get supportedJwsAlgorithms => _supported;

  @override
  Future<Uint8List> sign(
    JwsAlgorithm algorithm,
    DoseKey key,
    List<int> data,
  ) async {
    _checkKeyType(algorithm, key);
    switch (algorithm.family) {
      case JwsAlgorithmFamily.hmac:
        return _hmac(algorithm, key as OctetKey, data);
      case JwsAlgorithmFamily.rsaPkcs1:
        final privateKey = await _rsaPrivateKey(
          algorithm,
          key as RsaPrivateKey,
        );
        return await privateKey.signBytes(data);
      case JwsAlgorithmFamily.rsaPss:
        final privateKey = await _rsaPssPrivateKey(
          algorithm,
          key as RsaPrivateKey,
        );
        return await privateKey.signBytes(data, algorithm.saltLength!);
      case JwsAlgorithmFamily.ecdsa:
        final privateKey = await _ecdsaPrivateKey(
          algorithm,
          key as EcPrivateKey,
        );
        return await privateKey.signBytes(data, _hash(algorithm));
      case JwsAlgorithmFamily.eddsa:
        throw const DoseNotSupported(
          'EdDSA is not available in the WebCrypto backend',
        );
    }
  }

  @override
  Future<bool> verify(
    JwsAlgorithm algorithm,
    DoseKey key,
    List<int> data,
    List<int> signature,
  ) async {
    _checkKeyType(algorithm, key);
    try {
      switch (algorithm.family) {
        case JwsAlgorithmFamily.hmac:
          return constantTimeEquals(
            _hmac(algorithm, key as OctetKey, data),
            signature,
          );
        case JwsAlgorithmFamily.rsaPkcs1:
          final publicKey = await _rsaPublicKey(algorithm, key as RsaPublicKey);
          return await publicKey.verifyBytes(signature, data);
        case JwsAlgorithmFamily.rsaPss:
          final publicKey = await _rsaPssPublicKey(
            algorithm,
            key as RsaPublicKey,
          );
          return await publicKey.verifyBytes(
            signature,
            data,
            algorithm.saltLength!,
          );
        case JwsAlgorithmFamily.ecdsa:
          final publicKey = await _ecdsaPublicKey(
            algorithm,
            key as EcPublicKey,
          );
          return await publicKey.verifyBytes(
            signature,
            data,
            _hash(algorithm),
          );
        case JwsAlgorithmFamily.eddsa:
          throw const DoseNotSupported(
            'EdDSA is not available in the WebCrypto backend',
          );
      }
    } on DoseError {
      rethrow;
    } on Object {
      return false;
    }
  }

  @override
  Uint8List randomBytes(int length) {
    final bytes = Uint8List(length);
    webcrypto.fillRandomBytes(bytes);
    return bytes;
  }

  Future<webcrypto.RsassaPkcs1V15PrivateKey> _rsaPrivateKey(
    JwsAlgorithm algorithm,
    RsaPrivateKey key,
  ) {
    return _cached(key, 'rsa-sign:${algorithm.name}', () {
      return webcrypto.RsassaPkcs1V15PrivateKey.importJsonWebKey(
        _jwk(key, algorithm),
        _hash(algorithm),
      );
    });
  }

  Future<webcrypto.RsassaPkcs1V15PublicKey> _rsaPublicKey(
    JwsAlgorithm algorithm,
    RsaPublicKey key,
  ) {
    return _cached(key, 'rsa-verify:${algorithm.name}', () {
      return webcrypto.RsassaPkcs1V15PublicKey.importJsonWebKey(
        _jwk(key, algorithm),
        _hash(algorithm),
      );
    });
  }

  Future<webcrypto.RsaPssPrivateKey> _rsaPssPrivateKey(
    JwsAlgorithm algorithm,
    RsaPrivateKey key,
  ) {
    return _cached(key, 'pss-sign:${algorithm.name}', () {
      return webcrypto.RsaPssPrivateKey.importJsonWebKey(
        _jwk(key, algorithm),
        _hash(algorithm),
      );
    });
  }

  Future<webcrypto.RsaPssPublicKey> _rsaPssPublicKey(
    JwsAlgorithm algorithm,
    RsaPublicKey key,
  ) {
    return _cached(key, 'pss-verify:${algorithm.name}', () {
      return webcrypto.RsaPssPublicKey.importJsonWebKey(
        _jwk(key, algorithm),
        _hash(algorithm),
      );
    });
  }

  Future<webcrypto.EcdsaPrivateKey> _ecdsaPrivateKey(
    JwsAlgorithm algorithm,
    EcPrivateKey key,
  ) {
    return _cached(key, 'ecdsa-sign:${algorithm.name}', () {
      return webcrypto.EcdsaPrivateKey.importJsonWebKey(
        _jwk(key, algorithm),
        _curve(key.curve),
      );
    });
  }

  Future<webcrypto.EcdsaPublicKey> _ecdsaPublicKey(
    JwsAlgorithm algorithm,
    EcPublicKey key,
  ) {
    return _cached(key, 'ecdsa-verify:${algorithm.name}', () {
      return webcrypto.EcdsaPublicKey.importJsonWebKey(
        _jwk(key, algorithm),
        _curve(key.curve),
      );
    });
  }

  Future<T> _cached<T extends Object>(
    DoseKey key,
    String cacheId,
    Future<T> Function() create,
  ) async {
    final cache = _keyImports[key] ??= <String, Future<Object>>{};
    final existing = cache[cacheId];
    if (existing != null) return await existing as T;

    final future = create();
    cache[cacheId] = future;
    return await future;
  }

  Map<String, dynamic> _jwk(DoseKey key, JwsAlgorithm algorithm) {
    final jwk = Map<String, dynamic>.from(
      Jwk.fromKey(key).toJson(includePrivate: key.isPrivate),
    );
    jwk['alg'] = algorithm.name;
    jwk
      ..remove('key_ops')
      ..remove('use');
    return jwk;
  }

  webcrypto.Hash _hash(JwsAlgorithm algorithm) => switch (algorithm.hashBits) {
    256 => webcrypto.Hash.sha256,
    384 => webcrypto.Hash.sha384,
    512 => webcrypto.Hash.sha512,
    _ => throw const DoseNotSupported('Unsupported hash'),
  };

  Uint8List _hmac(
    JwsAlgorithm algorithm,
    OctetKey key,
    List<int> data,
  ) {
    final cache = _hmacs[key] ??= <JwsAlgorithm, crypto.Hmac>{};
    final hmac = cache.putIfAbsent(algorithm, () {
      final hash = switch (algorithm.hashBits) {
        256 => crypto.sha256,
        384 => crypto.sha384,
        512 => crypto.sha512,
        _ => throw const DoseNotSupported('Unsupported HMAC hash'),
      };
      return crypto.Hmac(hash, key.bytes);
    });
    return Uint8List.fromList(hmac.convert(data).bytes);
  }

  webcrypto.EllipticCurve _curve(String curve) => switch (curve) {
    'P-256' => webcrypto.EllipticCurve.p256,
    'P-384' => webcrypto.EllipticCurve.p384,
    'P-521' => webcrypto.EllipticCurve.p521,
    _ => throw const DoseNotSupported('Unsupported EC curve'),
  };

  void _checkKeyType(JwsAlgorithm algorithm, DoseKey key) {
    if (key.keyType != algorithm.keyType) {
      throw JWKInvalid(
        '${algorithm.name} requires a ${algorithm.keyType.name} key',
      );
    }
    if (algorithm.family == JwsAlgorithmFamily.ecdsa && key is EcPublicKey) {
      if (key.curve != algorithm.curve) {
        throw JWKInvalid(
          '${algorithm.name} requires ${algorithm.curve}, got ${key.curve}',
        );
      }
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
        _checkDirectKey(secret, encryption);
        return JweKeyManagementResult(
          cek: secret.bytes,
          encryptedKey: Uint8List(0),
          headerParameters: const {},
        );
      case JweKeyManagementFamily.rsaOaep:
        final publicKey = await _rsaOaepPublicKey(
          algorithm,
          _jweRsaPublic(key),
        );
        final encrypted = await publicKey.encryptBytes(
          _requiredJweCek(cek),
        );
        return JweKeyManagementResult(
          encryptedKey: encrypted,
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
        final encrypted = await _aesGcmEncrypt(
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
        final kek = await _pbes2Key(algorithm, password, p2s, p2c);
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
        _checkDirectKey(secret, encryption);
        return secret.bytes;
      case JweKeyManagementFamily.rsaOaep:
        if (encryptedKey.isEmpty) {
          throw const JWEInvalid('RSA-OAEP encrypted key is missing');
        }
        try {
          final rsaKey = _jweRsaPrivate(key);
          if (rsaKey.primeP == null || rsaKey.primeQ == null) {
            return rsaOaepDecrypt(
              hashBits: _jweHashBits(algorithm),
              modulus: rsaKey.modulus,
              privateExponent: rsaKey.privateExponent,
              ciphertext: encryptedKey,
            );
          }
          final privateKey = await _rsaOaepPrivateKey(algorithm, rsaKey);
          return await privateKey.decryptBytes(encryptedKey);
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
        return await _aesGcmDecrypt(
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
        final kek = await _pbes2Key(algorithm, password, p2s, p2c);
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
        final encrypted = await _aesGcmEncrypt(
          key: cek,
          iv: iv,
          plaintext: plaintext,
          aad: aad,
        );
        return JweContentCiphertext(
          ciphertext: encrypted.ciphertext,
          iv: iv,
          tag: encrypted.tag,
        );
      case JweEncryption.a128cbcHs256:
      case JweEncryption.a192cbcHs384:
      case JweEncryption.a256cbcHs512:
        return await _encryptCbcHmac(encryption, cek, plaintext, aad, iv);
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
        return await _aesGcmDecrypt(
          key: cek,
          iv: iv,
          ciphertext: ciphertext,
          tag: tag,
          aad: aad,
        );
      case JweEncryption.a128cbcHs256:
      case JweEncryption.a192cbcHs384:
      case JweEncryption.a256cbcHs512:
        return await _decryptCbcHmac(encryption, cek, ciphertext, aad, iv, tag);
    }
  }

  Future<webcrypto.RsaOaepPublicKey> _rsaOaepPublicKey(
    JweAlgorithm algorithm,
    RsaPublicKey key,
  ) {
    return _cached(key, 'jwe-rsa-oaep-public:${algorithm.name}', () {
      return webcrypto.RsaOaepPublicKey.importJsonWebKey(
        _jwkForJwe(key, algorithm.name, includePrivate: false),
        _jweHash(algorithm),
      );
    });
  }

  Future<webcrypto.RsaOaepPrivateKey> _rsaOaepPrivateKey(
    JweAlgorithm algorithm,
    RsaPrivateKey key,
  ) {
    return _cached(key, 'jwe-rsa-oaep-private:${algorithm.name}', () {
      return webcrypto.RsaOaepPrivateKey.importJsonWebKey(
        _jwkForJwe(key, algorithm.name, includePrivate: true),
        _jweHash(algorithm),
      );
    });
  }

  Future<({Uint8List ciphertext, Uint8List tag})> _aesGcmEncrypt({
    required Uint8List key,
    required Uint8List iv,
    required Uint8List plaintext,
    required Uint8List aad,
  }) async {
    if (key.length == 24) {
      return aesGcmEncrypt(key: key, iv: iv, plaintext: plaintext, aad: aad);
    }
    final secret = await webcrypto.AesGcmSecretKey.importRawKey(key);
    final output = await secret.encryptBytes(
      plaintext,
      iv,
      additionalData: aad,
    );
    return (
      ciphertext: Uint8List.sublistView(output, 0, output.length - 16),
      tag: Uint8List.sublistView(output, output.length - 16),
    );
  }

  Future<Uint8List> _aesGcmDecrypt({
    required Uint8List key,
    required Uint8List iv,
    required Uint8List ciphertext,
    required Uint8List tag,
    required Uint8List aad,
  }) async {
    if (tag.length != 16) {
      throw const JWEDecryptionFailed();
    }
    if (key.length == 24) {
      return aesGcmDecrypt(
        key: key,
        iv: iv,
        ciphertext: ciphertext,
        tag: tag,
        aad: aad,
      );
    }
    try {
      final secret = await webcrypto.AesGcmSecretKey.importRawKey(key);
      return await secret.decryptBytes(
        concatBytes([ciphertext, tag]),
        iv,
        additionalData: aad,
      );
    } on DoseError {
      rethrow;
    } on Object {
      throw const JWEDecryptionFailed();
    }
  }

  Future<Uint8List> _pbes2Key(
    JweAlgorithm algorithm,
    Uint8List password,
    Uint8List p2s,
    int p2c,
  ) async {
    final hashBits = switch (algorithm) {
      JweAlgorithm.pbes2Hs256A128kw => 256,
      JweAlgorithm.pbes2Hs384A192kw => 384,
      JweAlgorithm.pbes2Hs512A256kw => 512,
      _ => throw const DoseNotSupported('Unsupported PBES2 algorithm'),
    };
    final salt = concatBytes([
      Uint8List.fromList(algorithm.name.codeUnits),
      Uint8List.fromList([0]),
      p2s,
    ]);
    final key = await webcrypto.Pbkdf2SecretKey.importRawKey(password);
    return await key.deriveBits(
      algorithm.keyBits,
      _hashForBits(hashBits),
      salt,
      p2c,
    );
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
    final ephemeral = await webcrypto.EcdhPrivateKey.generateKey(
      _curve(recipient.curve),
    );
    final epk = _cleanEphemeralPublicKey(
      await ephemeral.publicKey.exportJsonWebKey(),
    );
    final recipientCrypto = await _ecdhPublicKey(recipient);
    final length = curveCoordinateSize(recipient.curve) * 8;
    final sharedSecret = await ephemeral.privateKey.deriveBits(
      length,
      recipientCrypto,
    );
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
    final cryptoPrivate = await _ecdhPrivateKey(privateKey);
    final cryptoEphemeral = await _ecdhPublicKey(ephemeral);
    final length = curveCoordinateSize(privateKey.curve) * 8;
    final sharedSecret = await cryptoPrivate.deriveBits(
      length,
      cryptoEphemeral,
    );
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

  Future<webcrypto.EcdhPrivateKey> _ecdhPrivateKey(EcPrivateKey key) {
    return _cached(key, 'jwe-ecdh-private:${key.curve}', () {
      return webcrypto.EcdhPrivateKey.importJsonWebKey(
        _jwkForEcdh(key, includePrivate: true),
        _curve(key.curve),
      );
    });
  }

  Future<webcrypto.EcdhPublicKey> _ecdhPublicKey(EcPublicKey key) {
    return _cached(key, 'jwe-ecdh-public:${key.curve}', () {
      return webcrypto.EcdhPublicKey.importJsonWebKey(
        _jwkForEcdh(key, includePrivate: false),
        _curve(key.curve),
      );
    });
  }

  Map<String, dynamic> _jwkForJwe(
    DoseKey key,
    String algorithm, {
    required bool includePrivate,
  }) {
    final jwk = Map<String, dynamic>.from(
      Jwk.fromKey(key).toJson(includePrivate: includePrivate),
    );
    jwk['alg'] = algorithm;
    jwk
      ..remove('key_ops')
      ..remove('use');
    return jwk;
  }

  Map<String, dynamic> _jwkForEcdh(
    DoseKey key, {
    required bool includePrivate,
  }) {
    final jwk =
        Map<String, dynamic>.from(
            Jwk.fromKey(key).toJson(includePrivate: includePrivate),
          )
          ..remove('alg')
          ..remove('key_ops')
          ..remove('use');
    return jwk;
  }

  Map<String, dynamic> _cleanEphemeralPublicKey(Map<String, dynamic> jwk) {
    return <String, dynamic>{
      'kty': jwk['kty'],
      'crv': jwk['crv'],
      'x': jwk['x'],
      'y': jwk['y'],
    };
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

  Future<JweContentCiphertext> _encryptCbcHmac(
    JweEncryption encryption,
    Uint8List cek,
    Uint8List plaintext,
    Uint8List aad,
    Uint8List iv,
  ) async {
    if (iv.length != 16) {
      throw const JWEInvalid('AES-CBC IV must be 128 bits');
    }
    final macKey = Uint8List.sublistView(cek, 0, cek.length ~/ 2);
    final encKey = Uint8List.sublistView(cek, cek.length ~/ 2);
    final ciphertext = await _aesCbcEncrypt(encKey, iv, plaintext);
    final tag = _cbcHmacTag(encryption, macKey, aad, iv, ciphertext);
    return JweContentCiphertext(ciphertext: ciphertext, iv: iv, tag: tag);
  }

  Future<Uint8List> _decryptCbcHmac(
    JweEncryption encryption,
    Uint8List cek,
    Uint8List ciphertext,
    Uint8List aad,
    Uint8List iv,
    Uint8List tag,
  ) async {
    if (iv.length != 16 || ciphertext.isEmpty || ciphertext.length % 16 != 0) {
      throw const JWEInvalid('Invalid AES-CBC-HMAC ciphertext');
    }
    final macKey = Uint8List.sublistView(cek, 0, cek.length ~/ 2);
    final encKey = Uint8List.sublistView(cek, cek.length ~/ 2);
    final expected = _cbcHmacTag(encryption, macKey, aad, iv, ciphertext);
    if (!constantTimeEquals(tag, expected)) {
      throw const JWEDecryptionFailed();
    }
    return await _aesCbcDecrypt(encKey, iv, ciphertext);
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
    final hashBits = switch (encryption) {
      JweEncryption.a128cbcHs256 => 256,
      JweEncryption.a192cbcHs384 => 384,
      JweEncryption.a256cbcHs512 => 512,
      _ => throw const DoseNotSupported('Unsupported CBC-HMAC algorithm'),
    };
    final mac = hmacSha(
      macKey,
      concatBytes([aad, iv, ciphertext, al]),
      hashBits,
    );
    return Uint8List.sublistView(mac, 0, mac.length ~/ 2);
  }

  Future<Uint8List> _aesCbcEncrypt(
    Uint8List key,
    Uint8List iv,
    Uint8List plaintext,
  ) async {
    if (key.length == 24) {
      return aesCbcEncrypt(key: key, iv: iv, plaintext: plaintext);
    }
    final secret = await webcrypto.AesCbcSecretKey.importRawKey(key);
    return await secret.encryptBytes(plaintext, iv);
  }

  Future<Uint8List> _aesCbcDecrypt(
    Uint8List key,
    Uint8List iv,
    Uint8List ciphertext,
  ) async {
    if (key.length == 24) {
      return aesCbcDecrypt(key: key, iv: iv, ciphertext: ciphertext);
    }
    try {
      final secret = await webcrypto.AesCbcSecretKey.importRawKey(key);
      return await secret.decryptBytes(ciphertext, iv);
    } on Object {
      throw const JWEDecryptionFailed();
    }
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

  void _checkDirectKey(OctetKey key, JweEncryption encryption) {
    if (key.bytes.length * 8 != encryption.cekBits) {
      throw JWKInvalid(
        'dir with ${encryption.name} requires a ${encryption.cekBits}-bit key',
      );
    }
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

  webcrypto.Hash _jweHash(JweAlgorithm algorithm) {
    return switch (algorithm) {
      JweAlgorithm.rsaOaep => webcrypto.Hash.sha1,
      JweAlgorithm.rsaOaep256 => webcrypto.Hash.sha256,
      JweAlgorithm.rsaOaep384 => webcrypto.Hash.sha384,
      JweAlgorithm.rsaOaep512 => webcrypto.Hash.sha512,
      _ => throw const DoseNotSupported('Unsupported RSA-OAEP algorithm'),
    };
  }

  int _jweHashBits(JweAlgorithm algorithm) => switch (algorithm) {
    JweAlgorithm.rsaOaep => 160,
    JweAlgorithm.rsaOaep256 => 256,
    JweAlgorithm.rsaOaep384 => 384,
    JweAlgorithm.rsaOaep512 => 512,
    _ => throw const DoseNotSupported('Unsupported RSA-OAEP algorithm'),
  };

  webcrypto.Hash _hashForBits(int bits) => switch (bits) {
    256 => webcrypto.Hash.sha256,
    384 => webcrypto.Hash.sha384,
    512 => webcrypto.Hash.sha512,
    _ => throw const DoseNotSupported('Unsupported hash'),
  };
}
