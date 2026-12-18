/// Portable cryptographic helpers for JWE.
library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:dose/src/binary.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';
import 'package:pointycastle/export.dart';

/// AES key wrap (RFC 3394).
Uint8List aesKeyWrap(Uint8List kek, Uint8List plaintext) {
  if (!_validAesKeyLength(kek.length)) {
    throw const JWKInvalid('AES key wrap requires a 128, 192, or 256-bit key');
  }
  if (plaintext.length < 16 || plaintext.length % 8 != 0) {
    throw const JWEDecryptionFailed('Invalid AES key wrap input length');
  }

  final n = plaintext.length ~/ 8;
  final a = Uint8List(8)..fillRange(0, 8, 0xA6);
  final r = Uint8List(plaintext.length)
    ..setRange(0, plaintext.length, plaintext);
  final engine = AESEngine()..init(true, KeyParameter(kek));
  final block = Uint8List(16);
  final out = Uint8List(16);

  for (var j = 0; j <= 5; j++) {
    for (var i = 1; i <= n; i++) {
      block
        ..setRange(0, 8, a)
        ..setRange(8, 16, r, (i - 1) * 8);
      engine.processBlock(block, 0, out, 0);
      final t = n * j + i;
      for (var k = 0; k < 8; k++) {
        a[k] = out[k];
      }
      for (var k = 7, value = t; k >= 0; k--, value >>= 8) {
        a[k] ^= value & 0xff;
      }
      r.setRange((i - 1) * 8, i * 8, out, 8);
    }
  }

  return concatBytes([a, r]);
}

/// AES key unwrap (RFC 3394).
Uint8List aesKeyUnwrap(Uint8List kek, Uint8List wrapped) {
  if (!_validAesKeyLength(kek.length)) {
    throw const JWKInvalid('AES key wrap requires a 128, 192, or 256-bit key');
  }
  if (wrapped.length < 24 || wrapped.length % 8 != 0) {
    throw const JWEDecryptionFailed();
  }

  final n = wrapped.length ~/ 8 - 1;
  final a = Uint8List(8)..setRange(0, 8, wrapped);
  final r = Uint8List(n * 8)..setRange(0, n * 8, wrapped, 8);
  final engine = AESEngine()..init(false, KeyParameter(kek));
  final block = Uint8List(16);
  final out = Uint8List(16);

  for (var j = 5; j >= 0; j--) {
    for (var i = n; i >= 1; i--) {
      final t = n * j + i;
      for (var k = 0; k < 8; k++) {
        block[k] = a[k];
      }
      for (var k = 7, value = t; k >= 0; k--, value >>= 8) {
        block[k] ^= value & 0xff;
      }
      block.setRange(8, 16, r, (i - 1) * 8);
      engine.processBlock(block, 0, out, 0);
      a.setRange(0, 8, out);
      r.setRange((i - 1) * 8, i * 8, out, 8);
    }
  }

  final expected = Uint8List(8)..fillRange(0, 8, 0xA6);
  if (!constantTimeEquals(a, expected)) {
    throw const JWEDecryptionFailed();
  }
  return r;
}

/// Checks the RSA public parameters before using them for JWE.
void validateRsaOaepPublicKey(RsaPublicKey key) {
  if (key.modulusBits < 2048) {
    throw const JWKInvalid('RSA keys must be at least 2048 bits');
  }
  if (key.modulus.isNegative ||
      key.modulus.isEven ||
      key.exponent <= BigInt.one ||
      key.exponent.isEven ||
      key.exponent >= key.modulus) {
    throw const JWKInvalid('Invalid RSA public parameters');
  }
}

/// Checks the RSA private parameters, including any supplied CRT values.
void validateRsaOaepPrivateKey(RsaPrivateKey key) {
  validateRsaOaepPublicKey(key);
  final d = key.privateExponent;
  if (d <= BigInt.one || d >= key.modulus || d.isEven) {
    throw const JWKInvalid('Invalid RSA private exponent');
  }
  final p = key.primeP;
  final q = key.primeQ;
  if (p == null && q == null) {
    if (key.exponentP != null ||
        key.exponentQ != null ||
        key.coefficient != null) {
      throw const JWKInvalid('RSA CRT parameters require both factors');
    }
    return;
  }
  if (p == null ||
      q == null ||
      p <= BigInt.two ||
      q <= BigInt.two ||
      p.isEven ||
      q.isEven ||
      p == q ||
      p * q != key.modulus) {
    throw const JWKInvalid('Invalid RSA factors');
  }
  final pMinusOne = p - BigInt.one;
  final qMinusOne = q - BigInt.one;
  final ed = key.exponent * d;
  final qi = key.coefficient;
  if (ed % pMinusOne != BigInt.one ||
      ed % qMinusOne != BigInt.one ||
      (key.exponentP != null && key.exponentP != d % pMinusOne) ||
      (key.exponentQ != null && key.exponentQ != d % qMinusOne) ||
      (qi != null &&
          (qi <= BigInt.zero || qi >= p || (q * qi) % p != BigInt.one))) {
    throw const JWKInvalid('Inconsistent RSA private parameters');
  }
}

/// Returns the hash output size for the RSA-OAEP algorithm.
int rsaOaepHashBits(JweAlgorithm algorithm) => switch (algorithm) {
  JweAlgorithm.rsaOaep => 160,
  JweAlgorithm.rsaOaep256 => 256,
  JweAlgorithm.rsaOaep384 => 384,
  JweAlgorithm.rsaOaep512 => 512,
  _ => throw const DoseNotSupported('Unsupported RSA-OAEP algorithm'),
};

/// Decrypts an RSAES-OAEP ciphertext using blinded portable RSA.
Uint8List rsaOaepDecrypt({
  required int hashBits,
  required RsaPrivateKey key,
  required Uint8List ciphertext,
  required int cekLength,
  required Uint8List Function(int) randomBytes,
}) {
  final modulus = key.modulus;
  final k = (key.modulusBits + 7) ~/ 8;
  if (ciphertext.length != k) {
    throw const JWEDecryptionFailed();
  }
  final c = bigIntFromBytes(ciphertext);
  if (c == BigInt.zero || c >= modulus) {
    throw const JWEDecryptionFailed();
  }

  // Use a fresh blinding factor for every private operation. Dart BigInt
  // arithmetic is variable-time; prefer the native backend where available.
  BigInt factor;
  do {
    final bytes = randomBytes(k);
    bytes[0] &= 0xff >> (k * 8 - key.modulusBits);
    factor = bigIntFromBytes(bytes);
  } while (factor <= BigInt.one ||
      factor >= modulus ||
      factor.gcd(modulus) != BigInt.one);
  final blinded = (c * factor.modPow(key.exponent, modulus)) % modulus;
  final blindedMessage = blinded.modPow(key.privateExponent, modulus);
  if (blindedMessage.modPow(key.exponent, modulus) != blinded) {
    throw const JWEDecryptionFailed();
  }
  var message = (blindedMessage * factor.modInverse(modulus)) % modulus;
  final encoded = Uint8List(k);
  final byteMask = BigInt.from(0xff);
  for (var i = k - 1; i >= 0; i--) {
    encoded[i] = (message & byteMask).toInt();
    message >>= 8;
  }
  return _oaepDecode(encoded, hashBits, cekLength);
}

Uint8List _oaepDecode(Uint8List encoded, int hashBits, int cekLength) {
  final hashLength = hashBits ~/ 8;
  if (encoded.length < 2 * hashLength + 2 + cekLength) {
    throw const JWEDecryptionFailed();
  }
  final maskedSeed = Uint8List.sublistView(encoded, 1, 1 + hashLength);
  final maskedDb = Uint8List.sublistView(encoded, 1 + hashLength);
  final seed = _xor(
    maskedSeed,
    _mgf1(maskedDb, hashLength, hashBits),
  );
  final db = _xor(
    maskedDb,
    _mgf1(seed, encoded.length - hashLength - 1, hashBits),
  );
  final expectedLabelHash = _hash(Uint8List(0), hashBits);
  final delimiter = db.length - cekLength - 1;
  var difference = encoded[0] | (db[delimiter] ^ 1);
  for (var i = 0; i < hashLength; i++) {
    difference |= db[i] ^ expectedLabelHash[i];
  }
  for (var i = hashLength; i < delimiter; i++) {
    difference |= db[i];
  }
  if (difference != 0) {
    throw const JWEDecryptionFailed();
  }
  return Uint8List.sublistView(db, delimiter + 1);
}

Uint8List _mgf1(Uint8List seed, int length, int hashBits) {
  final output = <int>[];
  for (var counter = 0; output.length < length; counter++) {
    final c = Uint8List(4)
      ..[0] = (counter >> 24) & 0xff
      ..[1] = (counter >> 16) & 0xff
      ..[2] = (counter >> 8) & 0xff
      ..[3] = counter & 0xff;
    output.addAll(_hash(concatBytes([seed, c]), hashBits));
  }
  return Uint8List.fromList(output.sublist(0, length));
}

Uint8List _xor(Uint8List a, Uint8List b) {
  final result = Uint8List(a.length);
  for (var i = 0; i < a.length; i++) {
    result[i] = a[i] ^ b[i];
  }
  return result;
}

Uint8List _hash(Uint8List input, int hashBits) {
  final digest = switch (hashBits) {
    160 => crypto.sha1,
    256 => crypto.sha256,
    384 => crypto.sha384,
    512 => crypto.sha512,
    _ => throw const DoseNotSupported('Unsupported RSA-OAEP hash'),
  };
  return Uint8List.fromList(digest.convert(input).bytes);
}

/// Encrypts with AES-GCM and returns ciphertext plus a 128-bit tag.
({Uint8List ciphertext, Uint8List tag}) aesGcmEncrypt({
  required Uint8List key,
  required Uint8List iv,
  required Uint8List plaintext,
  required Uint8List aad,
}) {
  final cipher = _gcm(key, iv, aad, true);
  final output = cipher.process(Uint8List.fromList(plaintext));
  const tagLength = 16;
  return (
    ciphertext: Uint8List.sublistView(output, 0, output.length - tagLength),
    tag: Uint8List.sublistView(output, output.length - tagLength),
  );
}

/// Decrypts and authenticates an AES-GCM ciphertext.
Uint8List aesGcmDecrypt({
  required Uint8List key,
  required Uint8List iv,
  required Uint8List ciphertext,
  required Uint8List tag,
  required Uint8List aad,
}) {
  if (tag.length != 16) {
    throw const JWEDecryptionFailed();
  }
  final cipher = _gcm(key, iv, aad, false);
  try {
    return cipher.process(concatBytes([ciphertext, tag]));
  } on Object {
    throw const JWEDecryptionFailed();
  }
}

GCMBlockCipher _gcm(
  Uint8List key,
  Uint8List iv,
  Uint8List aad,
  bool forEncryption,
) {
  final cipher = GCMBlockCipher(AESEngine())
    ..init(
      forEncryption,
      AEADParameters(
        KeyParameter(key),
        128,
        Uint8List.fromList(iv),
        Uint8List.fromList(aad),
      ),
    );
  return cipher;
}

/// Encrypts with AES-CBC and PKCS#7 padding.
Uint8List aesCbcEncrypt({
  required Uint8List key,
  required Uint8List iv,
  required Uint8List plaintext,
}) {
  if (iv.length != 16) {
    throw const JWEInvalid('AES-CBC IV must be 128 bits');
  }
  final paddingLength = 16 - plaintext.length % 16;
  final padded = Uint8List(plaintext.length + paddingLength)
    ..setRange(0, plaintext.length, plaintext);
  for (var i = plaintext.length; i < padded.length; i++) {
    padded[i] = paddingLength;
  }

  final engine = AESEngine()..init(true, KeyParameter(key));
  final output = Uint8List(padded.length);
  var previous = Uint8List.fromList(iv);
  final block = Uint8List(16);
  for (var offset = 0; offset < padded.length; offset += 16) {
    for (var i = 0; i < 16; i++) {
      block[i] = padded[offset + i] ^ previous[i];
    }
    engine.processBlock(block, 0, output, offset);
    previous = Uint8List.sublistView(output, offset, offset + 16);
  }
  return output;
}

/// Decrypts an AES-CBC ciphertext and validates PKCS#7 padding.
Uint8List aesCbcDecrypt({
  required Uint8List key,
  required Uint8List iv,
  required Uint8List ciphertext,
}) {
  if (iv.length != 16 || ciphertext.isEmpty || ciphertext.length % 16 != 0) {
    throw const JWEDecryptionFailed();
  }
  final engine = AESEngine()..init(false, KeyParameter(key));
  final output = Uint8List(ciphertext.length);
  var previous = Uint8List.fromList(iv);
  final block = Uint8List(16);
  for (var offset = 0; offset < ciphertext.length; offset += 16) {
    engine.processBlock(ciphertext, offset, block, 0);
    for (var i = 0; i < 16; i++) {
      output[offset + i] = block[i] ^ previous[i];
    }
    previous = Uint8List.sublistView(ciphertext, offset, offset + 16);
  }

  final paddingLength = output.last;
  var valid = paddingLength >= 1 && paddingLength <= 16 ? 1 : 0;
  final limit = paddingLength <= 16 ? paddingLength : 16;
  for (var i = 0; i < limit; i++) {
    if (output[output.length - 1 - i] != paddingLength) valid = 0;
  }
  if (valid == 0) {
    throw const JWEDecryptionFailed();
  }
  return Uint8List.sublistView(output, 0, output.length - paddingLength);
}

/// Computes HMAC with the hash implied by a JWE CBC-HMAC algorithm.
Uint8List hmacSha(Uint8List key, Uint8List data, int hashBits) {
  final hash = switch (hashBits) {
    256 => crypto.sha256,
    384 => crypto.sha384,
    512 => crypto.sha512,
    _ => throw const DoseNotSupported('Unsupported HMAC hash'),
  };
  return Uint8List.fromList(crypto.Hmac(hash, key).convert(data).bytes);
}

/// Derives a key with PBKDF2 and the hash selected by a PBES2 algorithm.
Uint8List pbkdf2({
  required Uint8List password,
  required Uint8List salt,
  required int iterations,
  required int keyBits,
  required int hashBits,
}) {
  final hashLength = switch (hashBits) {
    256 => 32,
    384 => 48,
    512 => 64,
    _ => throw const DoseNotSupported('Unsupported PBKDF2 hash'),
  };
  final blocks = (keyBits + hashLength * 8 - 1) ~/ (hashLength * 8);
  final output = <int>[];
  for (var blockIndex = 1; blockIndex <= blocks; blockIndex++) {
    final blockNumber = Uint8List(4)
      ..[0] = (blockIndex >> 24) & 0xff
      ..[1] = (blockIndex >> 16) & 0xff
      ..[2] = (blockIndex >> 8) & 0xff
      ..[3] = blockIndex & 0xff;
    var u = hmacSha(
      password,
      concatBytes([salt, blockNumber]),
      hashBits,
    );
    final t = Uint8List.fromList(u);
    for (var iteration = 1; iteration < iterations; iteration++) {
      u = hmacSha(password, u, hashBits);
      for (var i = 0; i < t.length; i++) {
        t[i] ^= u[i];
      }
    }
    output.addAll(t);
  }
  return Uint8List.fromList(output.sublist(0, keyBits ~/ 8));
}

/// NIST SP 800-56A Concat KDF used by ECDH-ES.
Uint8List concatKdf({
  required Uint8List sharedSecret,
  required Uint8List otherInfo,
  required int keyBits,
}) {
  final output = <int>[];
  final blocks = (keyBits + 255) ~/ 256;
  for (var counter = 1; counter <= blocks; counter++) {
    final counterBytes = Uint8List(4)
      ..[0] = (counter >> 24) & 0xff
      ..[1] = (counter >> 16) & 0xff
      ..[2] = (counter >> 8) & 0xff
      ..[3] = counter & 0xff;
    output.addAll(
      crypto.sha256
          .convert(concatBytes([counterBytes, sharedSecret, otherInfo]))
          .bytes,
    );
  }
  return Uint8List.fromList(output.sublist(0, keyBits ~/ 8));
}

/// Builds the ECDH-ES `OtherInfo` structure.
Uint8List ecdhOtherInfo({
  required String algorithm,
  required Uint8List apu,
  required Uint8List apv,
  required int keyBits,
}) {
  Uint8List lengthPrefixed(Uint8List value) {
    return concatBytes([
      Uint8List(4)
        ..[0] = (value.length >> 24) & 0xff
        ..[1] = (value.length >> 16) & 0xff
        ..[2] = (value.length >> 8) & 0xff
        ..[3] = value.length & 0xff,
      value,
    ]);
  }

  final algorithmId = lengthPrefixed(Uint8List.fromList(algorithm.codeUnits));
  final partyU = lengthPrefixed(apu);
  final partyV = lengthPrefixed(apv);
  final suppPubInfo = Uint8List(4)
    ..[0] = (keyBits >> 24) & 0xff
    ..[1] = (keyBits >> 16) & 0xff
    ..[2] = (keyBits >> 8) & 0xff
    ..[3] = keyBits & 0xff;
  return concatBytes([
    algorithmId,
    partyU,
    partyV,
    suppPubInfo,
    Uint8List(0),
  ]);
}

/// Splits an ECDH shared secret into a fixed-length big-endian value.
Uint8List fixedLengthSecret(BigInt secret, int length) {
  return bigIntToFixedLength(secret, length);
}

bool _validAesKeyLength(int length) =>
    length == 16 || length == 24 || length == 32;
