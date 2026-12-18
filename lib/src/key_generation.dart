/// Key generation helpers.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:dose/src/binary.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';
import 'package:pointycastle/export.dart';

/// Generates a symmetric key of [bits] bits.
///
/// The bit length must be a positive multiple of 8.
OctetKey generateSecret(
  int bits, {
  String? keyId,
  String? algorithm,
  String? use,
}) {
  if (bits <= 0 || bits % 8 != 0) {
    throw ArgumentError.value(bits, 'bits', 'Must be a positive multiple of 8');
  }
  final random = Random.secure();
  final bytes = Uint8List.fromList(
    List<int>.generate(bits ~/ 8, (_) => random.nextInt(256)),
  );
  return OctetKey(
    bytes,
    keyId: keyId,
    algorithm: algorithm,
    use: use,
  );
}

/// Generates a key pair suitable for [algorithm].
Future<DoseKeyPair> generateKeyPair(
  JwsAlgorithm algorithm, {
  int rsaModulusLength = 2048,
  String? keyId,
}) {
  if (algorithm.keyType == DoseKeyType.rsa) {
    if (rsaModulusLength < 2048) {
      throw ArgumentError.value(
        rsaModulusLength,
        'rsaModulusLength',
        'Must be at least 2048',
      );
    }
    return Future.sync(
      () => _generateRsaKeyPair(rsaModulusLength, keyId: keyId),
    );
  }

  if (algorithm.keyType == DoseKeyType.ec) {
    return Future.sync(
      () => _generateEcKeyPair(algorithm.curve!, keyId: keyId),
    );
  }

  throw DoseNotSupported(
    'Key generation for ${algorithm.name} is not available yet',
  );
}

DoseKeyPair _generateRsaKeyPair(int bits, {String? keyId}) {
  final random = FortunaRandom()..seed(KeyParameter(_secureBytes(32)));
  final generator = RSAKeyGenerator()
    ..init(
      ParametersWithRandom(
        RSAKeyGeneratorParameters(BigInt.from(65537), bits, 12),
        random,
      ),
    );
  final pair = generator.generateKeyPair();
  final public = pair.publicKey;
  final private = pair.privateKey;
  final exponentP = private.privateExponent!.remainder(private.p! - BigInt.one);
  final exponentQ = private.privateExponent!.remainder(private.q! - BigInt.one);
  final coefficient = private.q!.modInverse(private.p!);

  return DoseKeyPair(
    privateKey: RsaPrivateKey(
      public.modulus!,
      public.exponent!,
      private.privateExponent!,
      primeP: private.p,
      primeQ: private.q,
      exponentP: exponentP,
      exponentQ: exponentQ,
      coefficient: coefficient,
      keyId: keyId,
    ),
    publicKey: RsaPublicKey(
      public.modulus!,
      public.exponent!,
      keyId: keyId,
    ),
  );
}

DoseKeyPair _generateEcKeyPair(String curve, {String? keyId}) {
  final random = FortunaRandom()..seed(KeyParameter(_secureBytes(32)));
  final parameters = ECDomainParameters(pointyCastleCurveName(curve));
  final generator = ECKeyGenerator()
    ..init(
      ParametersWithRandom(ECKeyGeneratorParameters(parameters), random),
    );
  final pair = generator.generateKeyPair();
  final public = pair.publicKey;
  final private = pair.privateKey;
  final x = public.Q!.x!.toBigInteger()!;
  final y = public.Q!.y!.toBigInteger()!;

  return DoseKeyPair(
    privateKey: EcPrivateKey(
      curve,
      x,
      y,
      private.d!,
      keyId: keyId,
    ),
    publicKey: EcPublicKey(
      curve,
      x,
      y,
      keyId: keyId,
    ),
  );
}

Uint8List _secureBytes(int length) {
  final random = Random.secure();
  return Uint8List.fromList(
    List<int>.generate(length, (_) => random.nextInt(256)),
  );
}
