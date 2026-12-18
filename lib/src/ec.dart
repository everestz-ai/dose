/// Validation shared by EC JWK import and both ECDH backends.
library;

import 'package:dose/src/binary.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/keys.dart';
import 'package:pointycastle/ecc/ecc_fp.dart' as prime_curve;
import 'package:pointycastle/export.dart';

final _validatedPrivateKeys = Expando<bool>();

/// Returns the domain for one of the supported NIST prime curves.
ECDomainParameters ecDomain(String curve) {
  if (curve != 'P-256' && curve != 'P-384' && curve != 'P-521') {
    throw const JWKInvalid('Unsupported EC curve');
  }
  return ECDomainParameters(pointyCastleCurveName(curve));
}

/// Checks the coordinates and returns a point safe to use for ECDH.
ECPoint validateEcPoint(EcPublicKey key, ECDomainParameters domain) {
  final curve = domain.curve as prime_curve.ECCurve;
  final p = curve.q!;
  final x = key.x;
  final y = key.y;
  if (x.isNegative || y.isNegative || x >= p || y >= p) {
    throw const JWKInvalid('EC coordinates are outside the field');
  }
  final a = curve.a!.toBigInteger()!;
  final b = curve.b!.toBigInteger()!;
  if ((y * y) % p != ((x * x + a) * x + b) % p) {
    throw const JWKInvalid('EC public point is not on the named curve');
  }
  final point = curve.createPoint(x, y);
  if (point.isInfinity) {
    throw const JWKInvalid('EC public point is at infinity');
  }
  // The supported NIST curves have cofactor 1.
  return point;
}

/// Checks a standalone EC public key.
void validateEcPublicKey(EcPublicKey key) {
  validateEcPoint(key, ecDomain(key.curve));
}

/// Checks that an immutable EC private key's public point matches its scalar.
void validateEcPrivateKey(EcPrivateKey key) {
  if (_validatedPrivateKeys[key] == true) return;
  final domain = ecDomain(key.curve);
  final scalar = key.privateExponent;
  if (scalar <= BigInt.zero || scalar >= domain.n) {
    throw const JWKInvalid('EC private scalar is outside the valid range');
  }
  final point = validateEcPoint(key, domain);
  if (domain.G * scalar != point) {
    throw const JWKInvalid('EC public point does not match the private scalar');
  }
  _validatedPrivateKeys[key] = true;
}
