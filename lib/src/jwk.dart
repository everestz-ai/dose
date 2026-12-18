/// JSON Web Key support.
library;

import 'dart:typed_data';

import 'package:dose/src/base64url.dart';
import 'package:dose/src/binary.dart';
import 'package:dose/src/ec.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';

/// A parsed JSON Web Key.
final class Jwk {
  new _(this.parameters, this.key);

  /// Parses and validates a JWK from a JSON object.
  factory fromJson(DoseJson json) {
    final parameters = Map<String, Object?>.from(json);
    return Jwk._(parameters, _keyFromJson(parameters));
  }

  /// Creates a JWK view of an existing [key].
  factory fromKey(DoseKey key) => Jwk._(const {}, key);

  /// Original/normalized JWK parameters.
  final DoseJson parameters;

  /// Key material represented by this JWK.
  final DoseKey key;

  /// Converts this JWK to a key object.
  DoseKey toKey() => key;

  /// Serializes the JWK.
  ///
  /// Private/secret material is omitted unless [includePrivate] is true, except
  /// for symmetric keys which cannot be represented publicly.
  DoseJson toJson({bool includePrivate = false}) {
    if (parameters.isNotEmpty) {
      return _filtered(parameters, includePrivate: includePrivate);
    }

    final json = <String, Object?>{
      'kty': key.keyType.name,
      if (key.keyId != null) 'kid': key.keyId,
      if (key.use != null) 'use': key.use,
      if (key.algorithm != null) 'alg': key.algorithm,
      if (key.keyOps.isNotEmpty) 'key_ops': key.keyOps.toList()..sort(),
      if (key.certificates != null) 'x5c': key.certificates,
    };

    switch (key) {
      case final OctetKey octet:
        json['k'] = encodeBase64Url(octet.bytes);
      case final RsaPrivateKey rsa:
        json['n'] = _encodeBigInt(rsa.modulus);
        json['e'] = _encodeBigInt(rsa.exponent);
        if (includePrivate) {
          json['d'] = _encodeBigInt(rsa.privateExponent);
          if (rsa.primeP != null) json['p'] = _encodeBigInt(rsa.primeP!);
          if (rsa.primeQ != null) json['q'] = _encodeBigInt(rsa.primeQ!);
          if (rsa.exponentP != null) {
            json['dp'] = _encodeBigInt(rsa.exponentP!);
          }
          if (rsa.exponentQ != null) {
            json['dq'] = _encodeBigInt(rsa.exponentQ!);
          }
          if (rsa.coefficient != null) {
            json['qi'] = _encodeBigInt(rsa.coefficient!);
          }
        }
      case final RsaPublicKey rsa:
        json['n'] = _encodeBigInt(rsa.modulus);
        json['e'] = _encodeBigInt(rsa.exponent);
      case final EcPrivateKey ec:
        json['crv'] = ec.curve;
        json['x'] = _encodeCoordinate(ec.x, ec.curve);
        json['y'] = _encodeCoordinate(ec.y, ec.curve);
        if (includePrivate) {
          json['d'] = _encodeCoordinate(ec.privateExponent, ec.curve);
        }
      case final EcPublicKey ec:
        json['crv'] = ec.curve;
        json['x'] = _encodeCoordinate(ec.x, ec.curve);
        json['y'] = _encodeCoordinate(ec.y, ec.curve);
      case final OkpPrivateKey okp:
        json['crv'] = okp.curve;
        json['x'] = encodeBase64Url(okp.publicBytes);
        if (includePrivate) {
          json['d'] = encodeBase64Url(okp.privateBytes);
        }
      case final OkpPublicKey okp:
        json['crv'] = okp.curve;
        json['x'] = encodeBase64Url(okp.publicBytes);
    }
    return json;
  }

  static DoseJson _filtered(
    DoseJson json, {
    required bool includePrivate,
  }) {
    final result = Map<String, Object?>.from(json);
    if (includePrivate) return result;

    result
      ..remove('d')
      ..remove('p')
      ..remove('q')
      ..remove('dp')
      ..remove('dq')
      ..remove('qi');
    if (result['kty'] != DoseKeyType.oct.name) result.remove('k');
    return result;
  }
}

DoseKey _keyFromJson(DoseJson json) {
  final ktyName = _requiredString(json, 'kty');
  final kty = DoseKeyType.fromName(ktyName);
  if (kty == null) {
    throw JWKInvalid('Unsupported JWK kty "$ktyName"');
  }

  final keyId = _optionalString(json, 'kid');
  final algorithm = _optionalString(json, 'alg');
  final use = _optionalString(json, 'use');
  final keyOps = _optionalStringSet(json, 'key_ops');
  final certificates = _optionalStringList(json, 'x5c');

  switch (kty) {
    case DoseKeyType.oct:
      return OctetKey(
        _requiredBytes(json, 'k'),
        keyId: keyId,
        algorithm: algorithm,
        use: use,
        keyOps: keyOps,
        certificates: certificates,
      );
    case DoseKeyType.rsa:
      final modulus = _requiredBigInt(json, 'n');
      final exponent = _requiredBigInt(json, 'e');
      if (!json.containsKey('d')) {
        return RsaPublicKey(
          modulus,
          exponent,
          keyId: keyId,
          algorithm: algorithm,
          use: use,
          keyOps: keyOps,
          certificates: certificates,
        );
      }
      return RsaPrivateKey(
        modulus,
        exponent,
        _requiredBigInt(json, 'd'),
        primeP: _optionalBigInt(json, 'p'),
        primeQ: _optionalBigInt(json, 'q'),
        exponentP: _optionalBigInt(json, 'dp'),
        exponentQ: _optionalBigInt(json, 'dq'),
        coefficient: _optionalBigInt(json, 'qi'),
        keyId: keyId,
        algorithm: algorithm,
        use: use,
        keyOps: keyOps,
        certificates: certificates,
      );
    case DoseKeyType.ec:
      final curve = _requiredString(json, 'crv');
      if (curve != 'P-256' && curve != 'P-384' && curve != 'P-521') {
        throw JWKInvalid('Unsupported EC curve "$curve"');
      }
      final size = curveCoordinateSize(curve);
      final x = _requiredEcInteger(json, 'x', size);
      final y = _requiredEcInteger(json, 'y', size);
      if (json.containsKey('d')) {
        final key = EcPrivateKey(
          curve,
          x,
          y,
          _requiredEcInteger(json, 'd', size),
          keyId: keyId,
          algorithm: algorithm,
          use: use,
          keyOps: keyOps,
          certificates: certificates,
        );
        validateEcPrivateKey(key);
        return key;
      }
      final key = EcPublicKey(
        curve,
        x,
        y,
        keyId: keyId,
        algorithm: algorithm,
        use: use,
        keyOps: keyOps,
        certificates: certificates,
      );
      validateEcPublicKey(key);
      return key;
    case DoseKeyType.okp:
      final curve = _requiredString(json, 'crv');
      if (curve != 'Ed25519' && curve != 'X25519') {
        throw JWKInvalid('Unsupported OKP curve "$curve"');
      }
      final publicBytes = _requiredBytes(json, 'x');
      if (json.containsKey('d')) {
        return OkpPrivateKey(
          curve,
          publicBytes,
          _requiredBytes(json, 'd'),
          keyId: keyId,
          algorithm: algorithm,
          use: use,
          keyOps: keyOps,
          certificates: certificates,
        );
      }
      return OkpPublicKey(
        curve,
        publicBytes,
        keyId: keyId,
        algorithm: algorithm,
        use: use,
        keyOps: keyOps,
        certificates: certificates,
      );
  }
}

String _requiredString(DoseJson json, String name) {
  final value = json[name];
  if (value is! String || value.isEmpty) {
    throw JWKInvalid('JWK "$name" must be a non-empty string');
  }
  return value;
}

String? _optionalString(DoseJson json, String name) {
  final value = json[name];
  if (value == null) return null;
  if (value is! String || value.isEmpty) {
    throw JWKInvalid('JWK "$name" must be a non-empty string');
  }
  return value;
}

Set<String>? _optionalStringSet(DoseJson json, String name) {
  final values = _optionalStringList(json, name);
  return values?.toSet();
}

List<String>? _optionalStringList(DoseJson json, String name) {
  final value = json[name];
  if (value == null) return null;
  if (value is! List<Object?> || value.any((entry) => entry is! String)) {
    throw JWKInvalid('JWK "$name" must be an array of strings');
  }
  return List<String>.from(value.cast<String>());
}

Uint8List _requiredBytes(DoseJson json, String name) {
  final value = _requiredString(json, name);
  try {
    return Uint8List.fromList(decodeBase64Url(value));
  } on FormatException catch (error) {
    throw JWKInvalid('JWK "$name" is not valid base64url: ${error.message}');
  }
}

BigInt _requiredBigInt(DoseJson json, String name) {
  final value = _requiredBytes(json, name);
  if (value.isEmpty) {
    throw JWKInvalid('JWK "$name" must not be empty');
  }
  return bigIntFromBytes(value);
}

BigInt _requiredEcInteger(DoseJson json, String name, int size) {
  final encoded = _requiredString(json, name);
  if (encoded.length != (size * 8 + 5) ~/ 6) {
    throw JWKInvalid('JWK "$name" must encode exactly $size bytes');
  }
  return bigIntFromBytes(_requiredBytes(json, name));
}

BigInt? _optionalBigInt(DoseJson json, String name) {
  if (!json.containsKey(name)) return null;
  return _requiredBigInt(json, name);
}

String _encodeBigInt(BigInt value) => encodeBase64Url(bigIntToBytes(value));

String _encodeCoordinate(BigInt value, String curve) {
  return encodeBase64Url(
    bigIntToFixedLength(value, curveCoordinateSize(curve)),
  );
}
