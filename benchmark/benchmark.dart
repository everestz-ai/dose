import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dart_jsonwebtoken/dart_jsonwebtoken.dart' as dart_jwt;
import 'package:dose/dose.dart' as dose;
import 'package:jose/jose.dart' as jose;

const _warmupMilliseconds = 300;
const _measureMilliseconds = 1500;

final _payload = <String, Object?>{
  'sub': 'user-123',
  'name': 'Benchmark User',
  'iat': 1700000000,
};

Object? _sink;

Future<void> main(List<String> args) async {
  final keysPath = args.isNotEmpty ? args[0] : 'benchmark/keys.json';
  final outputPath = args.length > 1 ? args[1] : 'benchmark/results_dart.json';
  final keys =
      jsonDecode(await File(keysPath).readAsString()) as Map<String, Object?>;

  final hmacSecret =
      (keys['hs256']! as Map<String, Object?>)['secret']! as String;
  final hmacBytes = utf8.encode(hmacSecret);
  final doseHmac = dose.OctetKey(hmacBytes);
  final dartHmac = dart_jwt.SecretKey(hmacSecret);

  final rs = keys['rs256']! as Map<String, Object?>;
  final es = keys['es256']! as Map<String, Object?>;

  final doseRsaPrivate = _dosePrivate(rs['privateJwk']);
  final doseRsaPublic = _dosePublic(rs['publicJwk']);
  final dartRsaPrivate = dart_jwt.RSAPrivateKey(rs['privatePem']! as String);
  final dartRsaPublic = dart_jwt.RSAPublicKey(rs['publicPem']! as String);

  final doseEcPrivate = _dosePrivate(es['privateJwk']);
  final doseEcPublic = _dosePublic(es['publicJwk']);
  final dartEcPrivate = dart_jwt.ECPrivateKey(es['privatePem']! as String);
  final dartEcPublic = dart_jwt.ECPublicKey(es['publicPem']! as String);

  final joseHmac = jose.JsonWebKey.fromJson({
    'kty': 'oct',
    'k': _base64Url(hmacBytes),
  });
  final joseHmacStore = jose.JsonWebKeyStore()..addKey(joseHmac);
  final joseRsaPrivate = _josePrivate(rs['privateJwk']);
  final joseRsaPublic = _josePublic(rs['publicJwk']);
  final joseRsaVerifyStore = jose.JsonWebKeyStore()..addKey(joseRsaPublic);
  final joseEcPrivate = _josePrivate(es['privateJwk']);
  final joseEcPublic = _josePublic(es['publicJwk']);
  final joseEcVerifyStore = jose.JsonWebKeyStore()..addKey(joseEcPublic);

  final hsToken = (keys['hs256']! as Map<String, Object?>)['token']! as String;
  final rsToken = rs['token']! as String;
  final esToken = es['token']! as String;

  // Fail fast if any library cannot verify the shared token.
  await dose.jwtVerify(hsToken, key: doseHmac);
  await dose.jwtVerify(rsToken, key: doseRsaPublic);
  await dose.jwtVerify(esToken, key: doseEcPublic);
  dart_jwt.JWT.verify(hsToken, dartHmac);
  dart_jwt.JWT.verify(rsToken, dartRsaPublic);
  dart_jwt.JWT.verify(esToken, dartEcPublic);
  await jose.JsonWebToken.decodeAndVerify(hsToken, joseHmacStore);
  await jose.JsonWebToken.decodeAndVerify(rsToken, joseRsaVerifyStore);
  await jose.JsonWebToken.decodeAndVerify(esToken, joseEcVerifyStore);

  final results = <Map<String, Object?>>[];

  Future<void> record(
    String library,
    String algorithm,
    String operation,
    FutureOr<void> Function() operationFn,
  ) async {
    final result = await _measure(library, algorithm, operation, operationFn);
    results.add(result);
    stdout.writeln(_format(result));
  }

  await record('dose', 'HS256', 'sign', () async {
    _sink = await dose.Jwt.sign(
      Map<String, Object?>.from(_payload),
      key: doseHmac,
      algorithm: dose.JwsAlgorithm.hs256,
    );
  });
  await record('dose', 'HS256', 'verify', () async {
    _sink = await dose.jwtVerify(hsToken, key: doseHmac);
  });

  await record('dose', 'RS256', 'sign', () async {
    _sink = await dose.Jwt.sign(
      Map<String, Object?>.from(_payload),
      key: doseRsaPrivate,
      algorithm: dose.JwsAlgorithm.rs256,
    );
  });
  await record('dose', 'RS256', 'verify', () async {
    _sink = await dose.jwtVerify(rsToken, key: doseRsaPublic);
  });

  await record('dose', 'ES256', 'sign', () async {
    _sink = await dose.Jwt.sign(
      Map<String, Object?>.from(_payload),
      key: doseEcPrivate,
      algorithm: dose.JwsAlgorithm.es256,
    );
  });
  await record('dose', 'ES256', 'verify', () async {
    _sink = await dose.jwtVerify(esToken, key: doseEcPublic);
  });

  await record('jose', 'HS256', 'sign', () {
    _sink = _joseSign(joseHmac, 'HS256');
  });
  await record('jose', 'HS256', 'verify', () async {
    _sink = await jose.JsonWebToken.decodeAndVerify(hsToken, joseHmacStore);
  });

  await record('jose', 'RS256', 'sign', () {
    _sink = _joseSign(joseRsaPrivate, 'RS256');
  });
  await record('jose', 'RS256', 'verify', () async {
    _sink = await jose.JsonWebToken.decodeAndVerify(
      rsToken,
      joseRsaVerifyStore,
    );
  });

  await record('jose', 'ES256', 'sign', () {
    _sink = _joseSign(joseEcPrivate, 'ES256');
  });
  await record('jose', 'ES256', 'verify', () async {
    _sink = await jose.JsonWebToken.decodeAndVerify(esToken, joseEcVerifyStore);
  });

  await record('dart_jsonwebtoken', 'HS256', 'sign', () {
    _sink = dart_jwt
        .JWT(Map<String, dynamic>.from(_payload))
        .sign(dartHmac, noIssueAt: true);
  });
  await record('dart_jsonwebtoken', 'HS256', 'verify', () {
    _sink = dart_jwt.JWT.verify(hsToken, dartHmac);
  });

  await record('dart_jsonwebtoken', 'RS256', 'sign', () {
    _sink = dart_jwt
        .JWT(Map<String, dynamic>.from(_payload))
        .sign(
          dartRsaPrivate,
          algorithm: dart_jwt.JWTAlgorithm.RS256,
          noIssueAt: true,
        );
  });
  await record('dart_jsonwebtoken', 'RS256', 'verify', () {
    _sink = dart_jwt.JWT.verify(rsToken, dartRsaPublic);
  });

  await record('dart_jsonwebtoken', 'ES256', 'sign', () {
    _sink = dart_jwt
        .JWT(Map<String, dynamic>.from(_payload))
        .sign(
          dartEcPrivate,
          algorithm: dart_jwt.JWTAlgorithm.ES256,
          noIssueAt: true,
        );
  });
  await record('dart_jsonwebtoken', 'ES256', 'verify', () {
    _sink = dart_jwt.JWT.verify(esToken, dartEcPublic);
  });

  await File(
    outputPath,
  ).writeAsString('${const JsonEncoder.withIndent('  ').convert(results)}\n');
  if (_sink == null) {
    throw StateError('Benchmark operations were optimized away');
  }
}

dose.DoseKey _dosePrivate(Object? jwk) {
  return dose.Jwk.fromJson(Map<String, Object?>.from(jwk! as Map)).toKey();
}

dose.DoseKey _dosePublic(Object? jwk) {
  return dose.Jwk.fromJson(Map<String, Object?>.from(jwk! as Map)).toKey();
}

jose.JsonWebKey _josePrivate(Object? jwk) {
  return jose.JsonWebKey.fromJson(Map<String, dynamic>.from(jwk! as Map));
}

jose.JsonWebKey _josePublic(Object? jwk) {
  return jose.JsonWebKey.fromJson(Map<String, dynamic>.from(jwk! as Map));
}

String _joseSign(jose.JsonWebKey key, String algorithm) {
  final builder = jose.JsonWebSignatureBuilder()
    ..jsonContent = _payload
    ..setProtectedHeader('typ', 'JWT')
    ..addRecipient(key, algorithm: algorithm);
  return builder.build().toCompactSerialization();
}

String _base64Url(List<int> bytes) {
  return base64Url.encode(bytes).replaceAll('=', '');
}

Future<Map<String, Object?>> _measure(
  String library,
  String algorithm,
  String operation,
  FutureOr<void> Function() operationFn,
) async {
  // Warm up the JIT, inline caches, and library internals.
  final warmup = Stopwatch()..start();
  while (warmup.elapsedMilliseconds < _warmupMilliseconds) {
    await operationFn();
  }

  final stopwatch = Stopwatch()..start();
  var iterations = 0;
  while (stopwatch.elapsedMilliseconds < _measureMilliseconds) {
    await operationFn();
    iterations++;
  }
  stopwatch.stop();

  final elapsedUs = stopwatch.elapsedMicroseconds;
  return {
    'library': library,
    'algorithm': algorithm,
    'operation': operation,
    'iterations': iterations,
    'elapsed_us': elapsedUs,
    'avg_us': elapsedUs / iterations,
    'ops_per_second': iterations * 1000000 / elapsedUs,
  };
}

String _format(Map<String, Object?> result) {
  final avg = (result['avg_us']! as double).toStringAsFixed(2).padLeft(10);
  final ops = (result['ops_per_second']! as double).round().toString().padLeft(
    12,
  );
  final iterations = result['iterations'].toString().padLeft(10);
  return '${result['library'].toString().padRight(20)} '
      '${result['algorithm'].toString().padRight(7)} '
      '${result['operation'].toString().padRight(7)} '
      'iterations=$iterations avg_us=$avg ops/s=$ops';
}
