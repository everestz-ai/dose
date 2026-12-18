import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dose/dose.dart' as dose;
import 'package:jose/jose.dart' as jose;

const _warmupMilliseconds = 300;
const _measureMilliseconds = 1500;

final String _payloadText = jsonEncode({
  'sub': 'user-123',
  'name': 'Benchmark User',
  'iat': 1700000000,
});
final Uint8List _payload = utf8.encode(_payloadText);

Object? _sink;

Future<void> main(List<String> args) async {
  final keysPath = args.isNotEmpty ? args[0] : 'benchmark/keys.json';
  final outputPath = args.length > 1 ? args[1] : 'benchmark/results_jwe.json';
  final markdownPath = args.length > 2 ? args[2] : 'benchmark/RESULTS_JWE.md';
  final keys =
      jsonDecode(await File(keysPath).readAsString()) as Map<String, Object?>;

  final secret = utf8.encode(
    (keys['hs256']! as Map<String, Object?>)['secret']! as String,
  );
  final key16 = Uint8List.fromList(secret.sublist(0, 16));
  final key32 = Uint8List.fromList(secret);
  final key64 = Uint8List.fromList([...secret, ...secret]);

  final rsa = keys['rs256']! as Map<String, Object?>;
  final doseRsaPublic = _doseKey(rsa['publicJwk']);
  final doseRsaPrivate = _doseKey(rsa['privateJwk']);
  final joseRsaPublic = _joseKey(rsa['publicJwk']);
  final joseRsaPrivate = _joseKey(rsa['privateJwk']);

  final cases = <_JweCase>[
    _JweCase(
      name: 'dir+A128GCM',
      algorithm: dose.JweAlgorithm.dir,
      encryption: dose.JweEncryption.a128gcm,
      joseAlgorithm: 'dir',
      joseEncryption: 'A128GCM',
      doseKey: dose.OctetKey(key16),
      joseKey: _joseOct(key16),
      joseDecryptKey: _joseOct(key16),
      doseDecryptKey: dose.OctetKey(key16),
    ),
    _JweCase(
      name: 'dir+A128CBC-HS256',
      algorithm: dose.JweAlgorithm.dir,
      encryption: dose.JweEncryption.a128cbcHs256,
      joseAlgorithm: 'dir',
      joseEncryption: 'A128CBC-HS256',
      doseKey: dose.OctetKey(key32),
      joseKey: _joseOct(key32),
      joseDecryptKey: _joseOct(key32),
      doseDecryptKey: dose.OctetKey(key32),
    ),
    _JweCase(
      name: 'A256KW+A256GCM',
      algorithm: dose.JweAlgorithm.a256kw,
      encryption: dose.JweEncryption.a256gcm,
      joseAlgorithm: 'A256KW',
      joseEncryption: 'A256GCM',
      doseKey: dose.OctetKey(key32),
      joseKey: _joseOct(key32),
      joseDecryptKey: _joseOct(key32),
      doseDecryptKey: dose.OctetKey(key32),
    ),
    _JweCase(
      name: 'RSA-OAEP-256+A256GCM',
      algorithm: dose.JweAlgorithm.rsaOaep256,
      encryption: dose.JweEncryption.a256gcm,
      joseAlgorithm: 'RSA-OAEP-256',
      joseEncryption: 'A256GCM',
      doseKey: doseRsaPublic,
      joseKey: joseRsaPublic,
      joseDecryptKey: joseRsaPrivate,
      doseDecryptKey: doseRsaPrivate,
    ),
    _JweCase(
      name: 'RSA-OAEP+A128CBC-HS256',
      algorithm: dose.JweAlgorithm.rsaOaep,
      encryption: dose.JweEncryption.a128cbcHs256,
      joseAlgorithm: 'RSA-OAEP',
      joseEncryption: 'A128CBC-HS256',
      doseKey: doseRsaPublic,
      joseKey: joseRsaPublic,
      joseDecryptKey: joseRsaPrivate,
      doseDecryptKey: doseRsaPrivate,
    ),
  ];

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

  for (final testCase in cases) {
    final doseToken = await dose.Jwe.encrypt(
      _payload,
      key: testCase.doseKey,
      algorithm: testCase.algorithm,
      encryption: testCase.encryption,
    );
    final joseToken = _joseEncrypt(testCase);

    // Fail fast if either implementation cannot read the other's tokens.
    final joseDecryptStore = jose.JsonWebKeyStore()
      ..addKey(testCase.joseDecryptKey);
    await _joseDecrypt(
      doseToken,
      joseDecryptStore,
      algorithm: testCase.joseAlgorithm,
    );
    await dose.Jwe.decrypt(
      joseToken,
      key: testCase.doseDecryptKey,
      algorithms: {testCase.algorithm},
      encryptions: {testCase.encryption},
    );

    await record('dose', testCase.name, 'encrypt', () async {
      _sink = await dose.Jwe.encrypt(
        _payload,
        key: testCase.doseKey,
        algorithm: testCase.algorithm,
        encryption: testCase.encryption,
      );
    });
    await record('dose', testCase.name, 'decrypt', () async {
      _sink = await dose.Jwe.decrypt(
        doseToken,
        key: testCase.doseDecryptKey,
        algorithms: {testCase.algorithm},
        encryptions: {testCase.encryption},
      );
    });
    await record('jose', testCase.name, 'encrypt', () {
      _sink = _joseEncrypt(testCase);
    });
    await record('jose', testCase.name, 'decrypt', () async {
      _sink = await _joseDecrypt(
        doseToken,
        joseDecryptStore,
        algorithm: testCase.joseAlgorithm,
      );
    });
  }

  await File(
    outputPath,
  ).writeAsString('${const JsonEncoder.withIndent('  ').convert(results)}\n');
  await File(markdownPath).writeAsString(_markdown(results));
  if (_sink == null) {
    throw StateError('Benchmark operations were optimized away');
  }
}

String _joseEncrypt(_JweCase testCase) {
  final builder = jose.JsonWebEncryptionBuilder()
    ..stringContent = _payloadText
    ..encryptionAlgorithm = testCase.joseEncryption
    ..addRecipient(testCase.joseKey, algorithm: testCase.joseAlgorithm);
  return builder.build().toCompactSerialization();
}

Future<List<int>> _joseDecrypt(
  String token,
  jose.JsonWebKeyStore keyStore, {
  required String algorithm,
}) async {
  final jwe = jose.JsonWebEncryption.fromCompactSerialization(token);
  final payload = await jwe.getPayload(
    keyStore,
    allowedAlgorithms: [algorithm],
  );
  return payload.data;
}

dose.DoseKey _doseKey(Object? jwk) {
  return dose.Jwk.fromJson(Map<String, Object?>.from(jwk! as Map)).toKey();
}

jose.JsonWebKey _joseKey(Object? jwk) {
  return jose.JsonWebKey.fromJson(Map<String, dynamic>.from(jwk! as Map));
}

jose.JsonWebKey _joseOct(List<int> bytes) {
  return jose.JsonWebKey.fromJson({
    'kty': 'oct',
    'k': base64Url.encode(bytes).replaceAll('=', ''),
  });
}

Future<Map<String, Object?>> _measure(
  String library,
  String algorithm,
  String operation,
  FutureOr<void> Function() operationFn,
) async {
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
  return '${result['library'].toString().padRight(8)} '
      '${result['algorithm'].toString().padRight(24)} '
      '${result['operation'].toString().padRight(8)} '
      'iterations=$iterations avg_us=$avg ops/s=$ops';
}

String _markdown(List<Map<String, Object?>> results) {
  final algorithms = results.map((r) => r['algorithm']!).toSet().toList();
  final lines = <String>[
    '# JWE Benchmark Results',
    '',
    'Generated by `jwe_benchmark.dart`. Warm-key, AOT, 1.5 seconds per operation.',
    '',
    '| Algorithm | Operation | dose ops/s | jose ops/s | dose / jose |',
    '|---|---|---:|---:|---:|',
  ];
  for (final algorithm in algorithms) {
    for (final operation in ['encrypt', 'decrypt']) {
      final dose = results.firstWhere(
        (r) =>
            r['library'] == 'dose' &&
            r['algorithm'] == algorithm &&
            r['operation'] == operation,
      );
      final jose = results.firstWhere(
        (r) =>
            r['library'] == 'jose' &&
            r['algorithm'] == algorithm &&
            r['operation'] == operation,
      );
      final doseOps = (dose['ops_per_second']! as double).round();
      final joseOps = (jose['ops_per_second']! as double).round();
      lines.add(
        '| $algorithm | $operation | ${doseOps.toStringAsFixed(0)} | '
        '${joseOps.toStringAsFixed(0)} | '
        '${(doseOps / joseOps).toStringAsFixed(2)}x |',
      );
    }
  }
  lines.addAll([
    '',
    '`jose` is the Dart package from pub.dev.',
    'Results vary by hardware, runtime, and benchmark duration.',
    '',
  ]);
  return lines.join('\n');
}

final class _JweCase {
  const new({
    required this.name,
    required this.algorithm,
    required this.encryption,
    required this.joseAlgorithm,
    required this.joseEncryption,
    required this.doseKey,
    required this.joseKey,
    required this.joseDecryptKey,
    required this.doseDecryptKey,
  });

  final String name;
  final dose.JweAlgorithm algorithm;
  final dose.JweEncryption encryption;
  final String joseAlgorithm;
  final String joseEncryption;
  final dose.DoseKey doseKey;
  final jose.JsonWebKey joseKey;
  final jose.JsonWebKey joseDecryptKey;
  final dose.DoseKey doseDecryptKey;
}
