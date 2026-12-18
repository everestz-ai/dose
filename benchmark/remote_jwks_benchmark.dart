import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dose/dose.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

const _keyCounts = [1, 10, 100, 1000];

Object? _sink;

Future<void> main(List<String> args) async {
  final outputPath = args.isNotEmpty
      ? args[0]
      : 'benchmark/remote_jwks_results.json';

  final pair = await generateKeyPair(JwsAlgorithm.es256, keyId: 'key-0');
  final baseJwk = Jwk.fromKey(pair.publicKey).toJson();
  final token = await Jwt.sign(
    {'sub': 'benchmark-user'},
    key: pair.privateKey,
    algorithm: JwsAlgorithm.es256,
    header: {'kid': 'key-0'},
  );

  final results = <String, Object?>{
    'timestamp': DateTime.now().toUtc().toIso8601String(),
    'transport': 'MockClient (CPU only; network and TLS excluded)',
    'cold': <Map<String, Object?>>[],
    'warm': <Map<String, Object?>>[],
  };

  stdout.writeln(
    'Remote JWKS benchmark (mock HTTP transport, median of 5 batches)',
  );
  stdout.writeln(
    'keys | cold fetch+parse us/op | warm resolve us/op | warm ops/s',
  );
  stdout.writeln(
    '-----+------------------------+--------------------+-----------',
  );

  for (final count in _keyCounts) {
    final body = _jwksBody(baseJwk, count);
    final header = <String, Object?>{'alg': 'ES256', 'kid': 'key-${count - 1}'};

    final coldMicros = await _microsPerOp(
      () async {
        final jwks = RemoteJwks(
          Uri.parse('https://issuer.example/jwks.json'),
          client: MockClient((_) async => http.Response(body, 200)),
        );
        _sink = await jwks.resolveKey(header, '');
        jwks.close();
      },
      warmup: 20,
      iterations: 200,
    );

    final warmJwks = RemoteJwks(
      Uri.parse('https://issuer.example/jwks.json'),
      client: MockClient((_) async => http.Response(body, 200)),
    );
    await warmJwks.resolveKey(header, '');
    final warmMicros = await _microsPerOp(
      () async {
        _sink = await warmJwks.resolveKey(header, '');
      },
      warmup: 200,
      iterations: 2000,
    );
    warmJwks.close();

    (results['cold']! as List<Map<String, Object?>>).add({
      'keys': count,
      'microseconds_per_op': coldMicros,
    });
    (results['warm']! as List<Map<String, Object?>>).add({
      'keys': count,
      'microseconds_per_op': warmMicros,
      'ops_per_second': 1e6 / warmMicros,
    });

    stdout.writeln(
      '${count.toString().padLeft(4)} | '
      '${coldMicros.toStringAsFixed(2).padLeft(22)} | '
      '${warmMicros.toStringAsFixed(2).padLeft(18)} | '
      '${(1e6 / warmMicros).toStringAsFixed(0)}',
    );
  }

  final verifierJwks = RemoteJwks(
    Uri.parse('https://issuer.example/jwks.json'),
    client: MockClient((_) async => http.Response(_jwksBody(baseJwk, 1), 200)),
  );
  await verifierJwks.resolveKey({'alg': 'ES256'}, '');

  final resolverMicros = await _microsPerOp(
    () async {
      _sink = await jwtVerify(
        token,
        algorithms: {JwsAlgorithm.es256},
        keyResolver: verifierJwks.resolveKey,
      );
    },
    warmup: 100,
    iterations: 1000,
  );
  verifierJwks.close();

  final staticKeyMicros = await _microsPerOp(
    () async {
      _sink = await jwtVerify(
        token,
        algorithms: {JwsAlgorithm.es256},
        key: pair.publicKey,
      );
    },
    warmup: 100,
    iterations: 1000,
  );

  results['end_to_end'] = {
    'jwt_verify_remote_jwks_us_per_op': resolverMicros,
    'jwt_verify_static_key_us_per_op': staticKeyMicros,
    'resolver_overhead_us_per_op': resolverMicros - staticKeyMicros,
  };

  stdout.writeln();
  stdout.writeln(
    'jwtVerify with warm RemoteJwks: '
    '${resolverMicros.toStringAsFixed(2)} us/op',
  );
  stdout.writeln(
    'jwtVerify with static key:       '
    '${staticKeyMicros.toStringAsFixed(2)} us/op',
  );
  stdout.writeln(
    'resolver overhead:               '
    '${(resolverMicros - staticKeyMicros).toStringAsFixed(2)} us/op',
  );

  var concurrentRequests = 0;
  final concurrentJwks = RemoteJwks(
    Uri.parse('https://issuer.example/jwks.json'),
    client: MockClient((_) async {
      concurrentRequests++;
      await Future<void>.delayed(const Duration(milliseconds: 10));
      return http.Response(_jwksBody(baseJwk, 10), 200);
    }),
  );
  final stopwatch = Stopwatch()..start();
  await Future.wait([
    for (var i = 0; i < 100; i++)
      concurrentJwks.resolveKey({'alg': 'ES256', 'kid': 'key-9'}, ''),
  ]);
  stopwatch.stop();
  concurrentJwks.close();

  results['single_flight'] = {
    'concurrent_resolutions': 100,
    'http_requests': concurrentRequests,
    'elapsed_milliseconds': stopwatch.elapsedMilliseconds,
  };

  stdout.writeln();
  stdout.writeln(
    '100 concurrent cold resolutions: '
    '${stopwatch.elapsedMilliseconds} ms, $concurrentRequests HTTP request',
  );

  await File(outputPath)
      .writeAsString(const JsonEncoder.withIndent('  ').convert(results));
  stdout.writeln();
  stdout.writeln('Results written to $outputPath');
}

String _jwksBody(Map<String, Object?> baseJwk, int count) {
  return jsonEncode({
    'keys': [
      for (var i = 0; i < count; i++) {...baseJwk, 'kid': 'key-$i'},
    ],
  });
}

Future<double> _microsPerOp(
  Future<void> Function() operation, {
  required int warmup,
  required int iterations,
}) async {
  for (var i = 0; i < warmup; i++) {
    await operation();
  }

  final samples = <double>[];
  for (var batch = 0; batch < 5; batch++) {
    final stopwatch = Stopwatch()..start();
    for (var i = 0; i < iterations; i++) {
      await operation();
    }
    stopwatch.stop();
    samples.add(stopwatch.elapsedMicroseconds / iterations);
  }
  samples.sort();
  return samples[samples.length ~/ 2];
}
