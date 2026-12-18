import 'dart:convert';

import 'package:dose/dose.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';

void main() {
  group('RemoteJwks', () {
    test('resolves a key by kid and verifies an ES256 token', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256, keyId: 'ec-1');
      final jwks = _remote(
        MockClient((request) async {
          expect(request.headers['accept'], 'application/json');
          return _jwksResponse([pair.publicKey]);
        }),
      );
      final token = await Jwt.sign(
        {'sub': 'user'},
        key: pair.privateKey,
        algorithm: JwsAlgorithm.es256,
        header: {'kid': 'ec-1'},
      );

      final result = await jwtVerify(
        token,
        algorithms: {JwsAlgorithm.es256},
        keyResolver: jwks.resolveKey,
      );

      expect(result.payload['sub'], 'user');
    });

    test('resolves an RSA key and verifies an RS256 token', () async {
      final pair = await generateKeyPair(JwsAlgorithm.rs256, keyId: 'rsa-1');
      final jwks = _remote(
        MockClient(
          (_) async => _jwksResponse([pair.publicKey]),
        ),
      );
      final token = await Jwt.sign(
        {'sub': 'rsa-user'},
        key: pair.privateKey,
        algorithm: JwsAlgorithm.rs256,
        header: {'kid': 'rsa-1'},
      );

      final result = await jwtVerify(
        token,
        algorithms: {JwsAlgorithm.rs256},
        keyResolver: jwks.resolveKey,
      );

      expect(result.payload['sub'], 'rsa-user');
    });

    test('caches the key set across resolutions', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256, keyId: 'ec-1');
      var requests = 0;
      final jwks = _remote(
        MockClient((_) async {
          requests++;
          return _jwksResponse([pair.publicKey]);
        }),
      );

      await jwks.resolveKey({'alg': 'ES256'}, '');
      await jwks.resolveKey({'alg': 'ES256'}, '');

      expect(requests, 1);
    });

    test('refreshes on an unknown kid and finds a rotated key', () async {
      final first = await generateKeyPair(JwsAlgorithm.es256, keyId: 'first');
      final second = await generateKeyPair(JwsAlgorithm.es256, keyId: 'second');
      var requests = 0;
      final jwks = _remote(
        MockClient((_) async {
          requests++;
          return _jwksResponse(
            requests == 1
                ? [first.publicKey]
                : [first.publicKey, second.publicKey],
          );
        }),
        minRefreshInterval: Duration.zero,
      );
      final token = await Jwt.sign(
        {'sub': 'user'},
        key: second.privateKey,
        algorithm: JwsAlgorithm.es256,
        header: {'kid': 'second'},
      );

      final key = await jwks.resolveKey(
        {'alg': 'ES256', 'kid': 'second'},
        token,
      );

      expect(key.keyId, 'second');
      expect(requests, 2);
    });

    test('throws JWKSNoMatchingKey when a kid is still unknown', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256, keyId: 'ec-1');
      var requests = 0;
      final jwks = _remote(
        MockClient((_) async {
          requests++;
          return _jwksResponse([pair.publicKey]);
        }),
        minRefreshInterval: Duration.zero,
      );

      await expectLater(
        jwks.resolveKey({'alg': 'ES256', 'kid': 'missing'}, ''),
        throwsA(isA<JWKSNoMatchingKey>()),
      );
      expect(requests, 2);
    });

    test('does not refresh on an unknown kid during the cooldown', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256, keyId: 'ec-1');
      var requests = 0;
      final jwks = _remote(
        MockClient((_) async {
          requests++;
          return _jwksResponse([pair.publicKey]);
        }),
      );

      await expectLater(
        jwks.resolveKey({'alg': 'ES256', 'kid': 'missing'}, ''),
        throwsA(isA<JWKSNoMatchingKey>()),
      );
      expect(requests, 1);
    });

    test('throws JWKSMultipleMatchingKeys when no kid is present', () async {
      final first = await generateKeyPair(JwsAlgorithm.es256);
      final second = await generateKeyPair(JwsAlgorithm.es256);
      final jwks = _remote(
        MockClient(
          (_) async => _jwksResponse([first.publicKey, second.publicKey]),
        ),
      );

      await expectLater(
        jwks.resolveKey({'alg': 'ES256'}, ''),
        throwsA(isA<JWKSMultipleMatchingKeys>()),
      );
    });

    test('ignores keys with incompatible metadata or key type', () async {
      final ec = await generateKeyPair(JwsAlgorithm.es256);
      final rsa = await generateKeyPair(JwsAlgorithm.rs256);
      final public = ec.publicKey as EcPublicKey;
      final keys = [
        EcPublicKey(
          public.curve,
          public.x,
          public.y,
          keyId: 'enc',
          use: 'enc',
        ),
        EcPublicKey(
          public.curve,
          public.x,
          public.y,
          keyId: 'wrong-alg',
          algorithm: 'ES384',
        ),
        EcPublicKey(
          public.curve,
          public.x,
          public.y,
          keyId: 'sign-only',
          keyOps: {'sign'},
        ),
        EcPublicKey(
          public.curve,
          public.x,
          public.y,
          keyId: 'good',
        ),
        RsaPublicKey(
          (rsa.publicKey as RsaPublicKey).modulus,
          (rsa.publicKey as RsaPublicKey).exponent,
          keyId: 'rsa',
        ),
      ];
      final jwks = _remote(
        MockClient(
          (_) async => http.Response(
            jsonEncode({
              'keys': [for (final key in keys) Jwk.fromKey(key).toJson()],
            }),
            200,
          ),
        ),
      );

      final key = await jwks.resolveKey({'alg': 'ES256'}, '');

      expect(key.keyId, 'good');
    });

    test('rejects a JWKS containing private key material', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256);
      final jwks = _remote(
        MockClient(
          (_) async => http.Response(
            jsonEncode({
              'keys': [
                Jwk.fromKey(pair.privateKey).toJson(includePrivate: true),
              ],
            }),
            200,
          ),
        ),
      );

      await expectLater(
        jwks.resolveKey({'alg': 'ES256'}, ''),
        throwsA(isA<JWKSInvalid>()),
      );
    });

    test('rejects a JWKS containing a symmetric key', () async {
      final jwks = _remote(
        MockClient(
          (_) async => http.Response(
            jsonEncode({
              'keys': [
                Jwk.fromKey(OctetKey(List<int>.filled(32, 7))).toJson(),
              ],
            }),
            200,
          ),
        ),
      );

      await expectLater(
        jwks.resolveKey({'alg': 'HS256'}, ''),
        throwsA(isA<JWKSInvalid>()),
      );
    });

    test('throws JWKSInvalid for non-2xx responses', () async {
      final jwks = _remote(
        MockClient((_) async => http.Response('nope', 503)),
      );

      await expectLater(
        jwks.resolveKey({'alg': 'ES256'}, ''),
        throwsA(isA<JWKSInvalid>()),
      );
    });

    test('throws JWKSInvalid for malformed JSON', () async {
      final jwks = _remote(
        MockClient((_) async => http.Response('not json', 200)),
      );

      await expectLater(
        jwks.resolveKey({'alg': 'ES256'}, ''),
        throwsA(isA<JWKSInvalid>()),
      );
    });

    test('throws JWKSInvalid for a malformed key set', () async {
      final documents = <Object?>[
        <Object?>[],
        {'keys': 'not-an-array'},
        {
          'keys': <Object?>[42],
        },
        {
          'keys': <Object?>[
            {'kty': 'unsupported'},
          ],
        },
      ];

      for (final document in documents) {
        final jwks = _remote(
          MockClient(
            (_) async => http.Response(jsonEncode(document), 200),
          ),
        );
        await expectLater(
          jwks.resolveKey({'alg': 'ES256'}, ''),
          throwsA(isA<JWKSInvalid>()),
        );
      }
    });

    test('throws JWKSInvalid when the response is too large', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256);
      final jwks = _remote(
        MockClient((_) async => _jwksResponse([pair.publicKey])),
        maxResponseBytes: 16,
      );

      await expectLater(
        jwks.resolveKey({'alg': 'ES256'}, ''),
        throwsA(isA<JWKSInvalid>()),
      );
    });

    test('throws JWKSTimeout when the endpoint is slow', () async {
      final jwks = _remote(
        MockClient((_) async {
          await Future<void>.delayed(const Duration(milliseconds: 100));
          return http.Response('{}', 200);
        }),
        timeout: const Duration(milliseconds: 10),
      );

      await expectLater(
        jwks.resolveKey({'alg': 'ES256'}, ''),
        throwsA(isA<JWKSTimeout>()),
      );
    });

    test('rejects non-HTTPS endpoints by default', () {
      expect(
        () => RemoteJwks(Uri.parse('http://issuer.example/jwks.json')),
        throwsArgumentError,
      );
    });

    test('allows HTTP when allowInsecureHttp is true', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256, keyId: 'ec-1');
      final jwks = _remote(
        MockClient((_) async => _jwksResponse([pair.publicKey])),
        uri: Uri.parse('http://localhost/jwks.json'),
        allowInsecureHttp: true,
      );

      final key = await jwks.resolveKey({'alg': 'ES256', 'kid': 'ec-1'}, '');

      expect(key.keyId, 'ec-1');
    });

    test('concurrent resolutions share one in-flight request', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256, keyId: 'ec-1');
      var requests = 0;
      final jwks = _remote(
        MockClient((_) async {
          requests++;
          await Future<void>.delayed(const Duration(milliseconds: 50));
          return _jwksResponse([pair.publicKey]);
        }),
      );

      final keys = await Future.wait([
        jwks.resolveKey({'alg': 'ES256', 'kid': 'ec-1'}, ''),
        jwks.resolveKey({'alg': 'ES256', 'kid': 'ec-1'}, ''),
      ]);

      expect(requests, 1);
      expect(keys.map((key) => key.keyId), ['ec-1', 'ec-1']);
    });
  });
}

RemoteJwks _remote(
  http.Client client, {
  Uri? uri,
  Duration? timeout,
  Duration? cacheMaxAge,
  Duration? minRefreshInterval,
  int? maxResponseBytes,
  bool allowInsecureHttp = false,
}) {
  final jwks = RemoteJwks(
    uri ?? Uri.parse('https://issuer.example/jwks.json'),
    client: client,
    timeout: timeout ?? const Duration(seconds: 5),
    cacheMaxAge: cacheMaxAge ?? const Duration(minutes: 10),
    minRefreshInterval: minRefreshInterval ?? const Duration(seconds: 30),
    maxResponseBytes: maxResponseBytes ?? 1024 * 1024,
    allowInsecureHttp: allowInsecureHttp,
  );
  addTearDown(jwks.close);
  return jwks;
}

http.Response _jwksResponse(Iterable<DoseKey> keys) {
  return http.Response(
    jsonEncode({
      'keys': [for (final key in keys) Jwk.fromKey(key).toJson()],
    }),
    200,
    headers: {'content-type': 'application/json'},
  );
}
