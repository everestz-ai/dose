import 'dart:convert';

import 'package:dose/dose.dart';
import 'package:test/test.dart';

void main() {
  group('base64url', () {
    test('round-trips bytes', () {
      final bytes = List<int>.generate(256, (index) => index);
      expect(decodeBase64Url(encodeBase64Url(bytes)), bytes);
    });

    test('rejects padded input', () {
      expect(() => decodeBase64Url('YQ=='), throwsFormatException);
    });
  });

  group('JWT HS256', () {
    final key = OctetKey(utf8.encode('your-256-bit-secret'));

    test('verifies the standard jwt.io example', () async {
      const token =
          'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
          'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiw'
          'iaWF0IjoxNTE2MjM5MDIyfQ.'
          'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

      final result = await jwtVerify(token, key: key);

      expect(result.payload['sub'], '1234567890');
      expect(result.payload['name'], 'John Doe');
      expect(result.protectedHeader['alg'], 'HS256');
    });

    test('signs the same token deterministically', () async {
      final token = await Jwt.sign(
        {
          'sub': '1234567890',
          'name': 'John Doe',
          'iat': 1516239022,
        },
        key: key,
        algorithm: JwsAlgorithm.hs256,
      );

      expect(
        token,
        'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.'
        'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiw'
        'iaWF0IjoxNTE2MjM5MDIyfQ.'
        'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      );
    });

    test('rejects a tampered token', () async {
      final token = await Jwt.sign(
        {'sub': 'user'},
        key: key,
        algorithm: JwsAlgorithm.hs256,
      );
      final parts = token.split('.');
      final tampered = '${parts[0]}.${parts[1]}.${parts[2].substring(1)}A';

      await expectLater(
        jwtVerify(tampered, key: key),
        throwsA(isA<JWSSignatureVerificationFailed>()),
      );
    });

    test('validates expiration', () async {
      final token = await JwtClaimsBuilder({'sub': 'user'})
          .setExpirationTime(
            DateTime.now().subtract(const Duration(minutes: 1)),
          )
          .sign(
            key,
            algorithm: JwsAlgorithm.hs256,
          );

      await expectLater(
        jwtVerify(token, key: key),
        throwsA(isA<JWTExpired>()),
      );
    });

    test('requires configured claims', () async {
      final token = await Jwt.sign(
        {'sub': 'user'},
        key: key,
        algorithm: JwsAlgorithm.hs256,
      );

      await expectLater(
        jwtVerify(token, key: key, audience: 'my-api'),
        throwsA(isA<JWTClaimValidationFailed>()),
      );
    });

    test('rejects an algorithm outside the allowlist', () async {
      final token = await Jwt.sign(
        {'sub': 'user'},
        key: key,
        algorithm: JwsAlgorithm.hs256,
      );

      await expectLater(
        jwtVerify(
          token,
          key: key,
          algorithms: {JwsAlgorithm.hs512},
        ),
        throwsA(isA<DoseAlgNotAllowed>()),
      );
    });
  });

  group('JWK', () {
    test('round-trips an octet key', () {
      final jwk = Jwk.fromKey(
        OctetKey(
          utf8.encode('secret'),
          keyId: 'key-1',
          algorithm: 'HS256',
          use: 'sig',
        ),
      );
      final json = jwk.toJson();
      final parsed = Jwk.fromJson(json).toKey();

      expect(parsed, isA<OctetKey>());
      expect((parsed as OctetKey).bytes, utf8.encode('secret'));
      expect(parsed.keyId, 'key-1');
      expect(parsed.algorithm, 'HS256');
    });
  });

  group('ECDSA', () {
    test('signs and verifies P-256 JWTs', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256);
      final token = await Jwt.sign(
        {'sub': 'ec-user'},
        key: pair.privateKey,
        algorithm: JwsAlgorithm.es256,
      );
      final result = await jwtVerify(token, key: pair.publicKey);

      expect(result.payload['sub'], 'ec-user');
    });

    test('exports a public JWK without private material', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256);
      final jwk = Jwk.fromKey(pair.privateKey).toJson();

      expect(jwk['kty'], 'EC');
      expect(jwk['crv'], 'P-256');
      expect(jwk, isNot(contains('d')));
    });
  });

  group('RSA', () {
    test('signs and verifies PS256 JWTs', () async {
      final pair = await generateKeyPair(JwsAlgorithm.ps256);
      final token = await Jwt.sign(
        {'sub': 'rsa-user'},
        key: pair.privateKey,
        algorithm: JwsAlgorithm.ps256,
      );
      final result = await jwtVerify(token, key: pair.publicKey);

      expect(result.payload['sub'], 'rsa-user');
    });

    test('signs and verifies RS256 and round-trips private JWK', () async {
      final pair = await generateKeyPair(JwsAlgorithm.rs256);
      final privateJwk = Jwk.fromKey(pair.privateKey)
          .toJson(includePrivate: true);
      final imported = Jwk.fromJson(privateJwk).toKey();

      final token = await Jwt.sign(
        {'sub': 'rsa-user'},
        key: imported,
        algorithm: JwsAlgorithm.rs256,
      );
      final result = await jwtVerify(token, key: pair.publicKey);

      expect(result.payload['sub'], 'rsa-user');
      expect(privateJwk['kty'], 'RSA');
      expect(privateJwk, contains('d'));
    });
  });
}
