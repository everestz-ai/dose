import 'dart:convert';

import 'package:dose/dose.dart';
import 'package:test/test.dart';

void main() {
  group('encrypted JWT', () {
    test('encrypts and decrypts claims with RSA-OAEP-256', () async {
      final pair = await generateKeyPair(JwsAlgorithm.rs256, keyId: 'rsa-1');
      final now = DateTime.utc(2026);

      final token = await Jwt.encrypt(
        {
          'sub': 'user-123',
          'iss': 'https://issuer.example',
          'aud': 'my-api',
          'iat': now,
          'exp': now.add(const Duration(minutes: 5)),
        },
        key: pair.publicKey,
        algorithm: JweAlgorithm.rsaOaep256,
        encryption: JweEncryption.a256gcm,
        header: {'kid': 'rsa-1'},
      );

      final result = await jwtDecrypt(
        token,
        key: pair.privateKey,
        algorithms: {JweAlgorithm.rsaOaep256},
        encryptions: {JweEncryption.a256gcm},
        issuer: 'https://issuer.example',
        audience: 'my-api',
        typ: 'JWT',
        currentDate: now.add(const Duration(minutes: 1)),
      );

      expect(result.payload['sub'], 'user-123');
      expect(result.payload['exp'], 1767225900);
      expect(result.protectedHeader['kid'], 'rsa-1');
      expect(result.algorithm, JweAlgorithm.rsaOaep256);
      expect(result.encryption, JweEncryption.a256gcm);
    });

    test('validates encrypted JWT claims', () async {
      final key = generateSecret(256);
      final now = DateTime.utc(2026);
      final token = await jwtEncrypt(
        {
          'sub': 'user',
          'exp': now.subtract(const Duration(minutes: 1)),
        },
        key: key,
        algorithm: JweAlgorithm.dir,
        encryption: JweEncryption.a256gcm,
      );

      await expectLater(
        jwtDecrypt(
          token,
          key: key,
          algorithms: {JweAlgorithm.dir},
          encryptions: {JweEncryption.a256gcm},
          currentDate: now,
        ),
        throwsA(isA<JWTExpired>()),
      );
    });

    test('encrypts through JwtClaimsBuilder', () async {
      final key = generateSecret(256);
      final token = await JwtClaimsBuilder({'sub': 'builder'})
          .setIssuer('https://issuer.example')
          .encrypt(
            key,
            algorithm: JweAlgorithm.dir,
            encryption: JweEncryption.a256gcm,
          );

      final result = await jwtDecrypt(
        token,
        key: key,
        algorithms: {JweAlgorithm.dir},
        encryptions: {JweEncryption.a256gcm},
        issuer: 'https://issuer.example',
      );
      expect(result.payload['sub'], 'builder');
    });

    test('rejects JSON JWE serialization for the JWT helper', () async {
      final key = generateSecret(256);
      final json = await JweJsonEncrypt.flattened(
        utf8.encode('{"sub":"user"}'),
        algorithm: JweAlgorithm.dir,
        encryption: JweEncryption.a256gcm,
      ).encrypt(key);

      await expectLater(
        jwtDecrypt(
          jsonEncode(json),
          key: key,
          algorithms: {JweAlgorithm.dir},
          encryptions: {JweEncryption.a256gcm},
        ),
        throwsA(isA<JWTInvalid>()),
      );
    });
  });
}
