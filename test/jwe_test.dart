import 'dart:convert';

import 'package:dose/dose.dart';
import 'package:test/test.dart';

void main() {
  group('JWE compact', () {
    test('dir with A256GCM round-trips', () async {
      final key = generateSecret(256, keyId: 'dir');
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: key,
        algorithm: JweAlgorithm.dir,
        encryption: JweEncryption.a256gcm,
        header: {'kid': 'dir'},
      );
      expect(token.split('.'), hasLength(5));

      final result = await Jwe.decrypt(
        token,
        key: key,
        algorithms: {JweAlgorithm.dir},
        encryptions: {JweEncryption.a256gcm},
      );
      expect(utf8.decode(result.plaintext), 'hello');
      expect(result.header['kid'], 'dir');
    });

    test('AES key wrap with A128CBC-HS256 round-trips', () async {
      final key = generateSecret(128);
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: key,
        algorithm: JweAlgorithm.a128kw,
        encryption: JweEncryption.a128cbcHs256,
      );
      final result = await Jwe.decrypt(
        token,
        key: key,
        algorithms: {JweAlgorithm.a128kw},
        encryptions: {JweEncryption.a128cbcHs256},
      );
      expect(utf8.decode(result.plaintext), 'hello');
    });

    test('AES-GCM key wrap round-trips', () async {
      final key = generateSecret(128);
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: key,
        algorithm: JweAlgorithm.a128gcmkw,
        encryption: JweEncryption.a128gcm,
      );
      final result = await Jwe.decrypt(
        token,
        key: key,
        algorithms: {JweAlgorithm.a128gcmkw},
        encryptions: {JweEncryption.a128gcm},
      );
      expect(utf8.decode(result.plaintext), 'hello');
    });

    test('RSA-OAEP-256 with A256GCM round-trips', () async {
      final pair = await generateKeyPair(JwsAlgorithm.rs256, keyId: 'rsa');
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: pair.publicKey,
        algorithm: JweAlgorithm.rsaOaep256,
        encryption: JweEncryption.a256gcm,
      );
      final result = await Jwe.decrypt(
        token,
        key: pair.privateKey,
        algorithms: {JweAlgorithm.rsaOaep256},
        encryptions: {JweEncryption.a256gcm},
      );
      expect(utf8.decode(result.plaintext), 'hello');
    });

    test('ECDH-ES+A256KW round-trips', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256);
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: pair.publicKey,
        algorithm: JweAlgorithm.ecdhEsA256kw,
        encryption: JweEncryption.a256gcm,
        header: {'apu': encodeBase64Url(utf8.encode('Alice'))},
      );
      final result = await Jwe.decrypt(
        token,
        key: pair.privateKey,
        algorithms: {JweAlgorithm.ecdhEsA256kw},
        encryptions: {JweEncryption.a256gcm},
      );
      expect(utf8.decode(result.plaintext), 'hello');
    });

    test('ECDH-ES direct round-trips', () async {
      final pair = await generateKeyPair(JwsAlgorithm.es256);
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: pair.publicKey,
        algorithm: JweAlgorithm.ecdhEs,
        encryption: JweEncryption.a256gcm,
      );
      final result = await Jwe.decrypt(
        token,
        key: pair.privateKey,
        algorithms: {JweAlgorithm.ecdhEs},
        encryptions: {JweEncryption.a256gcm},
      );
      expect(utf8.decode(result.plaintext), 'hello');
    });

    test('PBES2 round-trips', () async {
      final key = OctetKey(utf8.encode('password'));
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: key,
        algorithm: JweAlgorithm.pbes2Hs256A128kw,
        encryption: JweEncryption.a128gcm,
        header: {'p2c': 1000},
      );
      final result = await Jwe.decrypt(
        token,
        key: key,
        algorithms: {JweAlgorithm.pbes2Hs256A128kw},
        encryptions: {JweEncryption.a128gcm},
      );
      expect(utf8.decode(result.plaintext), 'hello');
    });

    test('AES-192 algorithms round-trip', () async {
      final gcmKey = generateSecret(192);
      final cbcKey = generateSecret(384);
      for (final (encryption, key) in [
        (JweEncryption.a192gcm, gcmKey),
        (JweEncryption.a192cbcHs384, cbcKey),
      ]) {
        final token = await Jwe.encrypt(
          utf8.encode('hello'),
          key: key,
          algorithm: JweAlgorithm.dir,
          encryption: encryption,
        );
        final result = await Jwe.decrypt(
          token,
          key: key,
          algorithms: {JweAlgorithm.dir},
          encryptions: {encryption},
        );
        expect(utf8.decode(result.plaintext), 'hello');
      }
    });

    test('round-trips empty plaintexts with CBC-HMAC', () async {
      for (final encryption in [
        JweEncryption.a128cbcHs256,
        JweEncryption.a192cbcHs384,
        JweEncryption.a256cbcHs512,
      ]) {
        final key = generateSecret(encryption.cekBits);
        for (final backend in <JweCryptoBackend>[
          WebCryptoBackend(),
          PointyCastleCryptoBackend(),
        ]) {
          final token = await Jwe.encrypt(
            const [],
            key: key,
            algorithm: JweAlgorithm.dir,
            encryption: encryption,
            backend: backend,
          );
          final result = await Jwe.decrypt(
            token,
            key: key,
            algorithms: {JweAlgorithm.dir},
            encryptions: {encryption},
            backend: backend,
          );
          expect(result.plaintext, isEmpty);
        }
      }
    });

    test('rejects a tampered ciphertext', () async {
      final key = generateSecret(256);
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: key,
        algorithm: JweAlgorithm.dir,
        encryption: JweEncryption.a256gcm,
      );
      final parts = token.split('.');
      final ciphertext = decodeBase64Url(parts[3]);
      ciphertext[0] ^= 1;
      parts[3] = encodeBase64Url(ciphertext);
      await expectLater(
        Jwe.decrypt(
          parts.join('.'),
          key: key,
          algorithms: {JweAlgorithm.dir},
          encryptions: {JweEncryption.a256gcm},
        ),
        throwsA(isA<JWEDecryptionFailed>()),
      );
    });

    test('enforces algorithm allowlists', () async {
      final key = generateSecret(256);
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: key,
        algorithm: JweAlgorithm.dir,
        encryption: JweEncryption.a256gcm,
      );
      await expectLater(
        Jwe.decrypt(
          token,
          key: key,
          algorithms: {JweAlgorithm.a256kw},
          encryptions: {JweEncryption.a256gcm},
        ),
        throwsA(isA<DoseAlgNotAllowed>()),
      );
    });
  });

  group('JWE JSON', () {
    test('round-trips flattened JSON', () async {
      final key = generateSecret(256);
      final jwe =
          await JweJsonEncrypt.flattened(
                utf8.encode('hello'),
                algorithm: JweAlgorithm.dir,
                encryption: JweEncryption.a256gcm,
              )
              .setProtectedHeader({'kid': 'k1'})
              .setAdditionalAuthenticatedData(utf8.encode('aad'))
              .encrypt(key);

      final result = await Jwe.decrypt(
        jwe,
        key: key,
        algorithms: {JweAlgorithm.dir},
        encryptions: {JweEncryption.a256gcm},
      );
      expect(utf8.decode(result.plaintext), 'hello');
      expect(result.header['kid'], 'k1');
      expect(result.header['enc'], 'A256GCM');
    });

    test('round-trips general JSON with multiple recipients', () async {
      final aesKey = generateSecret(256);
      final pair = await generateKeyPair(JwsAlgorithm.rs256);
      final jwe =
          JweJsonEncrypt.general(
              utf8.encode('hello'),
              encryption: JweEncryption.a256gcm,
            )
            ..addRecipient(
              key: aesKey,
              algorithm: JweAlgorithm.a256kw,
              header: {'kid': 'aes'},
            )
            ..addRecipient(
              key: pair.publicKey,
              algorithm: JweAlgorithm.rsaOaep256,
              header: {'kid': 'rsa'},
            );
      final json = await jwe.encrypt();

      final aesResult = await Jwe.decrypt(
        json,
        key: aesKey,
        algorithms: {JweAlgorithm.a256kw},
        encryptions: {JweEncryption.a256gcm},
      );
      final rsaResult = await Jwe.decrypt(
        json,
        key: pair.privateKey,
        algorithms: {JweAlgorithm.rsaOaep256},
        encryptions: {JweEncryption.a256gcm},
      );

      expect(utf8.decode(aesResult.plaintext), 'hello');
      expect(utf8.decode(rsaResult.plaintext), 'hello');
      expect(aesResult.recipientIndex, 0);
      expect(rsaResult.recipientIndex, 1);
    });

    test(
      'supports per-recipient unprotected headers in flattened JSON',
      () async {
        final key = generateSecret(256);
        final jwe =
            await JweJsonEncrypt.flattened(
                  utf8.encode('hello'),
                  algorithm: JweAlgorithm.a256kw,
                  encryption: JweEncryption.a256gcm,
                )
                .setProtectedHeader({'kid': 'protected'})
                .setUnprotectedHeader({'shared': true})
                .setHeader({'recipient': 'yes'})
                .setAdditionalAuthenticatedData(utf8.encode('aad'))
                .encrypt(key);

        expect(jwe['header'], {'recipient': 'yes'});
        expect(jwe['unprotected'], {'shared': true});

        final result = await Jwe.decrypt(
          jwe,
          key: key,
          algorithms: {JweAlgorithm.a256kw},
          encryptions: {JweEncryption.a256gcm},
        );
        expect(utf8.decode(result.plaintext), 'hello');
        expect(result.header['recipient'], 'yes');
      },
    );

    test(
      'emits a general serialization for one configured recipient',
      () async {
        final key = generateSecret(256);
        final jwe = JweJsonEncrypt.general(
          utf8.encode('hello'),
          encryption: JweEncryption.a256gcm,
        )..addRecipient(key: key, algorithm: JweAlgorithm.a256kw);
        final json = await jwe.encrypt();

        expect(json['recipients'], isA<List<Object?>>());
        final result = await Jwe.decrypt(
          json,
          key: key,
          algorithms: {JweAlgorithm.a256kw},
          encryptions: {JweEncryption.a256gcm},
        );
        expect(utf8.decode(result.plaintext), 'hello');
      },
    );

    test(
      'round-trips key-management parameters in recipient headers',
      () async {
        final gcmKey = generateSecret(128);
        final ec = await generateKeyPair(JwsAlgorithm.es256);
        final jwe =
            JweJsonEncrypt.general(
                utf8.encode('hello'),
                encryption: JweEncryption.a256gcm,
              )
              ..addRecipient(
                key: gcmKey,
                algorithm: JweAlgorithm.a128gcmkw,
              )
              ..addRecipient(
                key: ec.publicKey,
                algorithm: JweAlgorithm.ecdhEsA256kw,
              );
        final json = await jwe.encrypt();

        final gcmResult = await Jwe.decrypt(
          json,
          key: gcmKey,
          algorithms: {JweAlgorithm.a128gcmkw},
          encryptions: {JweEncryption.a256gcm},
        );
        final ecResult = await Jwe.decrypt(
          json,
          key: ec.privateKey,
          algorithms: {JweAlgorithm.ecdhEsA256kw},
          encryptions: {JweEncryption.a256gcm},
        );
        expect(utf8.decode(gcmResult.plaintext), 'hello');
        expect(utf8.decode(ecResult.plaintext), 'hello');
      },
    );

    test('supports PBES2 recipients in general JSON', () async {
      final password = OctetKey(utf8.encode('password'));
      final rsa = await generateKeyPair(JwsAlgorithm.rs256);
      final jwe =
          JweJsonEncrypt.general(
              utf8.encode('hello'),
              encryption: JweEncryption.a256gcm,
            )
            ..addRecipient(
              key: password,
              algorithm: JweAlgorithm.pbes2Hs256A128kw,
            )
            ..addRecipient(
              key: rsa.publicKey,
              algorithm: JweAlgorithm.rsaOaep256,
            );
      final json = await jwe.encrypt();

      final passwordResult = await Jwe.decrypt(
        json,
        key: password,
        algorithms: {JweAlgorithm.pbes2Hs256A128kw},
        encryptions: {JweEncryption.a256gcm},
      );
      final rsaResult = await Jwe.decrypt(
        json,
        key: rsa.privateKey,
        algorithms: {JweAlgorithm.rsaOaep256},
        encryptions: {JweEncryption.a256gcm},
      );
      expect(utf8.decode(passwordResult.plaintext), 'hello');
      expect(utf8.decode(rsaResult.plaintext), 'hello');
    });

    test('resolves JWE keys from merged JSON headers', () async {
      final aesKey = generateSecret(256);
      final jwe =
          JweJsonEncrypt.general(
            utf8.encode('hello'),
            encryption: JweEncryption.a256gcm,
          )..addRecipient(
            key: aesKey,
            algorithm: JweAlgorithm.a256kw,
            header: {'kid': 'aes'},
          );
      final json = await jwe.encrypt();

      final result = await Jwe.decrypt(
        json,
        keyResolver: (header, token) async {
          if (header['kid'] == 'aes') return aesKey;
          throw const JWKSNoMatchingKey();
        },
        algorithms: {JweAlgorithm.a256kw},
        encryptions: {JweEncryption.a256gcm},
      );
      expect(utf8.decode(result.plaintext), 'hello');
    });

    test('supports a shared alg in general JSON', () async {
      final key = generateSecret(128);
      final jwe =
          JweJsonEncrypt.general(
              utf8.encode('hello'),
              encryption: JweEncryption.a128gcm,
            )
            ..setProtectedHeader({'alg': 'A128KW'})
            ..addRecipient(key: key, algorithm: JweAlgorithm.a128kw);
      final json = await jwe.encrypt();

      final result = await Jwe.decrypt(
        json,
        key: key,
        algorithms: {JweAlgorithm.a128kw},
        encryptions: {JweEncryption.a128gcm},
      );
      expect(utf8.decode(result.plaintext), 'hello');
    });

    test(
      'ignores a malformed recipient when another recipient is valid',
      () async {
        final aesKey = generateSecret(256);
        final pair = await generateKeyPair(JwsAlgorithm.rs256);
        final jwe =
            JweJsonEncrypt.general(
                utf8.encode('hello'),
                encryption: JweEncryption.a256gcm,
              )
              ..addRecipient(key: aesKey, algorithm: JweAlgorithm.a256kw)
              ..addRecipient(
                key: pair.publicKey,
                algorithm: JweAlgorithm.rsaOaep256,
              );
        final json = await jwe.encrypt();
        final recipients = (json['recipients']! as List<Object?>).toList();
        (recipients[0]! as Map<String, Object?>)['encrypted_key'] = 42;
        json['recipients'] = recipients;

        final result = await Jwe.decrypt(
          json,
          key: pair.privateKey,
          algorithms: {JweAlgorithm.rsaOaep256},
          encryptions: {JweEncryption.a256gcm},
        );
        expect(utf8.decode(result.plaintext), 'hello');
        expect(result.recipientIndex, 1);
      },
    );

    test('accepts compact JWE bytes and empty plaintexts', () async {
      final key = generateSecret(256);
      final token = await Jwe.encrypt(
        const [],
        key: key,
        algorithm: JweAlgorithm.dir,
        encryption: JweEncryption.a256gcm,
      );
      final result = await Jwe.decrypt(
        utf8.encode(token),
        key: key,
        algorithms: {JweAlgorithm.dir},
        encryptions: {JweEncryption.a256gcm},
      );
      expect(result.plaintext, isEmpty);
    });
  });
}
