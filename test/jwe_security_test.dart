import 'dart:convert';
import 'dart:typed_data';

import 'package:dose/dose.dart';
import 'package:test/test.dart';

const JweEncryption _encryption = JweEncryption.a256gcm;
final Matcher _authFailure = throwsA(
  isA<JWEDecryptionFailed>()
      .having(
        (error) => error.message,
        'message',
        'decryption operation failed',
      )
      .having((error) => error.cause, 'cause', isNull),
);

void main() {
  final pointyCastle = PointyCastleCryptoBackend();
  final webCrypto = WebCryptoBackend();
  late RsaPrivateKey rsa;
  late EcPrivateKey ec;

  setUpAll(() async {
    rsa =
        (await generateKeyPair(JwsAlgorithm.rs256)).privateKey as RsaPrivateKey;
    ec = (await generateKeyPair(JwsAlgorithm.es256)).privateKey as EcPrivateKey;
  });

  test('EC JWK import checks scalar length, range and public point', () {
    final privateJwk = Jwk.fromKey(ec).toJson(includePrivate: true);
    final differentScalar = ec.privateExponent == BigInt.one ? 2 : 1;
    for (final bytes in [
      Uint8List(31),
      Uint8List(32),
      Uint8List.fromList(List.filled(32, 255)),
      Uint8List(32)..[31] = differentScalar,
    ]) {
      expect(
        () => Jwk.fromJson({...privateJwk, 'd': encodeBase64Url(bytes)}),
        throwsA(isA<JWKInvalid>()),
      );
    }
    expect(Jwk.fromJson(privateJwk).toKey(), isA<EcPrivateKey>());
  });

  for (final backend in <JweCryptoBackend>[pointyCastle, webCrypto]) {
    group(backend.name, () {
      test('rejects invalid ECDH public inputs before key agreement', () async {
        const algorithm = JweAlgorithm.ecdhEs;
        final token = await Jwe.encrypt(
          utf8.encode('ECDH validation'),
          key: ec.toPublic(),
          algorithm: algorithm,
          encryption: _encryption,
          backend: backend,
        );
        final publicJwk = Jwk.fromKey(ec).toJson();
        final parts = token.split('.');
        final protected =
            jsonDecode(decodeBase64UrlUtf8(parts.first)) as DoseHeader;
        final zero = encodeBase64Url(Uint8List(32));
        final one = encodeBase64Url(Uint8List(32)..[31] = 1);
        final cases = [
          ({...publicJwk, 'x': zero, 'y': one}, 'not on the named curve'),
          (
            {...publicJwk, 'x': encodeBase64Url(Uint8List(31))},
            'encode exactly 32 bytes',
          ),
          (
            {...publicJwk, 'y': encodeBase64Url(Uint8List(33))},
            'encode exactly 32 bytes',
          ),
          ({...publicJwk, 'x': zero, 'y': zero}, 'not on the named curve'),
          (
            {...publicJwk, 'x': encodeBase64Url(List.filled(32, 255))},
            'outside the field',
          ),
        ];
        for (final (epk, message) in cases) {
          expect(
            () => Jwk.fromJson(epk),
            throwsA(
              isA<JWKInvalid>().having(
                (error) => error.message,
                'message',
                contains(message),
              ),
            ),
          );
        }
        for (final (epk, message) in [
          ...cases,
          ({...publicJwk, 'd': null}, 'must be an EC public key'),
          (
            Jwk.fromKey(ec).toJson(includePrivate: true),
            'must be an EC public key',
          ),
        ]) {
          final header = {...protected, 'epk': epk};
          await expectLater(
            backend.decryptKey(
              algorithm: algorithm,
              encryption: _encryption,
              key: ec,
              encryptedKey: Uint8List(0),
              header: header,
            ),
            throwsA(
              isA<DoseError>().having(
                (error) => error.message,
                'message',
                contains(message),
              ),
            ),
          );
          await expectLater(
            Jwe.decrypt(
              [
                encodeBase64UrlUtf8(jsonEncode(header)),
                ...parts.skip(1),
              ].join('.'),
              key: ec,
              algorithms: {algorithm},
              encryptions: {_encryption},
              backend: backend,
            ),
            _authFailure,
          );
        }
      });

      test('normalizes RSA-OAEP, AES-KW and AES-GCM-KW failures', () async {
        final aes = generateSecret(256);
        for (final (algorithm, encryptKey, decryptKey) in [
          (JweAlgorithm.rsaOaep256, rsa.toPublic(), rsa),
          (JweAlgorithm.a256kw, aes, aes),
          (JweAlgorithm.a256gcmkw, aes, aes),
        ]) {
          final token = await Jwe.encrypt(
            utf8.encode('authentication'),
            key: encryptKey,
            algorithm: algorithm,
            encryption: _encryption,
            backend: backend,
          );
          final parts = token.split('.');
          final wrongLength = await backend.encryptKey(
            algorithm: algorithm,
            encryption: _encryption,
            key: encryptKey,
            cek: Uint8List(24),
            header: const {},
          );
          final wrongHeader = <String, Object?>{
            'alg': algorithm.name,
            'enc': _encryption.name,
            ...wrongLength.headerParameters,
          };
          final corruptKey = decodeBase64Url(parts[1]);
          if (algorithm == JweAlgorithm.rsaOaep256) {
            // A fixed-width encoding of 1 has no valid OAEP plaintext.
            corruptKey.fillRange(0, corruptKey.length, 0);
            corruptKey.last = 1;
          } else {
            corruptKey[0] ^= 1;
          }
          final badTag = decodeBase64Url(parts[4]);
          badTag[0] ^= 1;
          for (final invalid in [
            [parts[0], encodeBase64Url(corruptKey), ...parts.skip(2)],
            [
              encodeBase64UrlUtf8(jsonEncode(wrongHeader)),
              encodeBase64Url(wrongLength.encryptedKey),
              ...parts.skip(2),
            ],
            [...parts.take(4), encodeBase64Url(badTag)],
            for (var segment = 1; segment < parts.length; segment++)
              [...parts.take(segment), '!', ...parts.skip(segment + 1)],
            [parts[0], parts[1], 'AA', ...parts.skip(3)],
          ]) {
            await expectLater(
              Jwe.decrypt(
                invalid.join('.'),
                key: decryptKey,
                algorithms: {algorithm},
                encryptions: {_encryption},
                backend: backend,
              ),
              _authFailure,
            );
          }
        }
      });

      test('uses the next recipient after a failed unwrap', () async {
        const algorithm = JweAlgorithm.a256kw;
        final key = generateSecret(256);
        final token =
            await (JweJsonEncrypt.general(
                    utf8.encode('two recipients'),
                    encryption: _encryption,
                  )
                  ..addRecipient(key: key, algorithm: algorithm)
                  ..addRecipient(key: key, algorithm: algorithm))
                .encrypt(null, backend);
        final recipients = (token['recipients']! as List<DoseJson>)
            .map(Map<String, Object?>.of)
            .toList();
        recipients.first['encrypted_key'] = '!';
        Future<JweDecryptResult> decrypt() => Jwe.decrypt(
          {...token, 'recipients': recipients},
          key: key,
          algorithms: {algorithm},
          encryptions: {_encryption},
          backend: backend,
        );
        expect((await decrypt()).recipientIndex, 1);
        recipients.last['encrypted_key'] = 42;
        await expectLater(decrypt(), _authFailure);
      });

      test('validates caller keys before decrypting malformed data', () async {
        final key = generateSecret(128);
        final header = encodeBase64UrlUtf8('{"alg":"A256KW","enc":"A256GCM"}');
        await expectLater(
          Jwe.decrypt(
            '$header.!.!.!.!',
            key: key,
            algorithms: {JweAlgorithm.a256kw},
            encryptions: {_encryption},
            backend: backend,
          ),
          throwsA(isA<JWKInvalid>()),
        );
      });
    });
  }

  test('authenticates with the fallback CEK and discards the result', () async {
    final header = encodeBase64UrlUtf8('{"alg":"A256KW","enc":"A256GCM"}');
    for (final wrongLength in [false, true]) {
      final backend = _UnwrapFailureBackend(wrongLength: wrongLength);
      await expectLater(
        Jwe.decrypt(
          '$header.AA.AA.AA.AA',
          key: generateSecret(256),
          algorithms: {JweAlgorithm.a256kw},
          encryptions: {_encryption},
          backend: backend,
        ),
        _authFailure,
      );
      expect(backend.authenticationKey, orderedEquals(List.filled(32, 7)));
    }
  });

  test(
    'ECDH interoperates between backends on every supported curve',
    () async {
      for (final signingAlgorithm in [
        JwsAlgorithm.es256,
        JwsAlgorithm.es384,
        JwsAlgorithm.es512,
      ]) {
        final key = await generateKeyPair(signingAlgorithm);
        for (final (encryptBackend, decryptBackend)
            in <(JweCryptoBackend, JweCryptoBackend)>[
              (pointyCastle, webCrypto),
              (webCrypto, pointyCastle),
            ]) {
          const algorithm = JweAlgorithm.ecdhEsA256kw;
          final token = await Jwe.encrypt(
            utf8.encode('interoperable ECDH'),
            key: key.publicKey,
            algorithm: algorithm,
            encryption: _encryption,
            backend: encryptBackend,
          );
          final result = await Jwe.decrypt(
            token,
            key: key.privateKey,
            algorithms: {algorithm},
            encryptions: {_encryption},
            backend: decryptBackend,
          );
          expect(utf8.decode(result.plaintext), 'interoperable ECDH');
        }
      }
    },
  );
}

final class _UnwrapFailureBackend implements JweCryptoBackend {
  new({required this.wrongLength});

  final bool wrongLength;
  Uint8List? authenticationKey;

  @override
  String get name => 'unwrap failure test';

  @override
  Set<JweAlgorithm> get supportedJweAlgorithms => {JweAlgorithm.a256kw};

  @override
  Set<JweEncryption> get supportedJweEncryptions => {_encryption};

  @override
  Uint8List randomBytes(int length) =>
      Uint8List(length)..fillRange(0, length, 7);

  @override
  Future<Uint8List> decryptKey({
    required JweAlgorithm algorithm,
    required JweEncryption encryption,
    required DoseKey key,
    required Uint8List encryptedKey,
    required DoseJson header,
  }) async {
    if (wrongLength) return Uint8List(1);
    throw ArgumentError('backend diagnostic');
  }

  @override
  Future<Uint8List> decryptContent({
    required JweEncryption encryption,
    required Uint8List cek,
    required Uint8List ciphertext,
    required Uint8List aad,
    required Uint8List iv,
    required Uint8List tag,
  }) async {
    authenticationKey = cek;
    return Uint8List(0);
  }

  @override
  Future<JweKeyManagementResult> encryptKey({
    required JweAlgorithm algorithm,
    required JweEncryption encryption,
    required DoseKey key,
    required Uint8List? cek,
    required DoseJson header,
  }) => throw UnimplementedError();

  @override
  Future<JweContentCiphertext> encryptContent({
    required JweEncryption encryption,
    required Uint8List cek,
    required Uint8List plaintext,
    required Uint8List aad,
    required Uint8List iv,
  }) => throw UnimplementedError();
}
