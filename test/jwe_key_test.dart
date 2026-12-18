import 'dart:convert';

import 'package:dose/dose.dart';
import 'package:test/test.dart';

void main() {
  test(
    'accepts private RSA keys for encryption and keys without factors',
    () async {
      final pair = await generateKeyPair(JwsAlgorithm.rs256);
      final full = pair.privateKey as RsaPrivateKey;
      final minimal = RsaPrivateKey(
        full.modulus,
        full.exponent,
        full.privateExponent,
      );

      for (final backend in <JweCryptoBackend>[
        WebCryptoBackend(),
        PointyCastleCryptoBackend(),
      ]) {
        for (final algorithm in [
          JweAlgorithm.rsaOaep,
          JweAlgorithm.rsaOaep256,
          JweAlgorithm.rsaOaep384,
          JweAlgorithm.rsaOaep512,
        ]) {
          final token = await Jwe.encrypt(
            utf8.encode('hello'),
            key: pair.privateKey,
            algorithm: algorithm,
            encryption: JweEncryption.a256gcm,
            backend: backend,
          );
          final result = await Jwe.decrypt(
            token,
            key: minimal,
            algorithms: {algorithm},
            encryptions: {JweEncryption.a256gcm},
            backend: backend,
          );
          expect(utf8.decode(result.plaintext), 'hello');
        }
      }
    },
  );

  test('accepts private EC keys for ECDH encryption', () async {
    final pair = await generateKeyPair(JwsAlgorithm.es256);
    final token = await Jwe.encrypt(
      utf8.encode('hello'),
      key: pair.privateKey,
      algorithm: JweAlgorithm.ecdhEsA256kw,
      encryption: JweEncryption.a256gcm,
    );
    final result = await Jwe.decrypt(
      token,
      key: pair.privateKey,
      algorithms: {JweAlgorithm.ecdhEsA256kw},
      encryptions: {JweEncryption.a256gcm},
    );
    expect(utf8.decode(result.plaintext), 'hello');
  });
}
