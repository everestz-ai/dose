import 'dart:convert';

import 'package:dose/dose.dart';
import 'package:test/test.dart';

void main() {
  final backend = PointyCastleCryptoBackend();

  group('PointyCastle JWE backend', () {
    test('supports direct encryption for every content algorithm', () async {
      for (final encryption in JweEncryption.values) {
        final key = generateSecret(encryption.cekBits);
        final token = await Jwe.encrypt(
          utf8.encode('hello'),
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
        expect(utf8.decode(result.plaintext), 'hello');
      }
    });

    test('supports AES key wrap, GCM key wrap, and AES-192', () async {
      final kwKey = generateSecret(192);
      final gcmKwKey = generateSecret(192);
      for (final (algorithm, key) in [
        (JweAlgorithm.a192kw, kwKey),
        (JweAlgorithm.a192gcmkw, gcmKwKey),
      ]) {
        final token = await Jwe.encrypt(
          utf8.encode('hello'),
          key: key,
          algorithm: algorithm,
          encryption: JweEncryption.a192gcm,
          backend: backend,
        );
        final result = await Jwe.decrypt(
          token,
          key: key,
          algorithms: {algorithm},
          encryptions: {JweEncryption.a192gcm},
          backend: backend,
        );
        expect(utf8.decode(result.plaintext), 'hello');
      }
    });

    test('supports RSA-OAEP and ECDH variants', () async {
      final rsa = await generateKeyPair(JwsAlgorithm.rs256);
      final rsaToken = await Jwe.encrypt(
        utf8.encode('rsa'),
        key: rsa.publicKey,
        algorithm: JweAlgorithm.rsaOaep384,
        encryption: JweEncryption.a256cbcHs512,
        backend: backend,
      );
      final rsaResult = await Jwe.decrypt(
        rsaToken,
        key: rsa.privateKey,
        algorithms: {JweAlgorithm.rsaOaep384},
        encryptions: {JweEncryption.a256cbcHs512},
        backend: backend,
      );
      expect(utf8.decode(rsaResult.plaintext), 'rsa');

      final ec = await generateKeyPair(JwsAlgorithm.es384);
      for (final algorithm in [
        JweAlgorithm.ecdhEs,
        JweAlgorithm.ecdhEsA192kw,
      ]) {
        final token = await Jwe.encrypt(
          utf8.encode('ec'),
          key: ec.publicKey,
          algorithm: algorithm,
          encryption: JweEncryption.a192cbcHs384,
          backend: backend,
        );
        final result = await Jwe.decrypt(
          token,
          key: ec.privateKey,
          algorithms: {algorithm},
          encryptions: {JweEncryption.a192cbcHs384},
          backend: backend,
        );
        expect(utf8.decode(result.plaintext), 'ec');
      }
    });

    test('supports PBES2', () async {
      final key = OctetKey(utf8.encode('password'));
      final token = await Jwe.encrypt(
        utf8.encode('hello'),
        key: key,
        algorithm: JweAlgorithm.pbes2Hs512A256kw,
        encryption: JweEncryption.a256gcm,
        header: {'p2c': 1000},
        backend: backend,
      );
      final result = await Jwe.decrypt(
        token,
        key: key,
        algorithms: {JweAlgorithm.pbes2Hs512A256kw},
        encryptions: {JweEncryption.a256gcm},
        backend: backend,
      );
      expect(utf8.decode(result.plaintext), 'hello');
    });
  });
}
