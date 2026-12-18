import 'package:dose/dose.dart';
import 'package:test/test.dart';

void main() {
  final key = Jwk.fromJson({
    'kty': 'oct',
    'kid': 'oct256',
    'k': 'lFTm3S_dwI2FwA7SBkRlqCj4g4eKp4F8wcvMAX9Sgq8',
  }).toKey();
  const token = {
    'ciphertext': 'VEjLxld3rYqywWTGKXdwUoA',
    'iv': 'O6cY2nr5ncacwSB8',
    'tag': 'zUxXPRuF1or2p3-Mk7U-YQ',
    'encrypted_key': '2VP7hKZyDm4T09F94tGy9_4qEpLDgonMbyosXotw3h-a1H3QRtA82Q',
    'header': {'alg': 'A256KW', 'enc': 'A256GCM'},
  };
  test('unprotected header only', () async {
    for (var i = 0; i < 20; i++) {
      final result = await Jwe.decrypt(
        token,
        key: key,
        algorithms: {JweAlgorithm.a256kw},
        encryptions: {JweEncryption.a256gcm},
      );
      expect(String.fromCharCodes(result.plaintext), 'hello unprotected');
    }
  });
}
