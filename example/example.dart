import 'dart:convert';
import 'dart:io';

import 'package:dose/dose.dart';

Future<void> main() async {
  final signingKey = generateSecret(256, use: 'sig');

  // Sign and verify a JWT.
  final token = await Jwt.sign(
    {'sub': 'user-123', 'name': 'Example User'},
    key: signingKey,
    algorithm: JwsAlgorithm.hs256,
  );
  final jwt = await jwtVerify(
    token,
    key: signingKey,
    algorithms: {JwsAlgorithm.hs256},
  );
  stdout.writeln('JWT subject: ${jwt.payload['sub']}');

  // Use the JWS JSON serialization for an arbitrary payload.
  final jws = await JwsJsonSign.flattened(utf8.encode('hello'))
      .setProtectedHeader({'alg': 'HS256'})
      .sign(signingKey);
  final verifiedJws = await jwsJsonVerify(
    jws,
    key: signingKey,
    algorithms: {JwsAlgorithm.hs256},
  );
  stdout.writeln('JWS payload: ${utf8.decode(verifiedJws.payload)}');

  // Encrypt and decrypt a compact JWE.
  final encryptionKey = generateSecret(256, use: 'enc');
  final encrypted = await Jwe.encrypt(
    utf8.encode('secret message'),
    key: encryptionKey,
    algorithm: JweAlgorithm.dir,
    encryption: JweEncryption.a256gcm,
  );
  final decrypted = await Jwe.decrypt(
    encrypted,
    key: encryptionKey,
    algorithms: {JweAlgorithm.dir},
    encryptions: {JweEncryption.a256gcm},
  );
  stdout.writeln('JWE plaintext: ${utf8.decode(decrypted.plaintext)}');
}
