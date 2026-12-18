import 'dart:io';

import 'package:dose/dose.dart';

Future<void> main() async {
  final key = generateSecret(256);
  final token = await Jwt.sign(
    {'sub': 'demo-user'},
    key: key,
    algorithm: JwsAlgorithm.hs256,
  );
  final result = await jwtVerify(
    token,
    key: key,
    algorithms: {JwsAlgorithm.hs256},
  );

  stdout
    ..writeln('token: $token')
    ..writeln('verified subject: ${result.payload['sub']}');
}
