import 'dart:convert';

import 'package:dose/dose.dart';
import 'package:test/test.dart';

void main() {
  group('JWS JSON Serialization', () {
    final firstKey = OctetKey(
      utf8.encode('first-secret-key-that-is-long-enough'),
      keyId: 'first',
    );
    final secondKey = OctetKey(
      utf8.encode('second-secret-key-that-is-long-enough'),
      keyId: 'second',
    );

    test('round-trips a flattened JWS', () async {
      final jws = await JwsJsonSign.flattened(utf8.encode('hello'))
          .setProtectedHeader({
            'alg': 'HS256',
            'kid': 'first',
          })
          .setUnprotectedHeader({'purpose': 'test'})
          .sign(firstKey);

      expect(jws['payload'], 'aGVsbG8');
      expect(jws['signature'], isA<String>());

      final result = await jwsJsonVerify(
        jsonEncode(jws),
        key: firstKey,
        algorithms: {JwsAlgorithm.hs256},
      );

      expect(utf8.decode(result.payload), 'hello');
      expect(result.protectedHeader['kid'], 'first');
      expect(result.unprotectedHeader['purpose'], 'test');
      expect(result.header['alg'], 'HS256');
      expect(result.signatureIndex, 0);
    });

    test('verifies the matching signature in a general JWS', () async {
      final jws = JwsJsonSign.general(utf8.encode('{"sub":"user"}'))
        ..addSignature(
          key: firstKey,
          protectedHeader: {'alg': 'HS256'},
          unprotectedHeader: {'kid': 'first'},
        )
        ..addSignature(
          key: secondKey,
          protectedHeader: {'alg': 'HS256'},
          unprotectedHeader: {'kid': 'second'},
        );
      final json = await jws.sign();

      final result = await jwsJsonVerify(
        json,
        algorithms: {JwsAlgorithm.hs256},
        keyResolver: (header, token) async {
          return switch (header['kid']) {
            'first' => firstKey,
            'second' => secondKey,
            _ => throw const JWKSNoMatchingKey(),
          };
        },
      );

      expect(result.key.keyId, anyOf('first', 'second'));
      expect(result.payload, utf8.encode('{"sub":"user"}'));
    });

    test('rejects a tampered payload', () async {
      final jws = await JwsJsonSign.flattened(utf8.encode('hello'))
          .setProtectedHeader({'alg': 'HS256'})
          .sign(firstKey);
      jws['payload'] = encodeBase64Url(utf8.encode('goodbye'));

      await expectLater(
        jwsJsonVerify(jws, key: firstKey),
        throwsA(isA<JWSSignatureVerificationFailed>()),
      );
    });

    test('supports an unprotected alg in JSON serialization', () async {
      final jws = await JwsJsonSign.flattened(utf8.encode('hello'))
          .setUnprotectedHeader({'alg': 'HS256', 'kid': 'first'})
          .sign(
            firstKey,
          );

      final result = await jwsJsonVerify(jws, key: firstKey);
      expect(utf8.decode(result.payload), 'hello');
      expect(result.protectedHeader, isEmpty);
      expect(result.header['alg'], 'HS256');
    });

    test('verifies the RFC 7515 general JSON example', () async {
      const json = <String, Object?>{
        'payload':
            'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGF'
            'tcGxlLmNvbS9pc19yb290Ijp0cnVlfQ',
        'signatures': [
          {
            'protected': 'eyJhbGciOiJSUzI1NiJ9',
            'header': {'kid': '2010-12-29'},
            'signature':
                'cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZ'
                'mh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjb'
                'KBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHl'
                'b1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZES'
                'c6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AX'
                'LIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw',
          },
          {
            'protected': 'eyJhbGciOiJFUzI1NiJ9',
            'header': {'kid': 'e9bc097a-ce51-4036-9562-d2ade882db0d'},
            'signature':
                'DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8IS'
                'lSApmWQxfKTUJqPP3-Kg6NU1Q',
          },
        ],
      };

      final rsa = Jwk.fromJson({
        'kty': 'RSA',
        'n':
            'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx'
            'HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs'
            'D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH'
            'SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV'
            'MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8'
            'NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ',
        'e': 'AQAB',
      }).toKey();
      final ec = Jwk.fromJson({
        'kty': 'EC',
        'crv': 'P-256',
        'x': 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
        'y': 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
      }).toKey();

      final rsaResult = await jwsJsonVerify(
        json,
        key: rsa,
        algorithms: {JwsAlgorithm.rs256},
      );
      final ecResult = await jwsJsonVerify(
        json,
        key: ec,
        algorithms: {JwsAlgorithm.es256},
      );

      expect(rsaResult.signatureIndex, 0);
      expect(ecResult.signatureIndex, 1);
      expect(rsaResult.payload, ecResult.payload);
    });

    test('rejects an algorithm outside the allowlist', () async {
      final jws = await JwsJsonSign.flattened(utf8.encode('hello'))
          .setProtectedHeader({'alg': 'HS256'})
          .sign(firstKey);

      await expectLater(
        jwsJsonVerify(
          jws,
          key: firstKey,
          algorithms: {JwsAlgorithm.hs512},
        ),
        throwsA(isA<DoseAlgNotAllowed>()),
      );
    });
  });
}
