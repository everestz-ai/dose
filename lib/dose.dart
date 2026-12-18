/// Dart Object Signing and Encryption.
///
/// `dose` implements the JSON Object Signing and Encryption standards,
/// including JWS, JWE, JWT, JWK, and JWKS.
library;

export 'package:dose/src/base64url.dart'
    show
        decodeBase64Url,
        decodeBase64UrlUtf8,
        encodeBase64Url,
        encodeBase64UrlUtf8;
export 'package:dose/src/crypto_backend.dart'
    show CryptoBackend, PointyCastleCryptoBackend;
export 'package:dose/src/errors.dart';
export 'package:dose/src/jwe.dart'
    show Jwe, JweDecryptResult, JweJsonEncrypt, jweDecrypt, jweEncrypt;
export 'package:dose/src/jwe_crypto.dart'
    show JweContentCiphertext, JweCryptoBackend, JweKeyManagementResult;
export 'package:dose/src/jwk.dart' show Jwk;
export 'package:dose/src/jws.dart'
    show CompactSign, CompactVerifyResult, compactVerify, verifyCompact;
export 'package:dose/src/jws_json.dart'
    show JwsJsonSign, JwsJsonVerifyResult, jwsJsonVerify;
export 'package:dose/src/jwt.dart'
    show
        Jwt,
        JwtClaimsBuilder,
        JwtDecryptResult,
        JwtVerifyResult,
        decodeJwt,
        decodeProtectedHeader,
        jwtDecrypt,
        jwtEncrypt,
        jwtSign,
        jwtVerify;
export 'package:dose/src/key_generation.dart'
    show generateKeyPair, generateSecret;
export 'package:dose/src/keys.dart';
export 'package:dose/src/remote.dart' show RemoteJwks;
export 'package:dose/src/types.dart';
export 'package:dose/src/webcrypto_backend.dart' show WebCryptoBackend;
