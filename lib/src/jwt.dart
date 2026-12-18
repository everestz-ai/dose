/// JSON Web Token support.
library;

import 'dart:typed_data';

import 'package:dose/src/base64url.dart';
import 'package:dose/src/crypto_backend.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/json.dart';
import 'package:dose/src/jwe.dart';
import 'package:dose/src/jwe_crypto.dart';
import 'package:dose/src/jws.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';

/// Result of decrypting an encrypted JWT.
final class JwtDecryptResult {
  /// Creates a decryption result.
  const new({
    required this.payload,
    required this.protectedHeader,
    required this.key,
    required this.algorithm,
    required this.encryption,
  });

  /// Validated JWT Claims Set.
  final JwtClaims payload;

  /// Parsed JWE protected header.
  final DoseHeader protectedHeader;

  /// Key used for decryption.
  final DoseKey key;

  /// Key-management algorithm.
  final JweAlgorithm algorithm;

  /// Content-encryption algorithm.
  final JweEncryption encryption;
}

/// Result of verifying a signed JWT.
final class JwtVerifyResult {
  /// Creates a verification result.
  const new({
    required this.payload,
    required this.protectedHeader,
    required this.key,
  });

  /// Validated JWT Claims Set.
  final JwtClaims payload;

  /// Parsed JWS protected header.
  final DoseHeader protectedHeader;

  /// Key used for verification.
  final DoseKey key;
}

/// JWT operations.
final class Jwt {
  const new _();

  /// Signs a JWT Claims Set.
  static Future<String> sign(
    JwtClaims claims, {
    required DoseKey key,
    required JwsAlgorithm algorithm,
    DoseHeader? header,
    CryptoBackend? backend,
  }) {
    final protectedHeader = <String, Object?>{
      'alg': algorithm.name,
      'typ': 'JWT',
      ...?header,
    };
    protectedHeader['alg'] = algorithm.name;
    return _signClaims(claims, protectedHeader, key, backend);
  }

  /// Encrypts a JWT Claims Set as a compact JWE.
  static Future<String> encrypt(
    JwtClaims claims, {
    required DoseKey key,
    required JweAlgorithm algorithm,
    required JweEncryption encryption,
    DoseHeader? header,
    JweCryptoBackend? backend,
  }) {
    final protectedHeader = <String, Object?>{
      'typ': 'JWT',
      ...?header,
    };
    final payload = encodeDoseJson(_normalizeClaims(claims));
    return Jwe.encrypt(
      payload,
      key: key,
      algorithm: algorithm,
      encryption: encryption,
      header: protectedHeader,
      backend: backend,
    );
  }

  /// Decrypts an encrypted compact JWT and validates its claims.
  static Future<JwtDecryptResult> decrypt(
    String token, {
    required Set<JweAlgorithm> algorithms,
    required Set<JweEncryption> encryptions,
    DoseKey? key,
    DoseKeyResolver? keyResolver,
    String? issuer,
    List<String>? issuerAnyOf,
    String? subject,
    String? audience,
    List<String>? audienceAnyOf,
    String? typ,
    List<String>? requiredClaims,
    Duration? maxTokenAge,
    Duration clockTolerance = Duration.zero,
    DateTime? currentDate,
    Map<String, bool>? crit,
    int maxPbes2Count = 1000000,
    JweCryptoBackend? backend,
  }) {
    return jwtDecrypt(
      token,
      key: key,
      keyResolver: keyResolver,
      algorithms: algorithms,
      encryptions: encryptions,
      issuer: issuer,
      issuerAnyOf: issuerAnyOf,
      subject: subject,
      audience: audience,
      audienceAnyOf: audienceAnyOf,
      typ: typ,
      requiredClaims: requiredClaims,
      maxTokenAge: maxTokenAge,
      clockTolerance: clockTolerance,
      currentDate: currentDate,
      crit: crit,
      maxPbes2Count: maxPbes2Count,
      backend: backend,
    );
  }

  /// Verifies a signed JWT and validates its claims.
  static Future<JwtVerifyResult> verify(
    String token, {
    DoseKey? key,
    DoseKeyResolver? keyResolver,
    Set<JwsAlgorithm>? algorithms,
    String? issuer,
    List<String>? issuerAnyOf,
    String? subject,
    String? audience,
    List<String>? audienceAnyOf,
    String? typ,
    List<String>? requiredClaims,
    Duration? maxTokenAge,
    Duration clockTolerance = Duration.zero,
    DateTime? currentDate,
    Map<String, bool>? crit,
    CryptoBackend? backend,
  }) {
    return jwtVerify(
      token,
      key: key,
      keyResolver: keyResolver,
      algorithms: algorithms,
      issuer: issuer,
      issuerAnyOf: issuerAnyOf,
      subject: subject,
      audience: audience,
      audienceAnyOf: audienceAnyOf,
      typ: typ,
      requiredClaims: requiredClaims,
      maxTokenAge: maxTokenAge,
      clockTolerance: clockTolerance,
      currentDate: currentDate,
      crit: crit,
      backend: backend,
    );
  }
}

/// Builder for creating signed or encrypted JWTs.
class JwtClaimsBuilder {
  /// Creates a builder with an optional initial Claims Set.
  new([JwtClaims? claims])
    : _claims = claims == null ? {} : Map<String, Object?>.from(claims),
      _header = {};

  new _shared(this._claims, this._header);

  final JwtClaims _claims;
  final DoseHeader _header;

  JwtClaimsBuilder _copy() => JwtClaimsBuilder._shared(_claims, _header);

  /// Sets the `iss` claim.
  JwtClaimsBuilder setIssuer(String issuer) {
    _claims['iss'] = issuer;
    return _copy();
  }

  /// Sets the `sub` claim.
  JwtClaimsBuilder setSubject(String subject) {
    _claims['sub'] = subject;
    return _copy();
  }

  /// Sets the `aud` claim.
  JwtClaimsBuilder setAudience(Object audience) {
    if (audience is String) {
      _claims['aud'] = audience;
    } else if (audience is List<String>) {
      _claims['aud'] = List<String>.from(audience);
    } else {
      throw ArgumentError('Audience must be a string or a list of strings');
    }
    return _copy();
  }

  /// Sets the `jti` claim.
  JwtClaimsBuilder setJwtId(String id) {
    _claims['jti'] = id;
    return _copy();
  }

  /// Sets the `nbf` claim.
  ///
  /// [value] may be a [DateTime], a NumericDate number, or a duration string.
  JwtClaimsBuilder setNotBefore(Object value) {
    _claims['nbf'] = _numericDate(
      value,
      'setNotBefore',
      relativeToNow: value is String,
    );
    return _copy();
  }

  /// Sets the `exp` claim.
  ///
  /// [value] may be a [DateTime], a NumericDate number, or a duration string.
  JwtClaimsBuilder setExpirationTime(Object value) {
    _claims['exp'] = _numericDate(
      value,
      'setExpirationTime',
      relativeToNow: value is String,
    );
    return _copy();
  }

  /// Sets the `iat` claim. Defaults to the current time.
  JwtClaimsBuilder setIssuedAt([Object? value]) {
    _claims['iat'] = value == null
        ? _currentEpochSeconds()
        : _numericDate(value, 'setIssuedAt', relativeToNow: value is String);
    return _copy();
  }

  /// Sets a custom header parameter.
  JwtClaimsBuilder setHeader(String name, Object? value) {
    _header[name] = value;
    return _copy();
  }

  /// Signs the JWT with [algorithm].
  Future<String> sign(
    DoseKey key, {
    required JwsAlgorithm algorithm,
    CryptoBackend? backend,
  }) {
    final protectedHeader = <String, Object?>{
      'alg': algorithm.name,
      'typ': 'JWT',
      ..._header,
    };
    protectedHeader['alg'] = algorithm.name;
    return _signClaims(_claims, protectedHeader, key, backend);
  }

  /// Encrypts the JWT with [algorithm] and [encryption].
  Future<String> encrypt(
    DoseKey key, {
    required JweAlgorithm algorithm,
    required JweEncryption encryption,
    JweCryptoBackend? backend,
  }) {
    final protectedHeader = <String, Object?>{
      'typ': 'JWT',
      ..._header,
    };
    return Jwe.encrypt(
      encodeDoseJson(_normalizeClaims(_claims)),
      key: key,
      algorithm: algorithm,
      encryption: encryption,
      header: protectedHeader,
      backend: backend,
    );
  }
}

/// Signs and verifies a JWT using [key].
Future<String> jwtSign(
  JwtClaims claims, {
  required DoseKey key,
  required JwsAlgorithm algorithm,
  DoseHeader? header,
  CryptoBackend? backend,
}) => Jwt.sign(
  claims,
  key: key,
  algorithm: algorithm,
  header: header,
  backend: backend,
);

/// Encrypts a JWT Claims Set as a compact JWE.
Future<String> jwtEncrypt(
  JwtClaims claims, {
  required DoseKey key,
  required JweAlgorithm algorithm,
  required JweEncryption encryption,
  DoseHeader? header,
  JweCryptoBackend? backend,
}) => Jwt.encrypt(
  claims,
  key: key,
  algorithm: algorithm,
  encryption: encryption,
  header: header,
  backend: backend,
);

/// Verifies a signed JWT and validates its claims.
Future<JwtVerifyResult> jwtVerify(
  String token, {
  DoseKey? key,
  DoseKeyResolver? keyResolver,
  Set<JwsAlgorithm>? algorithms,
  String? issuer,
  List<String>? issuerAnyOf,
  String? subject,
  String? audience,
  List<String>? audienceAnyOf,
  String? typ,
  List<String>? requiredClaims,
  Duration? maxTokenAge,
  Duration clockTolerance = Duration.zero,
  DateTime? currentDate,
  Map<String, bool>? crit,
  CryptoBackend? backend,
}) async {
  if (clockTolerance.isNegative) {
    throw ArgumentError('clockTolerance must not be negative');
  }
  if (maxTokenAge != null && maxTokenAge.isNegative) {
    throw ArgumentError('maxTokenAge must not be negative');
  }

  final verified = await compactVerify(
    token,
    key: key,
    keyResolver: keyResolver,
    algorithms: algorithms,
    crit: crit,
    backend: backend,
  );
  final claims = _claimsFromBytes(verified.payload);
  _validateClaims(
    claims,
    protectedHeader: verified.protectedHeader,
    issuer: issuerAnyOf ?? (issuer == null ? null : [issuer]),
    subject: subject,
    audience: audienceAnyOf ?? (audience == null ? null : [audience]),
    typ: typ,
    requiredClaims: requiredClaims,
    maxTokenAge: maxTokenAge,
    clockTolerance: clockTolerance,
    currentDate: currentDate,
  );

  return JwtVerifyResult(
    payload: claims,
    protectedHeader: verified.protectedHeader,
    key: verified.key,
  );
}

/// Decrypts a compact JWE and validates the resulting JWT claims.
Future<JwtDecryptResult> jwtDecrypt(
  String token, {
  required Set<JweAlgorithm> algorithms,
  required Set<JweEncryption> encryptions,
  DoseKey? key,
  DoseKeyResolver? keyResolver,
  String? issuer,
  List<String>? issuerAnyOf,
  String? subject,
  String? audience,
  List<String>? audienceAnyOf,
  String? typ,
  List<String>? requiredClaims,
  Duration? maxTokenAge,
  Duration clockTolerance = Duration.zero,
  DateTime? currentDate,
  Map<String, bool>? crit,
  int maxPbes2Count = 1000000,
  JweCryptoBackend? backend,
}) async {
  if (token.trimLeft().startsWith('{')) {
    throw const JWTInvalid('Encrypted JWT must use compact serialization');
  }
  if (clockTolerance.isNegative) {
    throw ArgumentError('clockTolerance must not be negative');
  }
  if (maxTokenAge != null && maxTokenAge.isNegative) {
    throw ArgumentError('maxTokenAge must not be negative');
  }

  final decrypted = await Jwe.decrypt(
    token,
    key: key,
    keyResolver: keyResolver,
    algorithms: algorithms,
    encryptions: encryptions,
    crit: crit,
    maxPbes2Count: maxPbes2Count,
    backend: backend,
  );
  final claims = _claimsFromBytes(decrypted.plaintext);
  _validateClaims(
    claims,
    protectedHeader: decrypted.protectedHeader,
    issuer: issuerAnyOf ?? (issuer == null ? null : [issuer]),
    subject: subject,
    audience: audienceAnyOf ?? (audience == null ? null : [audience]),
    typ: typ,
    requiredClaims: requiredClaims,
    maxTokenAge: maxTokenAge,
    clockTolerance: clockTolerance,
    currentDate: currentDate,
  );

  return JwtDecryptResult(
    payload: claims,
    protectedHeader: decrypted.protectedHeader,
    key: decrypted.key,
    algorithm: decrypted.algorithm,
    encryption: decrypted.encryption,
  );
}

/// Decodes a JWT Claims Set without verifying the token.
///
/// The returned claims are unauthenticated and must not be trusted.
JwtClaims decodeJwt(String token) {
  final parts = token.split('.');
  if (parts.length != 3) {
    throw const JWTInvalid('Invalid compact JWT');
  }
  try {
    return decodeDoseJsonObject(decodeBase64Url(parts[1]));
  } on Object catch (error) {
    throw JWTInvalid('JWT Claims Set must be a JSON object', cause: error);
  }
}

/// Decodes a JWS or JWE protected header without verifying the token.
DoseHeader decodeProtectedHeader(String token) {
  final parts = token.split('.');
  if (parts.length != 3 && parts.length != 5) {
    throw const JWTInvalid('Invalid compact JWS or JWE');
  }
  try {
    return decodeDoseJsonObject(decodeBase64Url(parts[0]));
  } on Object catch (error) {
    throw JWTInvalid('Protected header must be a JSON object', cause: error);
  }
}

Future<String> _signClaims(
  JwtClaims claims,
  DoseHeader protectedHeader,
  DoseKey key,
  CryptoBackend? backend,
) {
  final payload = encodeDoseJson(_normalizeClaims(claims));
  return CompactSign(payload)
      .setProtectedHeader(protectedHeader)
      .sign(key, backend: backend);
}

JwtClaims _normalizeClaims(JwtClaims claims) {
  final normalized = <String, Object?>{};
  for (final entry in claims.entries) {
    final value = entry.value;
    if (const {'iat', 'nbf', 'exp'}.contains(entry.key) && value is DateTime) {
      normalized[entry.key] = _epochSeconds(value);
    } else {
      normalized[entry.key] = value;
    }
  }
  return normalized;
}

JwtClaims _claimsFromBytes(Uint8List bytes) {
  try {
    return decodeDoseJsonObject(bytes);
  } on Object catch (error) {
    throw JWTInvalid(
      'JWT Claims Set must be a top-level JSON object',
      cause: error,
    );
  }
}

void _validateClaims(
  JwtClaims claims, {
  required DoseHeader protectedHeader,
  required List<String>? issuer,
  required String? subject,
  required List<String>? audience,
  required String? typ,
  required List<String>? requiredClaims,
  required Duration? maxTokenAge,
  required Duration clockTolerance,
  required DateTime? currentDate,
}) {
  if (typ != null) {
    final actual = protectedHeader['typ'];
    if (actual is! String ||
        _normalizeMediaType(actual) != _normalizeMediaType(typ)) {
      throw JWTClaimValidationFailed(
        'unexpected "typ" JWT header value',
        payload: claims,
        claim: 'typ',
        reason: 'check_failed',
      );
    }
  }

  final required = <String>{
    ...?requiredClaims,
    if (issuer != null) 'iss',
    if (subject != null) 'sub',
    if (audience != null) 'aud',
    if (maxTokenAge != null) 'iat',
  };
  for (final claim in required) {
    if (!claims.containsKey(claim)) {
      throw JWTClaimValidationFailed(
        'missing required "$claim" claim',
        payload: claims,
        claim: claim,
        reason: 'missing',
      );
    }
  }

  final issuerClaim = claims['iss'];
  if (issuerClaim != null && issuerClaim is! String) {
    throw _invalidClaim(claims, 'iss', '"iss" claim must be a string');
  }
  if (issuer != null && !issuer.contains(issuerClaim)) {
    throw JWTClaimValidationFailed(
      'unexpected "iss" claim value',
      payload: claims,
      claim: 'iss',
      reason: 'check_failed',
    );
  }

  final subjectClaim = claims['sub'];
  if (subjectClaim != null && subjectClaim is! String) {
    throw _invalidClaim(claims, 'sub', '"sub" claim must be a string');
  }
  if (subject != null && subjectClaim != subject) {
    throw JWTClaimValidationFailed(
      'unexpected "sub" claim value',
      payload: claims,
      claim: 'sub',
      reason: 'check_failed',
    );
  }

  final audienceClaim = claims['aud'];
  if (audienceClaim != null &&
      audienceClaim is! String &&
      (audienceClaim is! List<Object?> ||
          audienceClaim.any((value) => value is! String))) {
    throw _invalidClaim(
      claims,
      'aud',
      '"aud" claim must be a string or an array of strings',
    );
  }
  if (audience != null && !_audienceMatches(audienceClaim, audience)) {
    throw JWTClaimValidationFailed(
      'unexpected "aud" claim value',
      payload: claims,
      claim: 'aud',
      reason: 'check_failed',
    );
  }

  final jwtId = claims['jti'];
  if (jwtId != null && jwtId is! String) {
    throw _invalidClaim(claims, 'jti', '"jti" claim must be a string');
  }

  final now = _epochSeconds(currentDate ?? DateTime.now());
  final tolerance = clockTolerance.inMilliseconds / 1000;

  final iat = _numericClaim(claims, 'iat', required: maxTokenAge != null);
  final nbf = _numericClaim(claims, 'nbf');
  final exp = _numericClaim(claims, 'exp');

  if (nbf != null && nbf > now + tolerance) {
    throw JWTClaimValidationFailed(
      '"nbf" claim timestamp check failed',
      payload: claims,
      claim: 'nbf',
      reason: 'check_failed',
    );
  }

  if (exp != null && exp <= now - tolerance) {
    throw JWTExpired(
      '"exp" claim timestamp check failed',
      payload: claims,
      claim: 'exp',
    );
  }

  if (maxTokenAge != null) {
    final age = now - iat!;
    final maxAge = maxTokenAge.inMilliseconds / 1000;
    if (age - tolerance > maxAge) {
      throw JWTExpired(
        '"iat" claim timestamp check failed (too far in the past)',
        payload: claims,
        claim: 'iat',
      );
    }
    if (age < -tolerance) {
      throw JWTClaimValidationFailed(
        '"iat" claim timestamp check failed (it should be in the past)',
        payload: claims,
        claim: 'iat',
        reason: 'check_failed',
      );
    }
  }
}

bool _audienceMatches(Object? claim, List<String> expected) {
  if (claim is String) return expected.contains(claim);
  if (claim is List<Object?>) {
    return claim.whereType<String>().any(expected.contains);
  }
  return false;
}

num? _numericClaim(
  JwtClaims claims,
  String claim, {
  bool required = false,
}) {
  final value = claims[claim];
  if (value == null) {
    if (required) {
      throw JWTClaimValidationFailed(
        'missing required "$claim" claim',
        payload: claims,
        claim: claim,
        reason: 'missing',
      );
    }
    return null;
  }
  if (value is! num || !value.isFinite) {
    throw _invalidClaim(claims, claim, '"$claim" claim must be a number');
  }
  return value;
}

JWTClaimValidationFailed _invalidClaim(
  JwtClaims claims,
  String claim,
  String message,
) {
  return JWTClaimValidationFailed(
    message,
    payload: claims,
    claim: claim,
    reason: 'invalid',
  );
}

int _numericDate(
  Object value,
  String label, {
  bool relativeToNow = false,
}) {
  if (value is DateTime) return _epochSeconds(value);
  if (value is num && value.isFinite) return value.floor();
  if (value is String) {
    final seconds = _durationSeconds(value);
    if (relativeToNow) return _currentEpochSeconds() + seconds;
    return seconds;
  }
  throw ArgumentError('Invalid $label value');
}

int _currentEpochSeconds() => _epochSeconds(DateTime.now());

int _epochSeconds(DateTime value) {
  return (value.toUtc().millisecondsSinceEpoch / 1000).floor();
}

String _normalizeMediaType(String value) {
  final normalized = value.toLowerCase();
  return value.contains('/') ? normalized : 'application/$normalized';
}

int _durationSeconds(String value) {
  final match = RegExp(
    r'^([+-])?\s*(\d+(?:\.\d+)?)\s*'
    '(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|'
    'days?|d|weeks?|w|years?|yrs?|y)'
    r'(?:\s+(ago|from now))?$',
    caseSensitive: false,
  ).firstMatch(value);
  if (match == null || (match.group(4) != null && match.group(1) != null)) {
    throw ArgumentError('Invalid time period format');
  }

  const multipliers = <String, num>{
    's': 1,
    'm': 60,
    'h': 3600,
    'd': 86400,
    'w': 604800,
    'y': 31557600,
  };
  final unit = match.group(3)!.toLowerCase();
  final multiplier = multipliers[unit[0]]!;
  final seconds = (double.parse(match.group(2)!) * multiplier).round();
  if (match.group(1) == '-' || match.group(4)?.toLowerCase() == 'ago') {
    return -seconds;
  }
  return seconds;
}
