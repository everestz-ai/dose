/// Errors thrown by the `dose` library.
///
/// Error codes are stable identifiers intended for programmatic handling.
library;

import 'package:dose/src/types.dart';

/// Base class for all dose errors.
class DoseError implements Exception {
  /// Creates a dose error.
  const new(this.message, {this.cause});

  /// Stable library error code.
  String get code => 'ERR_DOSE_GENERIC';

  /// Human-readable description.
  final String message;

  /// Underlying cause, when available.
  final Object? cause;

  @override
  String toString() => '$code: $message';
}

/// An algorithm is not allowed by the caller's policy.
class DoseAlgNotAllowed extends DoseError {
  /// Creates an algorithm-not-allowed error.
  const new([super.message = 'algorithm not allowed']);

  @override
  String get code => 'ERR_DOSE_ALG_NOT_ALLOWED';
}

/// A requested algorithm or feature is not supported.
class DoseNotSupported extends DoseError {
  /// Creates a not-supported error.
  const new([super.message = 'not supported']);

  @override
  String get code => 'ERR_DOSE_NOT_SUPPORTED';
}

/// A JSON Web Key is invalid.
class JWKInvalid extends DoseError {
  /// Creates an invalid-JWK error.
  const new([super.message = 'JWK is invalid']);

  @override
  String get code => 'ERR_JWK_INVALID';
}

/// A JSON Web Key Set is invalid.
class JWKSInvalid extends DoseError {
  /// Creates an invalid-JWKS error.
  const new([super.message = 'JWKS is invalid']);

  @override
  String get code => 'ERR_JWKS_INVALID';
}

/// No key in a JWKS matches the token.
class JWKSNoMatchingKey extends DoseError {
  /// Creates a no-matching-key error.
  const new([
    super.message = 'no applicable key found in the JSON Web Key Set',
  ]);

  @override
  String get code => 'ERR_JWKS_NO_MATCHING_KEY';
}

/// More than one key in a JWKS matches the token.
class JWKSMultipleMatchingKeys extends DoseError {
  /// Creates a multiple-matching-keys error.
  const new([
    super.message = 'multiple matching keys found in the JSON Web Key Set',
  ]);

  @override
  String get code => 'ERR_JWKS_MULTIPLE_MATCHING_KEYS';
}

/// A remote JWKS request timed out.
class JWKSTimeout extends DoseError {
  /// Creates a JWKS timeout error.
  const new([super.message = 'request timed out']);

  @override
  String get code => 'ERR_JWKS_TIMEOUT';
}

/// A JWS is malformed.
class JWSInvalid extends DoseError {
  /// Creates an invalid-JWS error.
  const new(super.message, {super.cause});

  @override
  String get code => 'ERR_JWS_INVALID';
}

/// JWS signature verification failed.
class JWSSignatureVerificationFailed extends DoseError {
  /// Creates a signature-verification failure.
  const new([
    super.message = 'signature verification failed',
  ]);

  @override
  String get code => 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED';
}

/// A JWE is malformed.
class JWEInvalid extends DoseError {
  /// Creates an invalid-JWE error.
  const new(super.message, {super.cause});

  @override
  String get code => 'ERR_JWE_INVALID';
}

/// JWE decryption or authentication failed.
class JWEDecryptionFailed extends DoseError {
  /// Creates a decryption failure.
  const new([
    super.message = 'decryption operation failed',
  ]);

  @override
  String get code => 'ERR_JWE_DECRYPTION_FAILED';
}

/// A JWT is malformed.
class JWTInvalid extends DoseError {
  /// Creates an invalid-JWT error.
  const new(super.message, {super.cause});

  @override
  String get code => 'ERR_JWT_INVALID';
}

/// JWT claim validation failed.
class JWTClaimValidationFailed extends DoseError {
  /// Creates a claim-validation failure.
  const new(
    super.message, {
    required this.payload,
    this.claim = 'unspecified',
    this.reason = 'unspecified',
  });

  @override
  String get code => 'ERR_JWT_CLAIM_VALIDATION_FAILED';

  /// Claims parsed from the token. Authentication, when used, has already
  /// completed successfully.
  final JwtClaims payload;

  /// Claim that failed validation.
  final String claim;

  /// Machine-readable reason.
  final String reason;
}

/// A JWT has expired or is older than the configured maximum token age.
class JWTExpired extends JWTClaimValidationFailed {
  /// Creates an expiration failure.
  const new(
    super.message, {
    required super.payload,
    required super.claim,
    super.reason = 'check_failed',
  });

  @override
  String get code => 'ERR_JWT_EXPIRED';
}
