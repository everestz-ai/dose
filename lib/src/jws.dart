/// JSON Web Signature support.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dose/src/base64url.dart';
import 'package:dose/src/crypto_backend.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/json.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';
import 'package:dose/src/webcrypto_backend.dart';

/// Result of verifying a compact JWS.
final class CompactVerifyResult {
  /// Creates a verification result.
  const new({
    required this.payload,
    required this.protectedHeader,
    required this.key,
  });

  /// Verified JWS payload.
  final Uint8List payload;

  /// Parsed protected header.
  final DoseHeader protectedHeader;

  /// Key used for verification.
  final DoseKey key;
}

/// Builds and signs a compact JWS.
final class CompactSign {
  /// Creates a compact JWS signer for [payload].
  new(List<int> payload) : this._(Uint8List.fromList(payload), null);

  new _(
    this._payload,
    this._protectedHeader,
  );

  final Uint8List _payload;
  DoseHeader? _protectedHeader;

  /// Sets the JWS Protected Header. It must contain `alg`.
  CompactSign setProtectedHeader(DoseHeader protectedHeader) {
    _protectedHeader = copyDoseJson(protectedHeader);
    return CompactSign._(_payload, _protectedHeader);
  }

  /// Signs the payload and returns the compact serialization.
  Future<String> sign(
    DoseKey key, {
    CryptoBackend? backend,
  }) async {
    final header = _protectedHeader;
    if (header == null) {
      throw const JWSInvalid('A protected header with "alg" is required');
    }

    final algorithm = jwsAlgorithmFromHeader(header);
    jwsCheckSigningKey(key, algorithm);
    jwsValidateHeader(header);

    final encodedHeader = encodeBase64Url(encodeDoseJson(header));
    final encodedPayload = encodeBase64Url(_payload);
    final signingInput = ascii.encode('$encodedHeader.$encodedPayload');
    final signature = await (backend ?? WebCryptoBackend()).sign(
      algorithm,
      key,
      signingInput,
    );
    return '$encodedHeader.$encodedPayload.${encodeBase64Url(signature)}';
  }
}

/// Verifies a compact JWS using [key].
Future<CompactVerifyResult> compactVerify(
  Object token, {
  DoseKey? key,
  DoseKeyResolver? keyResolver,
  Set<JwsAlgorithm>? algorithms,
  Map<String, bool>? crit,
  CryptoBackend? backend,
}) async {
  if ((key == null) == (keyResolver == null)) {
    throw ArgumentError('Provide exactly one of key or keyResolver');
  }

  final compact = switch (token) {
    String() => token,
    Uint8List() => utf8.decode(token),
    List<int>() => utf8.decode(token),
    _ => throw const JWSInvalid('Compact JWS must be a string or bytes'),
  };
  final parts = compact.split('.');
  if (parts.length != 3) {
    throw const JWSInvalid('Invalid compact JWS');
  }

  final encodedHeader = parts[0];
  final encodedPayload = parts[1];
  final encodedSignature = parts[2];
  final headerBytes = jwsDecodeSegment(encodedHeader, 'protected header');
  final header = jwsParseHeader(headerBytes);
  final algorithm = jwsAlgorithmFromHeader(header);

  if (algorithms != null && !algorithms.contains(algorithm)) {
    throw DoseAlgNotAllowed('${algorithm.name} is not allowed');
  }
  jwsValidateHeader(header, recognizedCrit: crit);

  final resolvedKey = key ?? await keyResolver!(header, compact);
  jwsCheckVerificationKey(resolvedKey, algorithm);

  final signingInput = ascii.encode('$encodedHeader.$encodedPayload');
  final signature = jwsDecodeSegment(encodedSignature, 'signature');
  final valid = await (backend ?? WebCryptoBackend()).verify(
    algorithm,
    resolvedKey,
    signingInput,
    signature,
  );
  if (!valid) {
    throw const JWSSignatureVerificationFailed();
  }

  return CompactVerifyResult(
    payload: jwsDecodeSegment(encodedPayload, 'payload'),
    protectedHeader: header,
    key: resolvedKey,
  );
}

/// Alias for [compactVerify].
Future<CompactVerifyResult> verifyCompact(
  Object token, {
  DoseKey? key,
  DoseKeyResolver? keyResolver,
  Set<JwsAlgorithm>? algorithms,
  Map<String, bool>? crit,
  CryptoBackend? backend,
}) => compactVerify(
  token,
  key: key,
  keyResolver: keyResolver,
  algorithms: algorithms,
  crit: crit,
  backend: backend,
);

/// Reads the JWS algorithm from a JOSE header.
JwsAlgorithm jwsAlgorithmFromHeader(DoseHeader header) {
  final name = header['alg'];
  if (name is! String || name.isEmpty) {
    throw const JWSInvalid('JWS "alg" header is missing or invalid');
  }
  final algorithm = JwsAlgorithm.fromName(name);
  if (algorithm == null) {
    throw DoseNotSupported('Unsupported JWS alg "$name"');
  }
  return algorithm;
}

/// Parses a decoded JWS protected header.
DoseHeader jwsParseHeader(Uint8List bytes) {
  try {
    return decodeDoseJsonObject(bytes);
  } on Object catch (error) {
    throw JWSInvalid('JWS protected header is invalid', cause: error);
  }
}

/// Base64url-decodes a JWS segment, reporting failures as [JWSInvalid].
Uint8List jwsDecodeSegment(String value, String label) {
  try {
    return decodeBase64Url(value);
  } on FormatException catch (error) {
    throw JWSInvalid('JWS $label is not valid base64url', cause: error);
  }
}

/// Checks JWS payload encoding and critical-header extensions.
void jwsValidateHeader(
  DoseHeader header, {
  Map<String, bool>? recognizedCrit,
  bool requireNamesInHeader = true,
}) {
  final b64 = header['b64'];
  if (b64 != null && b64 is! bool) {
    throw const JWSInvalid('JWS "b64" header must be a boolean');
  }
  if (b64 == false) {
    throw const DoseNotSupported(
      'Unencoded JWS payloads are not implemented yet',
    );
  }

  final crit = header['crit'];
  if (crit != null) {
    if (crit is! List<Object?> ||
        crit.isEmpty ||
        crit.any((entry) => entry is! String || entry.isEmpty)) {
      throw const JWSInvalid(
        'JWS "crit" header must be a non-empty string array',
      );
    }
    final names = crit.cast<String>();
    if (names.toSet().length != names.length) {
      throw const JWSInvalid('JWS "crit" header contains duplicates');
    }
    for (final name in names) {
      if (requireNamesInHeader && !header.containsKey(name)) {
        throw JWSInvalid('Critical JWS header "$name" is missing');
      }
      if (name == 'b64') continue;
      if (recognizedCrit?[name] != true) {
        throw DoseNotSupported('Unsupported critical JWS header "$name"');
      }
    }
    if (names.contains('b64') && !header.containsKey('b64')) {
      throw const JWSInvalid('Critical JWS header "b64" is missing');
    }
  }
}

/// Checks that a key can be used to sign with the selected JWS algorithm.
void jwsCheckSigningKey(DoseKey key, JwsAlgorithm algorithm) {
  _checkKeyMetadata(key, algorithm, signing: true);
  if (algorithm.keyType == DoseKeyType.oct) {
    if (key is! OctetKey) {
      throw JWKInvalid('${algorithm.name} requires an octet sequence key');
    }
  } else if (!key.isPrivate) {
    throw const JWKInvalid('Signing requires a private key');
  }
}

/// Checks that a key can verify signatures for the selected JWS algorithm.
void jwsCheckVerificationKey(DoseKey key, JwsAlgorithm algorithm) {
  _checkKeyMetadata(key, algorithm, signing: false);
  if (key.keyType != algorithm.keyType) {
    throw JWKInvalid(
      '${algorithm.name} requires a ${algorithm.keyType.name} key',
    );
  }
}

void _checkKeyMetadata(
  DoseKey key,
  JwsAlgorithm algorithm, {
  required bool signing,
}) {
  if (key.algorithm != null && key.algorithm != algorithm.name) {
    throw JWKInvalid('Key algorithm does not allow ${algorithm.name}');
  }
  if (key.use != null && key.use != 'sig') {
    throw const JWKInvalid('Key is not intended for signatures');
  }
  if (key.keyOps.isNotEmpty) {
    final operation = signing ? 'sign' : 'verify';
    if (!key.keyOps.contains(operation)) {
      throw JWKInvalid('Key operations do not allow $operation');
    }
  }
  if (algorithm.family == JwsAlgorithmFamily.ecdsa && key is EcPublicKey) {
    if (key.curve != algorithm.curve) {
      throw JWKInvalid(
        '${algorithm.name} requires ${algorithm.curve}, got ${key.curve}',
      );
    }
  }
}
