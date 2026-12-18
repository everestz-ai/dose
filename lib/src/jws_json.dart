/// JSON Web Signature JSON Serialization support.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dose/src/base64url.dart';
import 'package:dose/src/crypto_backend.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/json.dart';
import 'package:dose/src/jws.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';
import 'package:dose/src/webcrypto_backend.dart';

/// Result of verifying a JWS JSON Serialization.
final class JwsJsonVerifyResult {
  /// Creates a verification result.
  const new({
    required this.payload,
    required this.protectedHeader,
    required this.unprotectedHeader,
    required this.header,
    required this.key,
    required this.signatureIndex,
  });

  /// Verified payload bytes.
  final Uint8List payload;

  /// Protected header of the verified signature.
  final DoseHeader protectedHeader;

  /// Unprotected header of the verified signature.
  final DoseHeader unprotectedHeader;

  /// Union of the protected and unprotected headers.
  final DoseHeader header;

  /// Key used to verify the signature.
  final DoseKey key;

  /// Index of the verified signature in a general serialization.
  final int signatureIndex;
}

/// Builds a JWS JSON Serialization.
final class JwsJsonSign {
  /// Creates a flattened serialization for one signature.
  new flattened(List<int> payload)
    : this._(false, Uint8List.fromList(payload), [], null, null);

  /// Creates a general serialization with one or more signatures.
  new general(List<int> payload)
    : this._(true, Uint8List.fromList(payload), [], null, null);

  new _(
    this._general,
    this._payload,
    this._signatures,
    this._protectedHeader,
    this._unprotectedHeader,
  );

  final bool _general;
  final Uint8List _payload;
  final List<_PendingJwsJsonSignature> _signatures;

  DoseHeader? _protectedHeader;
  DoseHeader? _unprotectedHeader;

  JwsJsonSign _copy() => JwsJsonSign._(
    _general,
    _payload,
    _signatures,
    _protectedHeader,
    _unprotectedHeader,
  );

  /// Sets the protected header for a flattened JWS.
  JwsJsonSign setProtectedHeader(DoseHeader protectedHeader) {
    _requireFlattened('setProtectedHeader');
    _protectedHeader = Map<String, Object?>.from(protectedHeader);
    return _copy();
  }

  /// Sets the unprotected header for a flattened JWS.
  JwsJsonSign setUnprotectedHeader(DoseHeader unprotectedHeader) {
    _requireFlattened('setUnprotectedHeader');
    _unprotectedHeader = Map<String, Object?>.from(unprotectedHeader);
    return _copy();
  }

  /// Adds a signature to a general JWS.
  JwsJsonSign addSignature({
    required DoseKey key,
    DoseHeader? protectedHeader,
    DoseHeader? unprotectedHeader,
    CryptoBackend? backend,
  }) {
    if (!_general) {
      throw StateError('addSignature is only available for general JWS');
    }
    _signatures.add(
      _PendingJwsJsonSignature(
        key: key,
        protectedHeader: protectedHeader == null
            ? null
            : Map<String, Object?>.from(protectedHeader),
        unprotectedHeader: unprotectedHeader == null
            ? null
            : Map<String, Object?>.from(unprotectedHeader),
        backend: backend,
      ),
    );
    return _copy();
  }

  /// Signs the payload and returns the JSON serialization.
  ///
  /// For flattened serializations, [key] is required. For general
  /// serializations, omit [key] and configure signatures with [addSignature].
  Future<DoseJson> sign([DoseKey? key, CryptoBackend? backend]) async {
    final signatures = <_PendingJwsJsonSignature>[];
    if (_general) {
      if (key != null) {
        throw ArgumentError('Use addSignature when creating a general JWS');
      }
      if (_signatures.isEmpty) {
        throw const JWSInvalid('A general JWS requires at least one signature');
      }
      signatures.addAll(_signatures);
    } else {
      if (key == null) {
        throw ArgumentError('A key is required for a flattened JWS');
      }
      signatures.add(
        _PendingJwsJsonSignature(
          key: key,
          protectedHeader: _protectedHeader,
          unprotectedHeader: _unprotectedHeader,
          backend: backend,
        ),
      );
    }

    final encodedPayload = encodeBase64Url(_payload);
    final encodedSignatures = <DoseJson>[];
    for (final signature in signatures) {
      encodedSignatures.add(
        await _signOne(signature, encodedPayload),
      );
    }

    if (!_general) {
      return <String, Object?>{
        'payload': encodedPayload,
        ...encodedSignatures.single,
      };
    }
    return <String, Object?>{
      'payload': encodedPayload,
      'signatures': encodedSignatures,
    };
  }

  Future<DoseJson> _signOne(
    _PendingJwsJsonSignature pending,
    String encodedPayload,
  ) async {
    final protectedHeader =
        pending.protectedHeader ?? const <String, Object?>{};
    final unprotectedHeader =
        pending.unprotectedHeader ?? const <String, Object?>{};
    final doseHeader = _joinedHeaders(protectedHeader, unprotectedHeader);

    final algorithm = jwsAlgorithmFromHeader(doseHeader);
    jwsValidateHeader(protectedHeader, requireNamesInHeader: false);
    _validateJwsJsonCritNames(protectedHeader, doseHeader);
    jwsCheckSigningKey(pending.key, algorithm);

    final encodedProtected = protectedHeader.isEmpty
        ? null
        : encodeBase64Url(encodeDoseJson(protectedHeader));
    final signingInput = ascii.encode(
      '${encodedProtected ?? ''}.$encodedPayload',
    );
    final signature = await (pending.backend ?? _defaultBackend).sign(
      algorithm,
      pending.key,
      signingInput,
    );

    return <String, Object?>{
      'protected': ?encodedProtected,
      if (pending.unprotectedHeader != null) 'header': unprotectedHeader,
      'signature': encodeBase64Url(signature),
    };
  }

  void _requireFlattened(String method) {
    if (_general) {
      throw StateError('$method is only available for flattened JWS');
    }
  }
}

/// Verifies a JWS JSON Serialization.
Future<JwsJsonVerifyResult> jwsJsonVerify(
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

  final json = _decodeJsonObject(token);
  final serializedToken = switch (token) {
    String() => token,
    _ => jsonEncode(json),
  };
  final payloadValue = json['payload'];
  if (payloadValue is! String) {
    throw const JWSInvalid('JWS payload must be a base64url string');
  }
  final payload = jwsDecodeSegment(payloadValue, 'payload');

  final signatureEntries = _signatureEntries(json);
  final candidates = <_JwsJsonCandidate>[];
  Exception? parseError;
  for (var index = 0; index < signatureEntries.length; index++) {
    try {
      candidates.add(_parseSignature(signatureEntries[index], index));
    } on Exception catch (error) {
      parseError ??= error;
    }
  }
  if (candidates.isEmpty) {
    if (parseError != null) throw parseError;
    throw const JWSInvalid('JWS signature is missing');
  }

  Exception? firstError;
  for (final candidate in candidates) {
    try {
      final algorithm = jwsAlgorithmFromHeader(candidate.header);
      if (algorithms != null && !algorithms.contains(algorithm)) {
        throw DoseAlgNotAllowed('${algorithm.name} is not allowed');
      }
      jwsValidateHeader(
        candidate.protectedHeader,
        recognizedCrit: crit,
        requireNamesInHeader: false,
      );
      _validateJwsJsonCritNames(candidate.protectedHeader, candidate.header);
      final resolvedKey =
          key ?? await keyResolver!(candidate.header, serializedToken);
      jwsCheckVerificationKey(resolvedKey, algorithm);

      final signingInput = ascii.encode(
        '${candidate.encodedProtected ?? ''}.$payloadValue',
      );
      final valid = await (backend ?? _defaultBackend).verify(
        algorithm,
        resolvedKey,
        signingInput,
        candidate.signature,
      );
      if (!valid) {
        throw const JWSSignatureVerificationFailed();
      }

      return JwsJsonVerifyResult(
        payload: payload,
        protectedHeader: candidate.protectedHeader,
        unprotectedHeader: candidate.unprotectedHeader,
        header: candidate.header,
        key: resolvedKey,
        signatureIndex: candidate.index,
      );
    } on Exception catch (error) {
      firstError ??= error;
    }
  }

  if (firstError != null) {
    throw firstError;
  }
  if (parseError != null) {
    throw parseError;
  }
  throw const JWSSignatureVerificationFailed();
}

final _defaultBackend = WebCryptoBackend();

DoseJson _decodeJsonObject(Object token) {
  try {
    final value = switch (token) {
      String() => jsonDecode(token),
      Uint8List() => jsonDecode(utf8.decode(token)),
      List<int>() => jsonDecode(utf8.decode(token)),
      Map() => token,
      _ => throw const JWSInvalid('JWS JSON must be a JSON object'),
    };
    if (value is! Map) {
      throw const JWSInvalid('JWS JSON must be a JSON object');
    }
    return value.map((key, value) {
      if (key is! String) {
        throw const JWSInvalid('JWS JSON member names must be strings');
      }
      return MapEntry<String, Object?>(key, value);
    });
  } on DoseError {
    rethrow;
  } on Object catch (error) {
    throw JWSInvalid('JWS JSON is invalid', cause: error);
  }
}

List<DoseJson> _signatureEntries(DoseJson json) {
  final signatures = json['signatures'];
  if (signatures != null) {
    if (signatures is! List<Object?> || signatures.isEmpty) {
      throw const JWSInvalid('JWS "signatures" must be a non-empty array');
    }
    return signatures
        .map((entry) {
          if (entry is! Map) {
            throw const JWSInvalid('JWS signature entry must be an object');
          }
          return _stringKeyMap(entry);
        })
        .toList(growable: false);
  }

  if (json.containsKey('signature')) {
    return <DoseJson>[json];
  }
  throw const JWSInvalid('JWS signature is missing');
}

_JwsJsonCandidate _parseSignature(DoseJson json, int index) {
  final protected = json['protected'];
  final header = json['header'];
  final signature = json['signature'];

  if (protected != null && protected is! String) {
    throw const JWSInvalid('JWS protected header must be a string');
  }
  if (header != null && header is! Map) {
    throw const JWSInvalid('JWS unprotected header must be an object');
  }
  if (protected == null && header == null) {
    throw const JWSInvalid(
      'JWS signature must have a protected or unprotected header',
    );
  }
  if (signature is! String) {
    throw const JWSInvalid('JWS signature must be a base64url string');
  }

  final protectedHeader = protected == null
      ? <String, Object?>{}
      : jwsParseHeader(
          jwsDecodeSegment(protected as String, 'protected header'),
        );
  final unprotectedHeader = header == null
      ? <String, Object?>{}
      : _stringKeyMap(header as Map);
  final doseHeader = _joinedHeaders(protectedHeader, unprotectedHeader);

  return _JwsJsonCandidate(
    index: index,
    encodedProtected: protected as String?,
    protectedHeader: protectedHeader,
    unprotectedHeader: unprotectedHeader,
    header: doseHeader,
    signature: jwsDecodeSegment(signature, 'signature'),
  );
}

DoseJson _stringKeyMap(Map<Object?, Object?> value) {
  return value.map((key, entry) {
    if (key is! String) {
      throw const JWSInvalid('JWS JSON member names must be strings');
    }
    return MapEntry<String, Object?>(key, entry);
  });
}

void _validateJwsJsonCritNames(
  DoseHeader protectedHeader,
  DoseHeader doseHeader,
) {
  final crit = protectedHeader['crit'];
  if (crit == null) return;
  if (crit is! List<Object?> ||
      crit.isEmpty ||
      crit.any((entry) => entry is! String || entry.isEmpty)) {
    throw const JWSInvalid(
      'JWS "crit" header must be a non-empty string array',
    );
  }
  for (final name in crit.cast<String>()) {
    if (!doseHeader.containsKey(name)) {
      throw JWSInvalid('Critical JWS header "$name" is missing');
    }
  }
}

DoseHeader _joinedHeaders(
  DoseHeader protectedHeader,
  DoseHeader unprotectedHeader,
) {
  for (final name in ['b64', 'crit']) {
    if (unprotectedHeader.containsKey(name)) {
      throw JWSInvalid('JWS "$name" must be in the protected header');
    }
  }
  for (final name in protectedHeader.keys) {
    if (unprotectedHeader.containsKey(name)) {
      throw JWSInvalid(
        'JWS protected and unprotected header "$name" must be disjoint',
      );
    }
  }
  return <String, Object?>{
    ...protectedHeader,
    ...unprotectedHeader,
  };
}

final class _PendingJwsJsonSignature {
  const new({
    required this.key,
    required this.protectedHeader,
    required this.unprotectedHeader,
    required this.backend,
  });

  final DoseKey key;
  final DoseHeader? protectedHeader;
  final DoseHeader? unprotectedHeader;
  final CryptoBackend? backend;
}

final class _JwsJsonCandidate {
  const new({
    required this.index,
    required this.encodedProtected,
    required this.protectedHeader,
    required this.unprotectedHeader,
    required this.header,
    required this.signature,
  });

  final int index;
  final String? encodedProtected;
  final DoseHeader protectedHeader;
  final DoseHeader unprotectedHeader;
  final DoseHeader header;
  final Uint8List signature;
}
