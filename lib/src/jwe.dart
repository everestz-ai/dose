/// JSON Web Encryption and encrypted JWT support.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dose/src/base64url.dart';
import 'package:dose/src/ec.dart';
import 'package:dose/src/errors.dart';
import 'package:dose/src/json.dart';
import 'package:dose/src/jwe_crypto.dart';
import 'package:dose/src/jwe_crypto_helpers.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';
import 'package:dose/src/webcrypto_backend.dart';

/// Result of decrypting a JWE.
final class JweDecryptResult {
  /// Creates a decryption result.
  const new({
    required this.plaintext,
    required this.protectedHeader,
    required this.unprotectedHeader,
    required this.header,
    required this.key,
    required this.algorithm,
    required this.encryption,
    required this.recipientIndex,
  });

  /// Authenticated plaintext.
  final Uint8List plaintext;

  /// Shared protected header.
  final DoseHeader protectedHeader;

  /// Shared unprotected header and recipient header.
  final DoseHeader unprotectedHeader;

  /// Union of all headers used by the selected recipient.
  final DoseHeader header;

  /// Key used to decrypt.
  final DoseKey key;

  /// Key-management algorithm used by the selected recipient.
  final JweAlgorithm algorithm;

  /// Content-encryption algorithm.
  final JweEncryption encryption;

  /// Index of the recipient in a general JSON serialization.
  final int recipientIndex;
}

/// JWE encryption and decryption operations.
final class Jwe {
  const new _();

  /// Encrypts [plaintext] as a compact JWE.
  static Future<String> encrypt(
    List<int> plaintext, {
    required DoseKey key,
    required JweAlgorithm algorithm,
    required JweEncryption encryption,
    DoseHeader? header,
    JweCryptoBackend? backend,
  }) {
    final crypto = backend ?? WebCryptoBackend();
    _checkJweSupport(crypto, algorithm, encryption);
    _checkJweKey(key, algorithm, encryption, encrypting: true);

    final protectedHeader = <String, Object?>{
      'alg': algorithm.name,
      'enc': encryption.name,
      ...?header,
    };
    protectedHeader['alg'] = algorithm.name;
    protectedHeader['enc'] = encryption.name;
    _validateJweProtectedHeader(protectedHeader);
    return _encryptCompact(
      crypto,
      Uint8List.fromList(plaintext),
      key,
      algorithm,
      encryption,
      protectedHeader,
    );
  }

  /// Decrypts a compact or JSON-serialized JWE.
  ///
  /// Failed key recovery and failed content authentication both produce
  /// [JWEDecryptionFailed].
  static Future<JweDecryptResult> decrypt(
    Object token, {
    required Set<JweAlgorithm> algorithms,
    required Set<JweEncryption> encryptions,
    DoseKey? key,
    DoseKeyResolver? keyResolver,
    Map<String, bool>? crit,
    int maxPbes2Count = 1000000,
    JweCryptoBackend? backend,
  }) {
    if ((key == null) == (keyResolver == null)) {
      throw ArgumentError('Provide exactly one of key or keyResolver');
    }
    if (algorithms.isEmpty || encryptions.isEmpty) {
      throw ArgumentError('Algorithm allowlists must not be empty');
    }
    if (maxPbes2Count <= 0) {
      throw ArgumentError('maxPbes2Count must be positive');
    }
    final crypto = backend ?? WebCryptoBackend();
    return _decryptJwe(
      token,
      key: key,
      keyResolver: keyResolver,
      algorithms: algorithms,
      encryptions: encryptions,
      crit: crit,
      maxPbes2Count: maxPbes2Count,
      backend: crypto,
    );
  }
}

/// Encrypts [plaintext] as a compact JWE.
Future<String> jweEncrypt(
  List<int> plaintext, {
  required DoseKey key,
  required JweAlgorithm algorithm,
  required JweEncryption encryption,
  DoseHeader? header,
  JweCryptoBackend? backend,
}) => Jwe.encrypt(
  plaintext,
  key: key,
  algorithm: algorithm,
  encryption: encryption,
  header: header,
  backend: backend,
);

/// Decrypts a compact or JSON-serialized JWE.
Future<JweDecryptResult> jweDecrypt(
  Object token, {
  required Set<JweAlgorithm> algorithms,
  required Set<JweEncryption> encryptions,
  DoseKey? key,
  DoseKeyResolver? keyResolver,
  Map<String, bool>? crit,
  int maxPbes2Count = 1000000,
  JweCryptoBackend? backend,
}) => Jwe.decrypt(
  token,
  key: key,
  keyResolver: keyResolver,
  algorithms: algorithms,
  encryptions: encryptions,
  crit: crit,
  maxPbes2Count: maxPbes2Count,
  backend: backend,
);

/// Builds a JWE JSON Serialization.
final class JweJsonEncrypt {
  /// Creates a flattened serialization for one recipient.
  new flattened(
    List<int> plaintext, {
    required JweAlgorithm this._algorithm,
    required this._encryption,
  }) : _general = false,
       _plaintext = Uint8List.fromList(plaintext),
       _recipients = [];

  /// Creates a general serialization with one or more recipients.
  new general(
    List<int> plaintext, {
    required this._encryption,
  }) : _general = true,
       _algorithm = null,
       _plaintext = Uint8List.fromList(plaintext),
       _recipients = [];

  new _(
    this._general,
    this._algorithm,
    this._encryption,
    this._plaintext,
    this._recipients,
    this._protectedHeader,
    this._unprotectedHeader,
    this._aad,
    this._recipientHeader,
  );

  final bool _general;
  final JweAlgorithm? _algorithm;
  final JweEncryption _encryption;
  final Uint8List _plaintext;
  final List<_PendingJweRecipient> _recipients;

  DoseHeader? _protectedHeader;
  DoseHeader? _unprotectedHeader;
  Uint8List? _aad;
  DoseHeader? _recipientHeader;

  JweJsonEncrypt _copy() => JweJsonEncrypt._(
    _general,
    _algorithm,
    _encryption,
    _plaintext,
    _recipients,
    _protectedHeader,
    _unprotectedHeader,
    _aad,
    _recipientHeader,
  );

  /// Sets the shared protected header.
  JweJsonEncrypt setProtectedHeader(DoseHeader protectedHeader) {
    _protectedHeader = Map<String, Object?>.from(protectedHeader);
    return _copy();
  }

  /// Sets the shared unprotected header.
  JweJsonEncrypt setUnprotectedHeader(DoseHeader unprotectedHeader) {
    _unprotectedHeader = Map<String, Object?>.from(unprotectedHeader);
    return _copy();
  }

  /// Alias for [setUnprotectedHeader].
  JweJsonEncrypt setSharedUnprotectedHeader(DoseHeader unprotectedHeader) =>
      setUnprotectedHeader(unprotectedHeader);

  /// Sets additional authenticated data for a JSON serialization.
  JweJsonEncrypt setAdditionalAuthenticatedData(List<int> aad) {
    _aad = Uint8List.fromList(aad);
    return _copy();
  }

  /// Sets the per-recipient unprotected header for a flattened JWE.
  JweJsonEncrypt setHeader(DoseHeader header) {
    if (_general) {
      throw StateError('setHeader is only available for flattened JWE');
    }
    _recipientHeader = Map<String, Object?>.from(header);
    return _copy();
  }

  /// Alias for [setHeader].
  JweJsonEncrypt setRecipientHeader(DoseHeader header) => setHeader(header);

  /// Adds a recipient to a general JWE.
  JweJsonEncrypt addRecipient({
    required DoseKey key,
    required JweAlgorithm algorithm,
    DoseHeader? header,
  }) {
    if (!_general) {
      throw StateError('addRecipient is only available for general JWE');
    }
    _recipients.add(
      _PendingJweRecipient(
        key: key,
        algorithm: algorithm,
        header: header == null ? null : Map<String, Object?>.from(header),
      ),
    );
    return _copy();
  }

  /// Encrypts and returns the JSON serialization.
  ///
  /// For flattened serializations, [key] is required. For general
  /// serializations, omit [key] and add recipients with [addRecipient].
  Future<DoseJson> encrypt([DoseKey? key, JweCryptoBackend? backend]) {
    final crypto = backend ?? WebCryptoBackend();
    _checkJweEncryptionSupport(crypto, _encryption);

    final recipients = <_PendingJweRecipient>[];
    if (_general) {
      if (key != null) {
        throw ArgumentError('Use addRecipient when creating a general JWE');
      }
      if (_recipients.isEmpty) {
        throw const JWEInvalid('A general JWE requires at least one recipient');
      }
      recipients.addAll(_recipients);
    } else {
      if (key == null) {
        throw ArgumentError('A key is required for a flattened JWE');
      }
      recipients.add(
        _PendingJweRecipient(
          key: key,
          algorithm: _algorithm!,
          header: _recipientHeader,
        ),
      );
    }

    for (final recipient in recipients) {
      _checkJweSupport(crypto, recipient.algorithm, _encryption);
      _checkJweKey(
        recipient.key,
        recipient.algorithm,
        _encryption,
        encrypting: true,
      );
    }
    if (recipients.length > 1 &&
        recipients.any(
          (recipient) => _usesDirectCek(recipient.algorithm),
        )) {
      throw const JWEInvalid(
        'Direct key-management algorithms allow only one recipient',
      );
    }

    final protectedHeader = <String, Object?>{
      ...?_protectedHeader,
      'enc': _encryption.name,
    };
    if (_general) {
      final sharedAlgorithm = protectedHeader['alg'];
      if (sharedAlgorithm != null) {
        if (sharedAlgorithm is! String) {
          throw const JWEInvalid('JWE "alg" must be a string');
        }
        for (final recipient in recipients) {
          if (recipient.algorithm.name != sharedAlgorithm) {
            throw const JWEInvalid(
              'General JWE recipients must use the shared "alg"',
            );
          }
        }
      }
    } else {
      protectedHeader['alg'] = _algorithm!.name;
    }
    _validateJweProtectedHeader(protectedHeader);
    final unprotectedHeader = <String, Object?>{...?_unprotectedHeader};
    _validateJweUnprotectedExtension(unprotectedHeader);

    return _encryptJson(
      crypto,
      plaintext: _plaintext,
      encryption: _encryption,
      protectedHeader: protectedHeader,
      unprotectedHeader: unprotectedHeader,
      aad: _aad,
      recipients: recipients,
      general: _general,
    );
  }
}

Future<String> _encryptCompact(
  JweCryptoBackend crypto,
  Uint8List plaintext,
  DoseKey key,
  JweAlgorithm algorithm,
  JweEncryption encryption,
  DoseHeader protectedHeader,
) async {
  Uint8List? cek;
  if (!_usesDirectCek(algorithm)) {
    cek = crypto.randomBytes(encryption.cekBits ~/ 8);
  }

  final keyResult = await crypto.encryptKey(
    algorithm: algorithm,
    encryption: encryption,
    key: key,
    cek: cek,
    header: protectedHeader,
  );
  cek ??= keyResult.cek;
  if (cek == null) {
    throw const JWEInvalid('Key management did not produce a CEK');
  }

  final finalProtected = <String, Object?>{
    ...protectedHeader,
    ...keyResult.headerParameters,
  };
  _validateJweCritNames(finalProtected, finalProtected);
  final encodedProtected = encodeBase64Url(encodeDoseJson(finalProtected));
  final aad = Uint8List.fromList(ascii.encode(encodedProtected));
  final iv = crypto.randomBytes(_ivLength(encryption));
  final content = await crypto.encryptContent(
    encryption: encryption,
    cek: cek,
    plaintext: plaintext,
    aad: aad,
    iv: iv,
  );

  return [
    encodedProtected,
    encodeBase64Url(keyResult.encryptedKey),
    encodeBase64Url(content.iv),
    encodeBase64Url(content.ciphertext),
    encodeBase64Url(content.tag),
  ].join('.');
}

Future<DoseJson> _encryptJson(
  JweCryptoBackend crypto, {
  required Uint8List plaintext,
  required JweEncryption encryption,
  required DoseHeader protectedHeader,
  required DoseHeader unprotectedHeader,
  required Uint8List? aad,
  required List<_PendingJweRecipient> recipients,
  required bool general,
}) async {
  final multiple = recipients.length > 1;
  Uint8List? sharedCek;
  if (multiple) {
    sharedCek = crypto.randomBytes(encryption.cekBits ~/ 8);
  } else if (!_usesDirectCek(recipients.single.algorithm)) {
    sharedCek = crypto.randomBytes(encryption.cekBits ~/ 8);
  }

  final recipientJson = <DoseJson>[];
  final finalRecipientHeaders = <DoseHeader>[];
  for (final recipient in recipients) {
    final recipientHeader = <String, Object?>{
      ...?recipient.header,
    };
    _validateJweUnprotectedExtension(recipientHeader);
    if (!protectedHeader.containsKey('alg')) {
      recipientHeader['alg'] = recipient.algorithm.name;
    }
    final merged = _mergeJweHeaders(
      protectedHeader,
      unprotectedHeader,
      recipientHeader,
    );
    final keyResult = await crypto.encryptKey(
      algorithm: recipient.algorithm,
      encryption: encryption,
      key: recipient.key,
      cek: sharedCek,
      header: merged,
    );
    if (_usesDirectCek(recipient.algorithm)) {
      if (keyResult.cek == null) {
        throw const JWEInvalid('Key management did not produce a CEK');
      }
      sharedCek = keyResult.cek;
    }
    final finalHeader = <String, Object?>{
      ...recipientHeader,
      ...keyResult.headerParameters,
    };
    final finalDoseHeader = _mergeJweHeaders(
      protectedHeader,
      unprotectedHeader,
      finalHeader,
    );
    _validateJweCritNames(protectedHeader, finalDoseHeader);
    finalRecipientHeaders.add(finalHeader);
    recipientJson.add(<String, Object?>{
      if (finalHeader.isNotEmpty) 'header': finalHeader,
      'encrypted_key': encodeBase64Url(keyResult.encryptedKey),
    });
  }

  final cek = sharedCek;
  if (cek == null) {
    throw const JWEInvalid('Key management did not produce a CEK');
  }
  final encodedProtected = encodeBase64Url(encodeDoseJson(protectedHeader));
  final encodedAad = aad == null ? null : encodeBase64Url(aad);
  final aadInput = ascii.encode(
    encodedAad == null ? encodedProtected : '$encodedProtected.$encodedAad',
  );
  final content = await crypto.encryptContent(
    encryption: encryption,
    cek: cek,
    plaintext: plaintext,
    aad: Uint8List.fromList(aadInput),
    iv: crypto.randomBytes(_ivLength(encryption)),
  );

  final shared = <String, Object?>{
    'protected': encodedProtected,
    if (unprotectedHeader.isNotEmpty) 'unprotected': unprotectedHeader,
    'aad': ?encodedAad,
    'iv': encodeBase64Url(content.iv),
    'ciphertext': encodeBase64Url(content.ciphertext),
    'tag': encodeBase64Url(content.tag),
  };

  if (!general) {
    return <String, Object?>{
      ...shared,
      ...recipientJson.single,
    };
  }

  return <String, Object?>{
    ...shared,
    'recipients': recipientJson,
  };
}

Future<JweDecryptResult> _decryptJwe(
  Object token, {
  required DoseKey? key,
  required DoseKeyResolver? keyResolver,
  required Set<JweAlgorithm> algorithms,
  required Set<JweEncryption> encryptions,
  required Map<String, bool>? crit,
  required int maxPbes2Count,
  required JweCryptoBackend backend,
}) async {
  final envelope = _parseJwe(token);
  _validateJweProtectedHeader(envelope.protectedHeader);
  final serializedToken = switch (token) {
    String() => token,
    Uint8List() => utf8.decode(token),
    List<int>() => utf8.decode(token),
    _ => keyResolver == null ? '' : _serializeJweForResolver(token),
  };

  final candidates = <_JweDecryptionCandidate>[];
  JweEncryption? commonEncryption;
  var disallowed = false;
  var direct = false;
  for (var index = 0; index < envelope.recipients.length; index++) {
    final recipient = envelope.recipients[index];
    final recipientIndex = recipient.index;
    _validateJweUnprotectedExtension(envelope.unprotectedHeader);
    _validateJweUnprotectedExtension(recipient.header);
    final header = _mergeJweHeaders(
      envelope.protectedHeader,
      envelope.unprotectedHeader,
      recipient.header,
    );
    final algorithmName = header['alg'];
    final encryptionName = header['enc'];
    if (algorithmName is! String || algorithmName.isEmpty) {
      throw const JWEInvalid('JWE "alg" header is missing or invalid');
    }
    if (encryptionName is! String || encryptionName.isEmpty) {
      throw const JWEInvalid('JWE "enc" header is missing or invalid');
    }
    final algorithm = JweAlgorithm.fromName(algorithmName);
    final encryption = JweEncryption.fromName(encryptionName);
    if (algorithm == null) {
      throw DoseNotSupported('Unsupported JWE alg "$algorithmName"');
    }
    if (encryption == null) {
      throw DoseNotSupported('Unsupported JWE enc "$encryptionName"');
    }
    direct = direct || _usesDirectCek(algorithm);
    commonEncryption ??= encryption;
    if (commonEncryption != encryption) {
      throw const JWEInvalid('All JWE recipients must use the same "enc"');
    }
    if (!algorithms.contains(algorithm) || !encryptions.contains(encryption)) {
      disallowed = true;
      continue;
    }
    _validateJweCrit(envelope.protectedHeader, header, crit);
    _validateJweZip(envelope.protectedHeader, header);
    if (algorithm.family == JweKeyManagementFamily.pbes2) {
      final p2c = header['p2c'];
      if (p2c is! int || p2c <= 0) {
        throw const JWEInvalid('PBES2 "p2c" header is invalid');
      }
      if (p2c > maxPbes2Count) {
        throw const JWEInvalid('PBES2 iteration count is too large');
      }
    }
    _checkJweSupport(backend, algorithm, encryption);
    candidates.add(
      _JweDecryptionCandidate(
        index: recipientIndex,
        algorithm: algorithm,
        encryption: encryption,
        header: header,
        encryptedKey: recipient.encryptedKey,
        recipientHeader: recipient.header,
      ),
    );
  }

  if (candidates.isEmpty) {
    if (disallowed) {
      throw const DoseAlgNotAllowed('JWE algorithm is not allowed');
    }
    throw const JWEInvalid('JWE has no usable recipients');
  }
  if (direct && envelope.recipients.length > 1) {
    throw const JWEInvalid(
      'Direct key-management algorithms allow only one recipient',
    );
  }

  final aad = _jweAad(envelope.encodedProtected, envelope.encodedAad);
  late final iv = _decodeJweCiphertextMember(envelope.iv);
  late final ciphertext = _decodeJweCiphertextMember(envelope.ciphertext);
  late final tag = _decodeJweCiphertextMember(envelope.tag);
  for (final candidate in candidates) {
    final DoseKey resolvedKey;
    try {
      resolvedKey =
          key ?? await keyResolver!(candidate.header, serializedToken);
    } on Object {
      continue;
    }
    try {
      _checkJweKey(
        resolvedKey,
        candidate.algorithm,
        candidate.encryption,
        encrypting: false,
      );
    } on JWKInvalid {
      if (key != null && candidates.length == 1) rethrow;
      continue;
    }

    final cekLength = candidate.encryption.cekBits ~/ 8;
    final fallbackCek = backend.randomBytes(cekLength);
    Uint8List? recoveredCek;
    try {
      final cek = await backend.decryptKey(
        algorithm: candidate.algorithm,
        encryption: candidate.encryption,
        key: resolvedKey,
        encryptedKey: _decodeJweCiphertextMember(candidate.encryptedKey),
        header: candidate.header,
      );
      if (cek.length == cekLength) recoveredCek = cek;
    } on Object {
      // Attacker-controlled unwrap inputs can trigger backend-specific errors.
      // Authenticate with a random CEK, then discard the result.
    }
    final Uint8List plaintext;
    try {
      plaintext = await backend.decryptContent(
        encryption: candidate.encryption,
        cek: recoveredCek ?? fallbackCek,
        ciphertext: ciphertext,
        aad: aad,
        iv: iv,
        tag: tag,
      );
    } on Object {
      continue;
    }
    if (recoveredCek == null) continue;
    return JweDecryptResult(
      plaintext: plaintext,
      protectedHeader: envelope.protectedHeader,
      unprotectedHeader: {
        ...envelope.unprotectedHeader,
        ...candidate.recipientHeader,
      },
      header: candidate.header,
      key: resolvedKey,
      algorithm: candidate.algorithm,
      encryption: candidate.encryption,
      recipientIndex: candidate.index,
    );
  }

  throw const JWEDecryptionFailed();
}

String _serializeJweForResolver(Object token) {
  try {
    return jsonEncode(_jsonValueFromToken(token));
  } on Object {
    throw const JWEInvalid('JWE must contain JSON values');
  }
}

Object _jsonValueFromToken(Object token) {
  final value = switch (token) {
    String() => jsonDecode(token),
    Uint8List() => jsonDecode(utf8.decode(token)),
    List<int>() => jsonDecode(utf8.decode(token)),
    Map() => token,
    _ => throw const JWEInvalid('JWE must be a compact string or JSON object'),
  };
  if (value == null) {
    throw const JWEInvalid('JWE JSON must be an object');
  }
  return value as Object;
}

_JweEnvelope _parseJwe(Object token) {
  try {
    if (token is String && !token.trimLeft().startsWith('{')) {
      return _parseCompactJwe(token);
    }
    if (token is List<int>) {
      final text = utf8.decode(token);
      if (!text.trimLeft().startsWith('{')) {
        return _parseCompactJwe(text);
      }
    }
    final value = _jsonValueFromToken(token);
    if (value is! Map) {
      throw const JWEInvalid('JWE JSON must be an object');
    }
    return _parseJsonJwe(_stringMap(value));
  } on DoseError {
    rethrow;
  } on Object catch (error) {
    throw JWEInvalid('JWE is invalid', cause: error);
  }
}

_JweEnvelope _parseCompactJwe(String token) {
  final parts = token.split('.');
  if (parts.length != 5) {
    throw const JWEInvalid('Invalid compact JWE');
  }
  final protectedHeader = parts[0].isEmpty
      ? <String, Object?>{}
      : _parseDoseHeader(parts[0], 'protected header');
  return _JweEnvelope(
    encodedProtected: parts[0],
    protectedHeader: protectedHeader,
    unprotectedHeader: const {},
    encodedAad: null,
    iv: parts[2],
    ciphertext: parts[3],
    tag: parts[4],
    recipients: [
      _JweRecipient(
        encryptedKey: parts[1],
        header: const {},
        index: 0,
      ),
    ],
  );
}

_JweEnvelope _parseJsonJwe(DoseJson json) {
  final protectedValue = json['protected'];
  final unprotectedValue = json['unprotected'];
  final aadValue = json['aad'];
  final ivValue = json['iv'];
  final ciphertextValue = json['ciphertext'];
  final tagValue = json['tag'];

  if (protectedValue != null && protectedValue is! String) {
    throw const JWEInvalid('JWE protected header must be a string');
  }
  if (aadValue != null && aadValue is! String) {
    throw const JWEInvalid('JWE AAD must be a base64url string');
  }
  if (aadValue is String) {
    _decodeJweSegment(aadValue, 'AAD');
  }
  final unprotectedHeader = unprotectedValue == null
      ? <String, Object?>{}
      : _jsonObject(unprotectedValue, 'unprotected header');
  final DoseHeader protectedHeader;
  if (protectedValue == null) {
    protectedHeader = <String, Object?>{};
  } else if ((protectedValue as String).isEmpty) {
    throw const JWEInvalid('JWE protected header must not be empty');
  } else {
    protectedHeader = _parseDoseHeader(protectedValue, 'protected header');
  }

  final recipients = <_JweRecipient>[];
  final recipientValues = json['recipients'];
  if (recipientValues != null) {
    if (recipientValues is! List<Object?> || recipientValues.isEmpty) {
      throw const JWEInvalid('JWE recipients must be a non-empty array');
    }
    Exception? recipientError;
    for (var index = 0; index < recipientValues.length; index++) {
      try {
        recipients.add(_parseJweRecipient(recipientValues[index], index));
      } on Exception catch (error) {
        recipientError ??= error;
      }
    }
    if (recipients.isEmpty) {
      if (recipientError != null) throw recipientError;
      throw const JWEInvalid('JWE has no usable recipients');
    }
  } else {
    recipients.add(_parseJweRecipient(json, 0));
  }

  return _JweEnvelope(
    encodedProtected: (protectedValue as String?) ?? '',
    protectedHeader: protectedHeader,
    unprotectedHeader: unprotectedHeader,
    encodedAad: aadValue as String?,
    iv: ivValue,
    ciphertext: ciphertextValue,
    tag: tagValue,
    recipients: recipients,
  );
}

_JweRecipient _parseJweRecipient(Object? value, int index) {
  if (value is! Map) {
    throw const JWEInvalid('JWE recipient must be an object');
  }
  final recipient = _stringMap(value);
  final header = recipient['header'];
  if (header != null && header is! Map) {
    throw const JWEInvalid('JWE recipient header must be an object');
  }
  return _JweRecipient(
    encryptedKey: recipient.containsKey('encrypted_key')
        ? recipient['encrypted_key']
        : '',
    header: header == null ? const {} : _jsonObject(header, 'recipient header'),
    index: index,
  );
}

DoseHeader _parseDoseHeader(String encoded, String label) {
  try {
    return decodeDoseJsonObject(_decodeJweSegment(encoded, label));
  } on Object catch (error) {
    throw JWEInvalid('JWE $label is invalid', cause: error);
  }
}

DoseHeader _jsonObject(Object value, String label) {
  if (value is! Map) {
    throw JWEInvalid('JWE $label must be an object');
  }
  return _stringMap(value);
}

DoseHeader _stringMap(Map<Object?, Object?> value) {
  return value.map((key, entry) {
    if (key is! String) {
      throw const JWEInvalid('JWE JSON member names must be strings');
    }
    return MapEntry<String, Object?>(key, entry);
  });
}

Uint8List _decodeJweSegment(String value, String label) {
  try {
    return decodeBase64Url(value);
  } on FormatException catch (error) {
    throw JWEInvalid('JWE $label is not valid base64url', cause: error);
  }
}

Uint8List _decodeJweCiphertextMember(Object? value) {
  if (value is! String) throw const JWEDecryptionFailed();
  return decodeBase64Url(value);
}

DoseHeader _mergeJweHeaders(
  DoseHeader protectedHeader,
  DoseHeader sharedUnprotected,
  DoseHeader recipientHeader,
) {
  final names = <String>{};
  for (final header in [protectedHeader, sharedUnprotected, recipientHeader]) {
    for (final name in header.keys) {
      if (!names.add(name)) {
        throw JWEInvalid('JWE header parameter "$name" is duplicated');
      }
    }
  }
  return <String, Object?>{
    ...protectedHeader,
    ...sharedUnprotected,
    ...recipientHeader,
  };
}

Uint8List _jweAad(String encodedProtected, String? encodedAad) {
  return Uint8List.fromList(
    ascii.encode(
      encodedAad == null ? encodedProtected : '$encodedProtected.$encodedAad',
    ),
  );
}

void _validateJweUnprotectedExtension(DoseHeader header) {
  if (header.containsKey('crit')) {
    throw const JWEInvalid('JWE "crit" must be in the protected header');
  }
  if (header.containsKey('b64')) {
    throw const DoseNotSupported('JWE "b64" header is not supported');
  }
}

void _validateJweProtectedHeader(DoseHeader header) {
  final zip = header['zip'];
  if (zip != null) {
    throw const DoseNotSupported('JWE compression is not supported');
  }
  final b64 = header['b64'];
  if (b64 != null) {
    throw const DoseNotSupported('JWE "b64" header is not supported');
  }
  final crit = header['crit'];
  if (crit != null) {
    _validateCritShape(crit);
  }
}

void _validateJweCritNames(
  DoseHeader protectedHeader,
  DoseHeader doseHeader,
) {
  final crit = protectedHeader['crit'];
  if (crit == null) return;
  _validateCritShape(crit);
  for (final name in (crit as List<Object?>).cast<String>()) {
    if (!doseHeader.containsKey(name)) {
      throw JWEInvalid('Critical JWE header "$name" is missing');
    }
  }
}

void _validateJweCrit(
  DoseHeader protectedHeader,
  DoseHeader doseHeader,
  Map<String, bool>? recognizedCrit,
) {
  final crit = protectedHeader['crit'];
  if (crit == null) return;
  _validateCritShape(crit);
  for (final name in (crit as List<Object?>).cast<String>()) {
    if (!doseHeader.containsKey(name)) {
      throw JWEInvalid('Critical JWE header "$name" is missing');
    }
    if (recognizedCrit?[name] != true) {
      throw DoseNotSupported('Unsupported critical JWE header "$name"');
    }
  }
}

void _validateCritShape(Object crit) {
  if (crit is! List<Object?> ||
      crit.isEmpty ||
      crit.any((entry) => entry is! String || entry.isEmpty)) {
    throw const JWEInvalid(
      'JWE "crit" header must be a non-empty string array',
    );
  }
  final names = crit.cast<String>();
  if (names.toSet().length != names.length) {
    throw const JWEInvalid('JWE "crit" header contains duplicates');
  }
}

void _validateJweZip(DoseHeader protectedHeader, DoseHeader doseHeader) {
  if (!doseHeader.containsKey('zip')) return;
  if (!protectedHeader.containsKey('zip')) {
    throw const JWEInvalid('JWE "zip" must be in the protected header');
  }
  throw const DoseNotSupported('JWE compression is not supported');
}

void _checkJweSupport(
  JweCryptoBackend backend,
  JweAlgorithm algorithm,
  JweEncryption encryption,
) {
  _checkJweEncryptionSupport(backend, encryption);
  if (!backend.supportedJweAlgorithms.contains(algorithm)) {
    throw DoseNotSupported(
      '${backend.name} does not support ${algorithm.name}',
    );
  }
}

void _checkJweEncryptionSupport(
  JweCryptoBackend backend,
  JweEncryption encryption,
) {
  if (!backend.supportedJweEncryptions.contains(encryption)) {
    throw DoseNotSupported(
      '${backend.name} does not support ${encryption.name}',
    );
  }
}

void _checkJweKey(
  DoseKey key,
  JweAlgorithm algorithm,
  JweEncryption encryption, {
  required bool encrypting,
}) {
  if (key.keyType != algorithm.keyType) {
    throw JWKInvalid(
      '${algorithm.name} requires a ${algorithm.keyType.name} key',
    );
  }
  if (key.algorithm != null && key.algorithm != algorithm.name) {
    throw JWKInvalid('Key algorithm does not allow ${algorithm.name}');
  }
  if (key.use != null && key.use != 'enc') {
    throw const JWKInvalid('Key is not intended for encryption');
  }
  if (key.keyOps.isNotEmpty) {
    final allowed = _allowedJweKeyOps(algorithm, encrypting: encrypting);
    if (!key.keyOps.any(allowed.contains)) {
      throw const JWKInvalid('Key operations do not allow this JWE operation');
    }
  }
  switch (algorithm.family) {
    case JweKeyManagementFamily.rsaOaep:
      if (encrypting) {
        validateRsaOaepPublicKey(key as RsaPublicKey);
      } else if (key is RsaPrivateKey) {
        validateRsaOaepPrivateKey(key);
      } else {
        throw const JWKInvalid('JWE decryption requires an RSA private key');
      }
    case JweKeyManagementFamily.ecdhEs:
    case JweKeyManagementFamily.ecdhEsKw:
      if (encrypting) {
        validateEcPublicKey(key as EcPublicKey);
      } else if (key is EcPrivateKey) {
        validateEcPrivateKey(key);
      } else {
        throw const JWKInvalid('JWE decryption requires an EC private key');
      }
    case JweKeyManagementFamily.direct:
    case JweKeyManagementFamily.aesKw:
    case JweKeyManagementFamily.aesGcmKw:
      final bits = algorithm == JweAlgorithm.dir
          ? encryption.cekBits
          : algorithm.keyBits;
      if ((key as OctetKey).bytes.length * 8 != bits) {
        throw JWKInvalid('${algorithm.name} requires a $bits-bit key');
      }
    case JweKeyManagementFamily.pbes2:
      if ((key as OctetKey).bytes.isEmpty) {
        throw const JWKInvalid('PBES2 requires a non-empty password');
      }
  }
}

Set<String> _allowedJweKeyOps(
  JweAlgorithm algorithm, {
  required bool encrypting,
}) {
  return switch (algorithm.family) {
    JweKeyManagementFamily.direct => encrypting ? {'encrypt'} : {'decrypt'},
    JweKeyManagementFamily.rsaOaep ||
    JweKeyManagementFamily.aesKw ||
    JweKeyManagementFamily.aesGcmKw =>
      encrypting ? {'encrypt', 'wrapKey'} : {'decrypt', 'unwrapKey'},
    JweKeyManagementFamily.pbes2 =>
      encrypting
          ? {'wrapKey', 'deriveKey', 'encrypt'}
          : {'unwrapKey', 'deriveKey', 'decrypt'},
    JweKeyManagementFamily.ecdhEs || JweKeyManagementFamily.ecdhEsKw =>
      encrypting
          ? {'deriveKey', 'deriveBits', 'wrapKey', 'encrypt'}
          : {'deriveKey', 'deriveBits', 'unwrapKey', 'decrypt'},
  };
}

bool _usesDirectCek(JweAlgorithm algorithm) {
  return algorithm.family == JweKeyManagementFamily.direct ||
      algorithm.family == JweKeyManagementFamily.ecdhEs;
}

int _ivLength(JweEncryption encryption) => switch (encryption) {
  JweEncryption.a128gcm || JweEncryption.a192gcm || JweEncryption.a256gcm => 12,
  JweEncryption.a128cbcHs256 ||
  JweEncryption.a192cbcHs384 ||
  JweEncryption.a256cbcHs512 => 16,
};

final class _PendingJweRecipient {
  const new({
    required this.key,
    required this.algorithm,
    required this.header,
  });

  final DoseKey key;
  final JweAlgorithm algorithm;
  final DoseHeader? header;
}

final class _JweRecipient {
  const new({
    required this.encryptedKey,
    required this.header,
    required this.index,
  });

  final Object? encryptedKey;
  final DoseHeader header;
  final int index;
}

final class _JweEnvelope {
  const new({
    required this.encodedProtected,
    required this.protectedHeader,
    required this.unprotectedHeader,
    required this.encodedAad,
    required this.iv,
    required this.ciphertext,
    required this.tag,
    required this.recipients,
  });

  final String encodedProtected;
  final DoseHeader protectedHeader;
  final DoseHeader unprotectedHeader;
  final String? encodedAad;
  final Object? iv;
  final Object? ciphertext;
  final Object? tag;
  final List<_JweRecipient> recipients;
}

final class _JweDecryptionCandidate {
  const new({
    required this.index,
    required this.algorithm,
    required this.encryption,
    required this.header,
    required this.encryptedKey,
    required this.recipientHeader,
  });

  final int index;
  final JweAlgorithm algorithm;
  final JweEncryption encryption;
  final DoseHeader header;
  final Object? encryptedKey;
  final DoseHeader recipientHeader;
}
