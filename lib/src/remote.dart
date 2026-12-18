/// Remote JSON Web Key Set support.
library;

import 'dart:async';
import 'dart:convert';

import 'package:dose/src/errors.dart';
import 'package:dose/src/jwk.dart';
import 'package:dose/src/keys.dart';
import 'package:dose/src/types.dart';
import 'package:http/http.dart' as http;

/// Fetches, caches, and resolves public verification keys from a remote JWKS
/// endpoint.
///
/// The resolver is compatible with `keyResolver` on `jwtVerify` and
/// `compactVerify`. It only uses the configured [uri]; URLs from token headers
/// are never followed.
class RemoteJwks {
  /// Creates a remote JWKS resolver for [uri].
  ///
  /// HTTPS is required unless [allowInsecureHttp] is true. The resolver uses
  /// an in-memory cache with a [cacheMaxAge] lifetime and refreshes on an
  /// unknown `kid` at most once per [minRefreshInterval].
  new(
    this.uri, {
    http.Client? client,
    this.timeout = const Duration(seconds: 5),
    this.cacheMaxAge = const Duration(minutes: 10),
    this.minRefreshInterval = const Duration(seconds: 30),
    this.maxResponseBytes = 1024 * 1024,
    this.headers,
    this.allowInsecureHttp = false,
  }) : _client = client ?? http.Client(),
       _ownsClient = client == null {
    if (uri.scheme != 'https' && uri.scheme != 'http') {
      throw ArgumentError.value(uri, 'uri', 'Must be an HTTP(S) URL');
    }
    if (!allowInsecureHttp && uri.scheme != 'https') {
      throw ArgumentError.value(
        uri,
        'uri',
        'HTTPS is required unless allowInsecureHttp is true',
      );
    }
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(timeout, 'timeout', 'Must be positive');
    }
    if (cacheMaxAge.isNegative) {
      throw ArgumentError.value(
        cacheMaxAge,
        'cacheMaxAge',
        'Must not be negative',
      );
    }
    if (minRefreshInterval.isNegative) {
      throw ArgumentError.value(
        minRefreshInterval,
        'minRefreshInterval',
        'Must not be negative',
      );
    }
    if (maxResponseBytes <= 0) {
      throw ArgumentError.value(
        maxResponseBytes,
        'maxResponseBytes',
        'Must be positive',
      );
    }
  }

  /// The JWKS endpoint.
  final Uri uri;

  /// Timeout for connecting and reading the JWKS response.
  final Duration timeout;

  /// How long a fetched key set stays fresh.
  final Duration cacheMaxAge;

  /// Minimum time between refreshes triggered by an unknown `kid`.
  final Duration minRefreshInterval;

  /// Maximum JWKS response size in bytes.
  final int maxResponseBytes;

  /// Additional HTTP request headers.
  final Map<String, String>? headers;

  /// Whether plain HTTP endpoints are allowed.
  final bool allowInsecureHttp;

  final http.Client _client;
  final bool _ownsClient;

  List<Jwk> _keys = const [];
  DateTime? _fetchedAt;
  Future<void>? _refreshFuture;

  /// Resolves the public verification key identified by [protectedHeader].
  ///
  /// [token] is accepted to match the `DoseKeyResolver` signature; key
  /// selection uses the protected header only.
  Future<DoseKey> resolveKey(DoseHeader protectedHeader, String token) async {
    await _ensureFresh();
    try {
      return _selectKey(protectedHeader);
    } on JWKSNoMatchingKey {
      if (!_canRefresh) rethrow;
      await refresh(force: true);
      return _selectKey(protectedHeader);
    }
  }

  /// Refreshes the cached key set.
  ///
  /// When [force] is false, a fresh cache is reused. Concurrent callers share
  /// a single in-flight request.
  Future<void> refresh({bool force = false}) {
    final inFlight = _refreshFuture;
    if (inFlight != null) return inFlight;

    final fetchedAt = _fetchedAt;
    if (!force &&
        fetchedAt != null &&
        DateTime.now().difference(fetchedAt) < cacheMaxAge) {
      return Future<void>.value();
    }

    final future = _fetchAndCache();
    final tracked = future.whenComplete(() {
      _refreshFuture = null;
    });
    _refreshFuture = tracked;
    return tracked;
  }

  /// Closes the underlying HTTP client if this resolver created it.
  void close() {
    if (_ownsClient) _client.close();
  }

  bool get _canRefresh {
    final fetchedAt = _fetchedAt;
    return fetchedAt == null ||
        DateTime.now().difference(fetchedAt) >= minRefreshInterval;
  }

  Future<void> _ensureFresh() async {
    final fetchedAt = _fetchedAt;
    if (fetchedAt == null ||
        DateTime.now().difference(fetchedAt) >= cacheMaxAge) {
      await refresh();
    }
  }

  Future<void> _fetchAndCache() async {
    try {
      final request = http.Request('GET', uri)
        ..followRedirects = false
        ..headers['accept'] = 'application/json';
      final customHeaders = headers;
      if (customHeaders != null) request.headers.addAll(customHeaders);

      final response = await _client.send(request).timeout(timeout);
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw JWKSInvalid(
          'JWKS endpoint returned HTTP ${response.statusCode}',
        );
      }

      final bytes = await _readCapped(response.stream).timeout(timeout);
      final Object? document;
      try {
        document = jsonDecode(utf8.decode(bytes));
      } on FormatException catch (error) {
        throw JWKSInvalid('JWKS response is not valid JSON: ${error.message}');
      }

      _keys = _parseJwks(document);
      _fetchedAt = DateTime.now();
    } on TimeoutException {
      throw const JWKSTimeout();
    } on DoseError {
      rethrow;
    } on Object catch (error) {
      throw JWKSInvalid('Failed to fetch JWKS: $error');
    }
  }

  Future<List<int>> _readCapped(Stream<List<int>> stream) async {
    final bytes = <int>[];
    await for (final chunk in stream) {
      bytes.addAll(chunk);
      if (bytes.length > maxResponseBytes) {
        throw const JWKSInvalid('JWKS response is too large');
      }
    }
    return bytes;
  }

  static List<Jwk> _parseJwks(Object? document) {
    if (document is! Map<String, Object?>) {
      throw const JWKSInvalid('JWKS must be a JSON object');
    }
    final keys = document['keys'];
    if (keys is! List<Object?>) {
      throw const JWKSInvalid('JWKS "keys" must be an array');
    }

    final result = <Jwk>[];
    for (final entry in keys) {
      if (entry is! Map<String, Object?>) {
        throw const JWKSInvalid('JWKS "keys" entries must be JSON objects');
      }
      final Jwk jwk;
      try {
        jwk = Jwk.fromJson(entry);
      } on DoseError catch (error) {
        throw JWKSInvalid('JWKS contains an invalid key: ${error.message}');
      }
      if (jwk.key.isPrivate) {
        throw const JWKSInvalid(
          'JWKS must contain only public asymmetric keys',
        );
      }
      result.add(jwk);
    }
    return result;
  }

  DoseKey _selectKey(DoseHeader protectedHeader) {
    final algorithmName = protectedHeader['alg'];
    if (algorithmName is! String || algorithmName.isEmpty) {
      throw const JWKInvalid('JWS "alg" header is missing or invalid');
    }
    final algorithm = JwsAlgorithm.fromName(algorithmName);
    if (algorithm == null) {
      throw DoseNotSupported('Unsupported JWS alg "$algorithmName"');
    }

    final keyIdValue = protectedHeader['kid'];
    final String? keyId;
    if (keyIdValue == null) {
      keyId = null;
    } else if (keyIdValue is String) {
      keyId = keyIdValue;
    } else {
      throw const JWKSInvalid('JWS "kid" header must be a string');
    }

    final matches = _keys
        .where((jwk) => _matches(jwk, algorithm, keyId))
        .toList();
    if (matches.isEmpty) throw const JWKSNoMatchingKey();
    if (matches.length > 1) throw const JWKSMultipleMatchingKeys();
    return matches.single.key;
  }

  static bool _matches(Jwk jwk, JwsAlgorithm algorithm, String? keyId) {
    final key = jwk.key;
    if (key.isPrivate) return false;
    if (keyId != null && key.keyId != keyId) return false;
    if (key.keyType != algorithm.keyType) return false;
    if (key.algorithm != null && key.algorithm != algorithm.name) {
      return false;
    }
    if (key.use != null && key.use != 'sig') return false;
    if (key.keyOps.isNotEmpty && !key.keyOps.contains('verify')) return false;

    final curve = algorithm.curve;
    if (curve != null) {
      if (key is EcPublicKey && key.curve != curve) return false;
      if (key is OkpPublicKey && key.curve != curve) return false;
    }
    return true;
  }
}
