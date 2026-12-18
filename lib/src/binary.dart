/// Binary and big-integer helpers used across the library's encodings.
library;

import 'dart:typed_data';

/// Returns the coordinate size in bytes for a curve.
int curveCoordinateSize(String curve) => switch (curve) {
  'P-256' => 32,
  'P-384' => 48,
  'P-521' => 66,
  'Ed25519' => 32,
  'X25519' => 32,
  _ => throw ArgumentError.value(curve, 'curve', 'Unsupported curve'),
};

/// Returns the PointyCastle domain name for a curve.
String pointyCastleCurveName(String curve) => switch (curve) {
  'P-256' => 'prime256v1',
  'P-384' => 'secp384r1',
  'P-521' => 'secp521r1',
  _ => throw ArgumentError.value(curve, 'curve', 'Unsupported curve'),
};

/// Encodes a non-negative [value] as unsigned big-endian bytes.
Uint8List bigIntToBytes(BigInt value) {
  if (value < BigInt.zero) {
    throw ArgumentError.value(value, 'value', 'Must be non-negative');
  }
  if (value == BigInt.zero) return Uint8List.fromList(const [0]);

  final bytes = <int>[];
  var remaining = value;
  while (remaining > BigInt.zero) {
    bytes.add((remaining & BigInt.from(0xff)).toInt());
    remaining >>= 8;
  }
  return Uint8List.fromList(bytes.reversed.toList(growable: false));
}

/// Encodes a non-negative [value] as exactly [length] bytes.
Uint8List bigIntToFixedLength(BigInt value, int length) {
  final bytes = bigIntToBytes(value);
  if (bytes.length > length) {
    throw ArgumentError.value(value, 'value', 'Does not fit in $length bytes');
  }
  if (bytes.length == length) return bytes;

  final result = Uint8List(length)
    ..setRange(length - bytes.length, length, bytes);
  return result;
}

/// Decodes an unsigned big-endian integer.
BigInt bigIntFromBytes(List<int> bytes) {
  if (bytes.isEmpty) return BigInt.zero;

  var result = BigInt.zero;
  for (final byte in bytes) {
    result = (result << 8) | BigInt.from(byte);
  }
  return result;
}

/// Compares two byte sequences without an early exit on the first difference.
bool constantTimeEquals(List<int> a, List<int> b) {
  if (a.length != b.length) return false;

  var difference = 0;
  for (var index = 0; index < a.length; index++) {
    difference |= a[index] ^ b[index];
  }
  return difference == 0;
}

/// Concatenates byte lists.
Uint8List concatBytes(Iterable<List<int>> parts) {
  final length = parts.fold<int>(0, (sum, part) => sum + part.length);
  final result = Uint8List(length);
  var offset = 0;
  for (final part in parts) {
    result.setRange(offset, offset + part.length, part);
    offset += part.length;
  }
  return result;
}
