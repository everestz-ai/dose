/// Base64url encoding and decoding helpers.
library;

import 'dart:convert';
import 'dart:typed_data';

const _alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/// Encodes [bytes] using unpadded Base64url.
String encodeBase64Url(List<int> bytes) {
  if (bytes.isEmpty) return '';

  final outputLength = (bytes.length * 8 + 5) ~/ 6;
  final output = Uint8List(outputLength);
  var outputIndex = 0;

  for (var index = 0; index < bytes.length; index += 3) {
    final first = bytes[index];
    final hasSecond = index + 1 < bytes.length;
    final hasThird = index + 2 < bytes.length;
    final second = hasSecond ? bytes[index + 1] : 0;
    final third = hasThird ? bytes[index + 2] : 0;

    output[outputIndex++] = _alphabet.codeUnitAt(first >> 2);
    output[outputIndex++] = _alphabet.codeUnitAt(
      ((first & 0x03) << 4) | (second >> 4),
    );
    if (hasSecond) {
      output[outputIndex++] = _alphabet.codeUnitAt(
        ((second & 0x0f) << 2) | (third >> 6),
      );
    }
    if (hasThird) {
      output[outputIndex++] = _alphabet.codeUnitAt(third & 0x3f);
    }
  }

  return String.fromCharCodes(output);
}

/// Decodes an unpadded Base64url [value].
///
/// Throws [FormatException] when the input contains characters outside the
/// Base64url alphabet, has an impossible length, or contains non-zero padding
/// bits.
Uint8List decodeBase64Url(String value) {
  final remainder = value.length % 4;
  if (remainder == 1) {
    throw const FormatException('Invalid base64url length');
  }

  final output = Uint8List((value.length * 6) ~/ 8);
  var outputIndex = 0;
  var buffer = 0;
  var bits = 0;

  for (var index = 0; index < value.length; index++) {
    final code = value.codeUnitAt(index);
    final sextet = switch (code) {
      >= 0x41 && <= 0x5a => code - 0x41,
      >= 0x61 && <= 0x7a => code - 0x61 + 26,
      >= 0x30 && <= 0x39 => code - 0x30 + 52,
      0x2d => 62,
      0x5f => 63,
      _ => -1,
    };
    if (sextet < 0) {
      throw const FormatException('Invalid base64url encoding');
    }

    buffer = (buffer << 6) | sextet;
    bits += 6;
    while (bits >= 8) {
      bits -= 8;
      output[outputIndex++] = (buffer >> bits) & 0xff;
    }
    buffer &= (1 << bits) - 1;
  }

  if (buffer != 0) {
    throw const FormatException('Invalid base64url padding bits');
  }
  return output;
}

/// Encodes a UTF-8 string as unpadded Base64url.
String encodeBase64UrlUtf8(String value) => encodeBase64Url(utf8.encode(value));

/// Decodes an unpadded Base64url [value] as UTF-8.
String decodeBase64UrlUtf8(String value) => utf8.decode(decodeBase64Url(value));
