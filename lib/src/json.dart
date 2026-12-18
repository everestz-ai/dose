/// Strict JSON helpers for parsing.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dose/src/types.dart';

/// Decodes UTF-8 JSON and requires a top-level JSON object.
DoseJson decodeDoseJsonObject(List<int> bytes) {
  final value = jsonDecode(utf8.decode(bytes));
  if (value is! Map<String, Object?>) {
    throw const FormatException('Expected a JSON object');
  }
  return value;
}

/// Encodes a JSON value as UTF-8 bytes.
Uint8List encodeDoseJson(Object? value) {
  return Uint8List.fromList(utf8.encode(jsonEncode(value)));
}

/// Returns a defensive copy of a JSON object.
DoseJson copyDoseJson(DoseJson value) => Map<String, Object?>.from(value);
