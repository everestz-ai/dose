import 'dart:convert';
import 'dart:io';

Future<void> main() async {
  final results = jsonDecode(
    await File('benchmark/results_dart.json').readAsString(),
  ) as List<Object?>;

  const algorithms = ['HS256', 'RS256', 'ES256'];
  const operations = ['sign', 'verify'];
  const libraries = ['dose', 'jose', 'dart_jsonwebtoken'];

  Map<String, Object?>? find(
    String library,
    String algorithm,
    String operation,
  ) {
    for (final entry in results.cast<Map<String, Object?>>()) {
      if (entry['library'] == library &&
          entry['algorithm'] == algorithm &&
          entry['operation'] == operation) {
        return entry;
      }
    }
    return null;
  }

  int? rate(String library, String algorithm, String operation) {
    final result = find(library, algorithm, operation);
    return result == null
        ? null
        : (result['ops_per_second']! as double).round();
  }

  String format(int? value) {
    if (value == null) return '—';
    final text = value.toString();
    final buffer = StringBuffer();
    for (var i = 0; i < text.length; i++) {
      if (i > 0 && (text.length - i) % 3 == 0) buffer.write(',');
      buffer.write(text[i]);
    }
    return buffer.toString();
  }

  final lines = <String>[
    '# Benchmark Results',
    '',
    'Generated from `results_dart.json`.',
    '',
    '## Throughput (operations/second, higher is better)',
    '',
    '| Algorithm | Operation | dose | jose (Dart) | dart_jsonwebtoken |',
    '|---|---|---:|---:|---:|',
  ];

  for (final algorithm in algorithms) {
    for (final operation in operations) {
      final values = libraries
          .map((library) => format(rate(library, algorithm, operation)))
          .join(' | ');
      lines.add('| $algorithm | $operation | $values |');
    }
  }

  lines.addAll([
    '',
    '## dose speedup vs competitors',
    '',
    'A value of `2.00x` means `dose` completed twice as many operations/second.',
    '',
    '| Algorithm | Operation | vs jose (Dart) | vs dart_jsonwebtoken |',
    '|---|---|---:|---:|',
  ]);

  for (final algorithm in algorithms) {
    for (final operation in operations) {
      final doseRate = rate('dose', algorithm, operation)!;
      final comparisons = ['jose', 'dart_jsonwebtoken']
          .map((library) {
            final competitor = rate(library, algorithm, operation);
            return competitor == null
                ? '—'
                : '${(doseRate / competitor).toStringAsFixed(2)}x';
          })
          .join(' | ');
      lines.add('| $algorithm | $operation | $comparisons |');
    }
  }

  final markdown = '${lines.join('\n')}\n';
  await File('benchmark/RESULTS.md').writeAsString(markdown);
  stdout.write(markdown);
}
