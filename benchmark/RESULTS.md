# Benchmark Results

Generated from `results_dart.json`.

## Throughput (operations/second, higher is better)

| Algorithm | Operation | dose | jose (Dart) | dart_jsonwebtoken |
|---|---|---:|---:|---:|
| HS256 | sign | 211,299 | 58,052 | 60,285 |
| HS256 | verify | 250,934 | 47,981 | 63,586 |
| RS256 | sign | 2,696 | 678 | 829 |
| RS256 | verify | 57,615 | 14,508 | 16,152 |
| ES256 | sign | 24,744 | 297 | 301 |
| ES256 | verify | 13,942 | 208 | 209 |

## dose speedup vs competitors

A value of `2.00x` means `dose` completed twice as many operations/second.

| Algorithm | Operation | vs jose (Dart) | vs dart_jsonwebtoken |
|---|---|---:|---:|
| HS256 | sign | 3.64x | 3.51x |
| HS256 | verify | 5.23x | 3.95x |
| RS256 | sign | 3.98x | 3.25x |
| RS256 | verify | 3.97x | 3.57x |
| ES256 | sign | 83.31x | 82.21x |
| ES256 | verify | 67.03x | 66.71x |
