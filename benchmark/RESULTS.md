# Benchmark Results

Generated from `results_dart.json`.

## Throughput (operations/second, higher is better)

| Algorithm | Operation | dose | jose (Dart) | dart_jsonwebtoken |
|---|---|---:|---:|---:|
| HS256 | sign | 116,040 | 32,725 | 35,638 |
| HS256 | verify | 137,966 | 25,408 | 37,563 |
| RS256 | sign | 892 | 201 | 286 |
| RS256 | verify | 21,994 | 5,363 | 5,948 |
| ES256 | sign | 13,243 | 124 | 127 |
| ES256 | verify | 7,443 | 87 | 87 |

## dose speedup vs competitors

A value of `2.00x` means `dose` completed twice as many operations/second.

| Algorithm | Operation | vs jose (Dart) | vs dart_jsonwebtoken |
|---|---|---:|---:|
| HS256 | sign | 3.55x | 3.26x |
| HS256 | verify | 5.43x | 3.67x |
| RS256 | sign | 4.44x | 3.12x |
| RS256 | verify | 4.10x | 3.70x |
| ES256 | sign | 106.80x | 104.28x |
| ES256 | verify | 85.55x | 85.55x |
