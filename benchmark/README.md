# Benchmarks

Reproducible warm-key JWT and JWE benchmarks comparing `dose` with:

- [`jose`](https://pub.dev/packages/jose) (Dart)
- [`dart_jsonwebtoken`](https://pub.dev/packages/dart_jsonwebtoken)

## Workload

- Algorithms: HS256, RS256, ES256
- Operations: complete JWT signing and complete JWT verification
- Payload: the same `sub`, `name`, and `iat` claims for every library
- Keys: the same RSA/EC keys, imported/prepared outside the timed region
- Verification: every library verifies the exact same token for each algorithm
- Warm-up: 300 ms per operation
- Measurement: 1.5 seconds per operation
- Dart: compiled with `dart build cli`

This measures library overhead plus cryptographic operations. It does not
include network access, remote JWKS retrieval, or cold key imports. JWE has a
separate benchmark below.

## Run

From the repository root:

```sh
cd benchmark
dart pub get
cd ..
dart build cli -t benchmark/benchmark.dart -o build/bench
./build/bench/bundle/bin/benchmark
dart run benchmark/compare.dart
```

On Windows, run `build\bench\bundle\bin\benchmark.exe` instead of
`./build/bench/bundle/bin/benchmark`.

`compare.dart` prints a comparison and writes `RESULTS.md`. The `jose` column
uses the Dart package from pub.dev.

`benchmark/keys.json` contains the fixed benchmark keys and shared tokens; no
JavaScript or network setup is required.

## JWE comparison

`jwe_benchmark.dart` compares compact JWE encryption/decryption against the
Dart `jose` package for algorithms supported by both libraries:

- `dir` with `A128GCM` and `A128CBC-HS256`
- `A256KW` with `A256GCM`
- `RSA-OAEP-256` with `A256GCM`
- `RSA-OAEP` with `A128CBC-HS256`

Both libraries encrypt the same payload and decrypt the same token during the
measured decrypt runs. Each library's token is also decrypted by the other
before timing starts.

Run from the repository root:

```sh
dart build cli -t benchmark/jwe_benchmark.dart -o build/jwe_bench
./build/jwe_bench/bundle/bin/jwe_benchmark
```

On Windows, run `build\jwe_bench\bundle\bin\jwe_benchmark.exe`. Results are
written to `benchmark/results_jwe.json` and `benchmark/RESULTS_JWE.md`.

Reference results (AOT, same machine as below):

| Algorithm | Operation | dose ops/s | jose (Dart) ops/s | dose / jose |
|---|---|---:|---:|---:|
| dir+A128GCM | encrypt | 140,334 | 11,477 | 12.23x |
| dir+A128GCM | decrypt | 229,022 | 12,462 | 18.38x |
| dir+A128CBC-HS256 | encrypt | 85,147 | 37,486 | 2.27x |
| dir+A128CBC-HS256 | decrypt | 98,572 | 39,709 | 2.48x |
| A256KW+A256GCM | encrypt | 37,292 | 8,321 | 4.48x |
| A256KW+A256GCM | decrypt | 43,608 | 8,570 | 5.09x |
| RSA-OAEP-256+A256GCM | encrypt | 42,565 | 5,413 | 7.86x |
| RSA-OAEP-256+A256GCM | decrypt | 2,718 | 623 | 4.36x |
| RSA-OAEP+A128CBC-HS256 | encrypt | 35,379 | 9,915 | 3.57x |
| RSA-OAEP+A128CBC-HS256 | decrypt | 2,663 | 652 | 4.08x |

## Remote JWKS microbenchmark

`remote_jwks_benchmark.dart` measures `RemoteJwks` itself with a mock HTTP
transport (network and TLS excluded):

- Cold fetch + JSON/JWK parse + key selection for 1/10/100/1000-key sets
- Warm cached key resolution
- End-to-end `jwtVerify` with a `RemoteJwks` resolver versus a static key
- Single-flight behavior for 100 concurrent cold resolutions

Run from the repository root:

```sh
dart build cli -t benchmark/remote_jwks_benchmark.dart -o build/remote_jwks_bench
./build/remote_jwks_bench/bundle/bin/remote_jwks_benchmark
```

On Windows, run
`build\remote_jwks_bench\bundle\bin\remote_jwks_benchmark.exe`. Results are
written to `benchmark/remote_jwks_results.json`.

Reference run (AOT, same machine as below, median of 5 batches):

| Keys | Cold fetch + parse | Warm resolve | Warm ops/s |
| ---: | ---: | ---: | ---: |
| 1 | 15.9 µs | 0.43 µs | 2.33M |
| 10 | 60.1 µs | 0.51 µs | 1.98M |
| 100 | 533.6 µs | 1.30 µs | 0.77M |
| 1000 | 6.22 ms | 7.69 µs | 0.13M |

`jwtVerify` with a warm `RemoteJwks` resolver was about 72 µs/op versus 73
µs/op with a static key, so the resolver overhead is within measurement noise.
100 concurrent cold resolutions produced one HTTP request.

## Reference run

- CPU: 13th Gen Intel Core i7-13700K
- OS: Windows x64
- Dart SDK: 3.15.0-214.0.dev
- `jose` (Dart): 0.3.8
- `dart_jsonwebtoken`: 3.4.2

See [RESULTS.md](RESULTS.md) for the latest generated results. Results vary by
hardware, runtime versions, CPU load, and benchmark duration.
