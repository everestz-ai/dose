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

Reference results (AOT, Windows x64, December 2026):

| Algorithm | Operation | dose ops/s | jose (Dart) ops/s | dose / jose |
|---|---|---:|---:|---:|
| dir+A128GCM | encrypt | 81,324 | 6,207 | 13.10x |
| dir+A128GCM | decrypt | 92,697 | 6,540 | 14.17x |
| dir+A128CBC-HS256 | encrypt | 45,645 | 20,027 | 2.28x |
| dir+A128CBC-HS256 | decrypt | 45,229 | 20,632 | 2.19x |
| A256KW+A256GCM | encrypt | 23,348 | 4,695 | 4.97x |
| A256KW+A256GCM | decrypt | 25,032 | 4,652 | 5.38x |
| RSA-OAEP-256+A256GCM | encrypt | 18,686 | 2,564 | 7.29x |
| RSA-OAEP-256+A256GCM | decrypt | 893 | 192 | 4.65x |
| RSA-OAEP+A128CBC-HS256 | encrypt | 15,579 | 4,249 | 3.67x |
| RSA-OAEP+A128CBC-HS256 | decrypt | 841 | 199 | 4.23x |

A separate three-run before/after comparison of the P0 security remediation
found median throughput changes between -2.8% and +0.8%, within normal
run-to-run variation. This benchmark uses the default WebCrypto backend; it
does not benchmark ECDH, PBES2, or the portable RSA path used when only
`n`/`e`/`d` are available.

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
| 1 | 91.40 µs | 0.54 µs | 1,858,736 |
| 10 | 739.27 µs | 0.66 µs | 1,517,451 |
| 100 | 7.13 ms | 2.49 µs | 402,172 |
| 1000 | 74.71 ms | 13.44 µs | 74,380 |

`jwtVerify` with a warm `RemoteJwks` resolver took 133.60 µs/op versus
130.61 µs/op with a static key. 100 concurrent cold resolutions produced
one HTTP request.

## Reference run

- CPU: 13th Gen Intel Core i7-13700K
- OS: Windows x64
- Dart SDK: 3.15.0-214.0.dev
- `jose` (Dart): 0.3.8
- `dart_jsonwebtoken`: 3.4.2

See [RESULTS.md](RESULTS.md) for the latest generated results. Results vary by
hardware, runtime versions, CPU load, and benchmark duration.
