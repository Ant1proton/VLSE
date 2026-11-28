# VLSE

C++17 implementations of VLSE with two AES-128-GCM record formats:

| Version | Encryption and authentication | Record payload size for D identifiers | Executable |
|---|---|---|---|
| Component VLSE | One encrypted and authenticated component per identifier | `44 * D` bytes | `vlse_protocol_benchmark` |
| List VLSE | One encrypted and authenticated list per keyword | `16 * D + 28` bytes | `vlse_list_benchmark` |

Both versions use a payload-aligned Vacuum Filter, a shared finite-field DH OPRF,
and domain-separated token and key derivation. Queries traverse every matching
candidate, authenticate and decode the payloads, and return sorted, distinct
identifiers. List VLSE authenticates the complete list before decoding its entries.

## Dependencies

Install CMake, a C++17 compiler, NTL, GMP, Crypto++, and OpenSSL.
Python 3.8 or newer runs the batch benchmark script.

macOS with Homebrew:

```sh
brew install cmake llvm ntl gmp cryptopp openssl@3
```

Ubuntu/Debian:

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake git python3 \
  libntl-dev libgmp-dev libcrypto++-dev libssl-dev
```

## Build and test

```sh
git clone --recurse-submodules https://github.com/Ant1proton/VLSE.git
cd VLSE
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j 4
ctest --test-dir build-release --output-on-failure
```

For an existing checkout, initialize the dependency with
`git submodule update --init --recursive`.

On Apple Silicon macOS, configure the compiler and libraries with:

```sh
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_CXX_COMPILER=/opt/homebrew/opt/llvm/bin/clang++ \
  '-DCMAKE_PREFIX_PATH=/opt/homebrew;/opt/homebrew/opt/openssl@3'
cmake --build build-release -j 4
ctest --test-dir build-release --output-on-failure
```

## Query examples

The two examples build an index for `physics` and `biology`, fill the remaining
slots with dummy records, and query the index through the OPRF and authenticated
result collection APIs. Each record has capacity for three identifiers.

```sh
./build-release/paired_vlse/paired_vlse_demo
./build-release/paired_vlse/paired_vlse_list_demo
```

Both print:

```text
physics: 101 203 505
biology: 42
unknown:
```

The example source is [`paired_vlse/demo.cpp`](paired_vlse/demo.cpp).
`VLSE_LIST_GCM=1` selects the list format when compiling the list target.

The main APIs used by the examples are:

| Operation | API |
|---|---|
| Derive a keyword token and encryption key | `vlse::protocol::DeriveTokenAndKey` |
| Encrypt or decrypt one identifier component | `vlse::EncryptLabel`, `vlse::DecryptLabel` |
| Encrypt or decrypt a complete list | `vlse::list::Encrypt<D>`, `vlse::list::Decrypt<D>` |
| Insert and retrieve candidate records | `vlse::PairedVacuumFilter`, `Insert`, `QueryAll` |
| Collect component results | `vlse::benchmark::CollectAuthenticatedResults<D, 8>` |
| Collect list results | `vlse::list::Collect<D, 8>` |

## Benchmarks

Run each version with 16,384 keyword records, 20 identifiers per keyword,
and 1,000 queries:

```sh
./build-release/benchmarks/vlse_protocol_benchmark \
  --keywords 16384 --queries 1000 --dmax 20 --seed 1

./build-release/benchmarks/vlse_list_benchmark \
  --keywords 16384 --queries 1000 --dmax 20 --seed 1
```

| Argument | Meaning |
|---|---|
| `--keywords N` | Number of genuine keyword records. |
| `--queries Q` | Number of member queries, from 1 through N. |
| `--dmax D` | Identifier capacity: 1, 5, 10, 15, 20, 22, 23, 24, or 32. |
| `--seed S` | Positive seed for keyword generation and index layout. |

The generated benchmark fills each genuine record with D identifiers.
Cryptographic keys, blinds, and GCM nonces use system randomness.
Both executables print a machine-readable `RESULT` line.

| Output | Meaning |
|---|---|
| `setup_ms` | Total index construction time, including encryption, insertion, layout retries, and dummy filling. |
| `tgen_ms` | Total online OPRF computation and token/key derivation time for Q queries. |
| `search_decrypt_ms` | Total candidate lookup, authentication, decoding, and result collection time. |
| `online_ms` | `tgen_ms + search_decrypt_ms`; divide by Q for milliseconds per query. |
| `blind_precompute_ms` | Offline blind and inverse preparation time. |
| `serialized_bytes` | Logical index size, including fingerprints and record payloads. |
| `cold_total_bytes` | Logical index download plus Q OPRF exchanges under the cached-index model. |
| `query_successes` | Queries whose complete result sets match the expected identifiers. |
| `gcm_authentication_calls` | Number of GCM authentication operations across all candidate records. |

Online timing covers the locally executed OPRF steps and complete result recovery.
Expected-answer checks run after the search timer stops. Offline blind preparation
is reported separately. Communication counts use fixed-width group-element
encodings and the logical record layout.

## Batch runs

Run a build and smoke check:

```sh
bash scripts/run_smoke.sh
```

Run both formats with three independent processes per configuration:

```sh
python3 scripts/run_benchmarks.py \
  --sizes 16384 --dmax 1 20 32 --seeds 1 2 3 --queries 1000 \
  --output results/vlse_formats
```

For the full matrix, use `--sizes 65536 262144` and
`--dmax 1 5 10 20 22 23 24 32`. Use a new output directory for each batch.
The script writes per-process logs and JSON records, `per_run.csv`, `summary.csv`,
and binary hashes. Summary values include means and sample standard deviations.

## Parameters and tests

- OPRF: 3072-bit finite-field modulus, 256-bit subgroup order, and SHAKE256 input mapping.
- Token and encryption key: independently domain-separated SHA-256 derivations, each truncated to 128 bits.
- AEAD: AES-128-GCM, 96-bit nonces, and 128-bit authentication tags.
- Index: four slots per bucket, two candidate buckets, and 43-bit fingerprints.
- List records: `nonce[12] || ciphertext[16 * D] || tag[16]`.
- List associated data: format domain, database epoch, keyword token, D, format version, and ciphertext length.

CTest exercises OPRF consistency, both query examples, component and list result
collection, padding lengths, modified tags/nonces/context/ciphertext, fingerprint
collisions, nonmember queries, dummy records, and insertion rollback/rebuild.

The Vacuum Filter dependency and attribution are recorded in
[`.gitmodules`](.gitmodules) and
[`paired_vlse/THIRD_PARTY_NOTICES.md`](paired_vlse/THIRD_PARTY_NOTICES.md).
