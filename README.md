<h1 align="center">mlkem-ct-lab</h1>

<p align="center">
  <strong>From FIPS 203 equations to constant-time machine code.</strong><br>
  Zero-dependency Rust implementation of <b>ML-KEM-512/768/1024</b> verified bit-for-bit against
  <b>OpenSSL 3.5.10</b>, paired with a C11 <b>KyberSlash</b> lab, automated <code>objdump</code>
  ISA audits, <b>Valgrind/TIMECOP</b> binary taint analysis, and <b><code>dudect</code></b> timing tests.
</p>

<p align="center">
  <img alt="NIST FIPS 203" src="https://img.shields.io/badge/NIST-FIPS%20203%20(Final)-1f6feb?style=flat-square">
  <img alt="Rust zero dependencies" src="https://img.shields.io/badge/Rust-zero%20dependencies-b7410e?style=flat-square">
  <img alt="OpenSSL 3.5.10 interop" src="https://img.shields.io/badge/OpenSSL%203.5.10-bit--exact%20interop-2ea043?style=flat-square">
  <img alt="TIMECOP 0 errors" src="https://img.shields.io/badge/TIMECOP%20%2F%20Valgrind-0%20leaks-2ea043?style=flat-square">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-555?style=flat-square"></a>
</p>

---

> [!IMPORTANT]
> **Summary of verified results (x86_64 Linux, OpenSSL 3.5.10, `valgrind-3.22.0`):**
>
> 1. **Bit-for-bit FIPS 203 interop (`ML-KEM-512 / 768 / 1024`):** deterministic `KeyGen_internal(d, z)` produces byte-identical `ek` and `dk` to OpenSSL 3.5.10; bidirectional `Encaps`/`Decaps` and **1-bit-flipped Fujisaki–Okamoto implicit rejection** match identically.
> 2. **Live KyberSlash compiler trap caught (`objdump -d`):** vulnerable `/ 3329` emits **5 `DIV` instructions** under `gcc -Os` (and 5 under `clang -O0`). Our Barrett multiply-shift replacement (`M = 20,642,679`, `>> 36`) emits **0 `div`/`idiv`** across all 8 `{gcc, clang} × {-O0, -O2, -O3, -Os}` builds — and **0 across 11 Rust symbols** under both `opt-level=3` and `opt-level=s`.
> 3. **Binary taint clean (`TIMECOP` / Valgrind):** negative control `--leaky` exits `42` (**501 errors caught**). Constant-time C11 kernels and compiled Rust `mlkem768_decaps` (secret `dk_pke` + `z` tainted across both valid and rejected ciphertexts) exit `0` (**0 errors**).
> 4. **Black-box timing (`dudect`, 95%-cropped Welch's `|t|`):** early-exit negative control hits **`|t| = 5,576.21`**, whereas `ct_fo_select` (`1.36`), `poly_compress_d4_ct` (`0.70`), and **Rust `mlkem768_decaps`** (`0.09`, valid vs implicit-rejection paths) stay well below `|t| = 4.5`.

Companion repositories: **[pq-tls-lab](https://github.com/Danix29/pq-tls-lab)** (TLS 1.3 wire & WAN measurements) · **[pqc-notes](https://github.com/Danix29/pqc-notes)** (study notes from primary standards, especially [Note 03: Module-LWE](https://github.com/Danix29/pqc-notes/blob/main/notes/03-lwe-and-module-lwe.md) and [Note 04: Side channels](https://github.com/Danix29/pqc-notes/blob/main/notes/04-side-channels-mlkem-mldsa.md)).

## 1. Bit-for-bit OpenSSL 3.5.10 interoperability

Run via [`scripts/interop_openssl.py`](scripts/interop_openssl.py) (raw JSON: [`results/openssl-3.5.10-interop.json`](results/openssl-3.5.10-interop.json)):

| Algorithm | `ek` (B) | `dk` (B) | `ct` (B) | `KeyGen` `ek` & `dk` | OpenSSL → Rust | Rust → OpenSSL | FO implicit rejection |
|---|--:|--:|--:|:-:|:-:|:-:|:-:|
| **ML-KEM-512** | 800 | 1,632 | 768 | Exact match | Exact match | Exact match | Exact match |
| **ML-KEM-768** | 1,184 | 2,400 | 1,088 | Exact match | Exact match | Exact match | Exact match |
| **ML-KEM-1024** | 1,568 | 3,168 | 1,568 | Exact match | Exact match | Exact match | Exact match |

Key implementation invariant: final FIPS 203 Algorithm 13 hashes **`G(d || k)`** (with the domain-separator byte `k ∈ {2, 3, 4}` appended), and Algorithm 17 rejects any encapsulation key with a 12-bit coefficient `>= 3329` (§7.2).

## 2. KyberSlash assembly audit (`objdump -d`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/asm-audit-dark.svg">
  <img alt="Bar chart counting variable-time div and idiv instructions across gcc, clang, and rustc builds: gcc -Os and clang -O0 emit 5 DIV instructions on kyberslash_vuln.c, while all constant-time C and Rust builds emit zero." src="docs/asm-audit-light.svg" width="100%">
</picture>

Exact Barrett multiply-shift formula proven exhaustively on every `x ∈ [0, 3328]` and `d ∈ {1, 4, 5, 10, 11}`:

```c
// M = ceil(2^36 / 3329) = 20_642_679ULL (zero division instructions)
uint64_t num = ((uint64_t)u << d) + (3329u / 2u);
uint64_t q_hat = (num * 20642679ULL) >> 36;
return (uint16_t)(q_hat & ((1ULL << d) - 1ULL));
```

Raw results: [`results/asm-audit.md`](results/asm-audit.md) · [`results/asm-audit.json`](results/asm-audit.json).

## 3. Valgrind / `TIMECOP` binary taint audit

Executed by [`scripts/run_timecop.py`](scripts/run_timecop.py) using `<valgrind/memcheck.h>` (`VALGRIND_MAKE_MEM_UNDEFINED`, `--error-exitcode=42`, `--track-origins=yes`):

| Mode | Tainted inputs | Exit code | Expected | Errors | Result |
|---|---|--:|--:|--:|---|
| `--leaky` (negative control) | `c_prime` in `leaky_fo_select` | 42 | 42 | **501** | Caught as expected |
| `--c-ct` | `secret_u`, `c_prime`, `k1`, `k2` across all CT C kernels | 0 | 0 | **0** | PASS |
| `--rust-mlkem` | `dk[0..1152]` (`dk_pke`) and `dk[2368..2400]` (`z`) in `mlkem768_decaps` | 0 | 0 | **0** | PASS |

Public fields `ek` (`dk[1152..2336]`) and `H(ek)` (`dk[2336..2368]`) remain defined so FIPS 203 §7.3's public decapsulation-key hash check runs accurately while every secret polynomial and implicit-rejection secret is fully tainted.

## 4. `dudect` Welch's *t*-test timing analysis

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dudect-dark.svg">
  <img alt="Log-scale bar chart of Welch |t| statistics from dudect timing tests against the 4.5 leakage threshold." src="docs/dudect-light.svg" width="100%">
</picture>

| Target | Class 0 vs Class 1 | Samples | Mean 0 (cyc) | Mean 1 (cyc) | Welch `\|t\|` | Status |
|---|---|--:|--:|--:|--:|---|
| `leaky_fo_select` | mismatch @ 0 vs 1087 | 200,000 | 28.54 | 1,629.16 | **5,576.21** | LEAK (control) |
| `kyberslash2_d4_vuln_Os` | `u = 2` vs `u = 3320` (`gcc -Os` `DIV`) | 200,000 | 556.96 | 557.02 | 1.13 | No diff on this CPU ¹ |
| `ct_fo_select` | mismatch @ 0 vs 1087 | 200,000 | 1,783.50 | 1,781.18 | 1.36 | PASS |
| `poly_compress_d4_ct` | `u = 2` vs `u = 3320` (Barrett) | 200,000 | 323.83 | 323.81 | 0.70 | PASS (**1.72× faster**) |
| **`rust_mlkem768_decaps`** | valid `ct` vs corrupted `ct` (FO reject) | 20,000 | 456,834.88 | 456,867.31 | **0.09** | PASS |

> [!NOTE]
> ¹ **Why testing the compiled binary matters:** on this x86_64 host VM, `gcc -Os` `kyberslash2_d4_vuln_Os` did not exceed `|t| > 4.5` at `n = 200,000` (unlike Cortex-A7/M4 or Zen 2 boundaries cited in the [KyberSlash paper](https://kyberslash.cr.yp.to/papers.html)), **yet `objdump -d` proved 5 live `DIV` instructions were emitted**. Relying on black-box timing alone on one CPU would silently ship a vulnerable binary — which is why real PQC audits layer `objdump`, `TIMECOP`, and `dudect` / `SILENT`.

## 5. Pure zero-dependency Rust performance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/mlkem-perf-dark.svg">
  <img alt="Grouped horizontal bar chart of ML-KEM-512, ML-KEM-768, and ML-KEM-1024 latency in microseconds for KeyGen, Encaps, and Decaps." src="docs/mlkem-perf-light.svg" width="100%">
</picture>

Scalar, zero-dependency Rust (`opt-level=3`, `lto="thin"`, `500` iterations after warmup; raw JSON: [`results/perf.json`](results/perf.json)):

| Parameter set | KeyGen (µs / ops·s⁻¹) | Encaps (µs / ops·s⁻¹) | Decaps (µs / ops·s⁻¹) |
|---|--:|--:|--:|
| **ML-KEM-512** | 91.8 µs (10,891/s) | 105.3 µs (9,497/s) | 148.8 µs (6,720/s) |
| **ML-KEM-768** | 132.1 µs (7,571/s) | 165.8 µs (6,032/s) | 225.6 µs (4,432/s) |
| **ML-KEM-1024** | 202.5 µs (4,939/s) | 247.0 µs (4,048/s) | 326.2 µs (3,065/s) |

## Quick start

```bash
make test       # cargo fmt --check, clippy -D warnings, 13 Rust unit tests
make asm        # objdump div/idiv audit across gcc/clang × 4 flags + Rust -O3/-Os
make timecop    # Valgrind memcheck taint suite (negative control + C11 + Rust FFI)
make dudect     # rdtsc + Welch's t-test suite
make bench      # 500-iter microbenchmark for ML-KEM-512/768/1024
make charts     # regenerate all 6 light/dark SVGs
make lint       # ruff check scripts && mypy --strict scripts
# Requires sibling pq-tls-lab Docker image with OpenSSL 3.5+:
make interop    # bit-for-bit OpenSSL 3.5.10 interop test
```

## Repository layout

```text
rust/
  Cargo.toml             zero-dependency crate `mlkem-ct` (rlib + staticlib + mlkem-cli)
  src/params.rs          exact FIPS 203 Tables 2–3 constants
  src/ct.rs              constant-time eq, cmov, csub_q, Barrett mod 3329, volatile zeroize
  src/keccak.rs          constant-time FIPS 202 Keccak-f[1600] (SHA3-256/512, SHAKE128/256)
  src/ntt.rs             FIPS 203 Algorithms 9–12 (NTT, invNTT, BaseCaseMultiply)
  src/encode.rs          branchless Barrett Compress_d, Decompress_d, ByteEncode/ByteDecode
  src/sampling.rs        SampleNTT & branchless SamplePolyCBD_eta
  src/kem.rs             K-PKE & ML-KEM internal APIs (G(d || k), §7.2/§7.3, FO implicit reject)
  src/ffi.rs             C ABI exports for auditing compiled libmlkem_ct.a
  src/bin/mlkem-cli.rs   CLI for interop & benchmarking
c/
  kyberslash.h           shared header for C11 kernels & Rust FFI
  kyberslash_vuln.c      intentionally vulnerable KyberSlash1/2 & early-exit FO select
  kyberslash_ct.c        constant-time Barrett multiply-shift & branchless FO select
  valgrind_timecop.c     TIMECOP memcheck taint harness
  dudect_bench.c         serialized rdtsc + Welch's t-test harness
scripts/                 interop_openssl.py, audit_asm.py, run_timecop.py, run_dudect.py, plot_ct.py
results/                 verified JSON/Markdown outputs from all audits & OpenSSL interop
docs/                    6 light/dark SVG charts
.github/workflows/ci.yml Rust fmt/clippy/test + asm audit + Valgrind TIMECOP + SVG validation
```

## Limitations & security

See [`SECURITY.md`](SECURITY.md): this is an educational/research auditing lab, not a production cryptographic library. No SIMD (AVX2/NEON), masking against power/EM DPA, or formal machine-checked proof is included yet; those belong in future work (e.g., `mlkem-ct` + `SILENT` statistical testing + official NIST ACVP vector ingestion).

## License & citation

Released under the [MIT License](LICENSE). Citation metadata in [`CITATION.cff`](CITATION.cff).
