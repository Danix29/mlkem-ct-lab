<h1 align="center">mlkem-ct-lab</h1>

<p align="center">
  <strong>From FIPS 203 equations to constant-time machine code.</strong><br>
  Zero-dependency Rust implementation of <b>ML-KEM-512/768/1024</b> validated against
  <b>240/240 official NIST ACVP vectors</b> and <b>OpenSSL 3.5.10</b>, paired with a C11
  <b>KyberSlash</b> lab, automated <code>objdump</code> ISA audits, <b>Valgrind/TIMECOP</b>
  binary taint analysis, and <b><code>dudect</code></b> + quantile timing tests.
</p>

<p align="center">
  <a href="https://github.com/Danix29/mlkem-ct-lab/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Danix29/mlkem-ct-lab/actions/workflows/ci.yml/badge.svg?style=flat-square"></a>
  <a href="https://github.com/Danix29/mlkem-ct-lab/releases/tag/v1.0.0"><img alt="Release v1.0.0" src="https://img.shields.io/badge/release-v1.0.0-1f6feb?style=flat-square"></a>
  <img alt="NIST ACVP 240/240" src="https://img.shields.io/badge/NIST%20ACVP%20FIPS%20203-240%2F240-2ea043?style=flat-square">
  <img alt="Rust zero dependencies" src="https://img.shields.io/badge/Rust-zero%20dependencies-b7410e?style=flat-square">
  <img alt="TIMECOP 0 errors" src="https://img.shields.io/badge/TIMECOP%20%2F%20Valgrind-0%20leaks-2ea043?style=flat-square">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-555?style=flat-square"></a>
</p>

---

> [!IMPORTANT]
> **Summary of verified results (x86_64 Linux, OpenSSL 3.5.10, `valgrind-3.22.0`):**
>
> 1. **Official NIST ACVP FIPS 203 validation (`240/240`):** `75/75` `keyGen`, `75/75` `encapsulation`, `30/30` `decapsulation` (including modified-ciphertext implicit rejection), `30/30` `encapsulationKeyCheck` (§7.2), and `30/30` `decapsulationKeyCheck` (§7.3) pass identically via [`scripts/verify_acvp.py`](scripts/verify_acvp.py).
> 2. **Bit-for-bit OpenSSL 3.5.10 interop (`ML-KEM-512 / 768 / 1024`):** deterministic `KeyGen_internal(d, z)` produces byte-identical `ek` and `dk` to OpenSSL 3.5.10; bidirectional `Encaps`/`Decaps` and **1-bit-flipped Fujisaki–Okamoto implicit rejection** match identically.
> 3. **Live KyberSlash compiler trap caught (`objdump -d`):** vulnerable `/ 3329` emits **5 `DIV` instructions** under `gcc -Os` (and 5 under `clang -O0`). Our Barrett multiply-shift replacement (`M = 20,642,679`, `>> 36`) emits **0 `div`/`idiv`** across all 8 `{gcc, clang} × {-O0, -O2, -O3, -Os}` builds — and **0 across 11 Rust symbols** under both `opt-level=3` and `opt-level=s`.
> 4. **Binary taint clean (`TIMECOP` / Valgrind):** negative control `--leaky` exits `42` (**501 errors caught**). Constant-time C11 kernels and compiled Rust `mlkem768_decaps` (secret `dk_pke` + `z` tainted across both valid and rejected ciphertexts) exit `0` (**0 errors**).
> 5. **Black-box timing (`dudect` Welch's `|t|` + max decile shift):** early-exit negative control hits **`|t| = 18,392.52`** (`qΔ = 2,438.00 cyc`), whereas `ct_fo_select` (`0.74`, `qΔ = 0.00`), `poly_compress_d4_ct` (`1.82`, `qΔ = 0.00`, **2.09× faster** than `gcc -Os` `DIV`), and **Rust `mlkem768_decaps`** (`1.05`, `qΔ = 4,148 cyc` ≈ `0.81%` of `514k cyc` VM noise) stay below `|t| = 4.5`.

Companion repositories: **[pq-tls-lab](https://github.com/Danix29/pq-tls-lab)** (TLS 1.3 wire & WAN measurements) · **[pqc-notes](https://github.com/Danix29/pqc-notes)** (study notes from primary standards, especially [Note 03: Module-LWE](https://github.com/Danix29/pqc-notes/blob/main/notes/03-lwe-and-module-lwe.md), [Note 04: Side channels](https://github.com/Danix29/pqc-notes/blob/main/notes/04-side-channels-mlkem-mldsa.md), and [Note 07: Constant-time ML-KEM in practice](https://github.com/Danix29/pqc-notes/blob/main/notes/07-constant-time-mlkem-in-practice.md)).

## 1. Official NIST ACVP FIPS 203 validation (`240/240`)

Fetched directly from [`usnistgov/ACVP-Server`](https://github.com/usnistgov/ACVP-Server) (`ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`) and streamed through `mlkem-cli acvp` ([`scripts/verify_acvp.py`](scripts/verify_acvp.py), raw summary + SHA-256 digests: [`results/nist-acvp-fips203.json`](results/nist-acvp-fips203.json)):

| ACVP function | Test type | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 | Total |
|---|---|--:|--:|--:|--:|
| `keyGen` (Alg 16) | AFT | 25/25 | 25/25 | 25/25 | **75/75** |
| `encapsulation` (Alg 17) | AFT | 25/25 | 25/25 | 25/25 | **75/75** |
| `decapsulation` (Alg 18, incl. modified `c`) | VAL | 10/10 | 10/10 | 10/10 | **30/30** |
| `encapsulationKeyCheck` (§7.2, `< 3329`) | VAL | 10/10 | 10/10 | 10/10 | **30/30** |
| `decapsulationKeyCheck` (§7.3, `H(ek)`) | VAL | 10/10 | 10/10 | 10/10 | **30/30** |
| **Total** | | **80/80** | **80/80** | **80/80** | **240/240** |

## 2. Bit-for-bit OpenSSL 3.5.10 interoperability

Run via [`scripts/interop_openssl.py`](scripts/interop_openssl.py) (raw JSON: [`results/openssl-3.5.10-interop.json`](results/openssl-3.5.10-interop.json)):

| Algorithm | `ek` (B) | `dk` (B) | `ct` (B) | `KeyGen` `ek` & `dk` | OpenSSL → Rust | Rust → OpenSSL | FO implicit rejection |
|---|--:|--:|--:|:-:|:-:|:-:|:-:|
| **ML-KEM-512** | 800 | 1,632 | 768 | Exact match | Exact match | Exact match | Exact match |
| **ML-KEM-768** | 1,184 | 2,400 | 1,088 | Exact match | Exact match | Exact match | Exact match |
| **ML-KEM-1024** | 1,568 | 3,168 | 1,568 | Exact match | Exact match | Exact match | Exact match |

Key implementation invariant: final FIPS 203 Algorithm 13 hashes **`G(d || k)`** (with the domain-separator byte `k ∈ {2, 3, 4}` appended), and Algorithm 17 rejects any encapsulation key with a 12-bit coefficient `>= 3329` (§7.2).

## 3. KyberSlash assembly audit (`objdump -d`)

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

## 4. Valgrind / `TIMECOP` binary taint audit

Executed by [`scripts/run_timecop.py`](scripts/run_timecop.py) using `<valgrind/memcheck.h>` (`VALGRIND_MAKE_MEM_UNDEFINED`, `--error-exitcode=42`, `--track-origins=yes`):

| Mode | Tainted inputs | Exit code | Expected | Errors | Result |
|---|---|--:|--:|--:|---|
| `--leaky` (negative control) | `c_prime` in `leaky_fo_select` | 42 | 42 | **501** | Caught as expected |
| `--c-ct` | `secret_u`, `c_prime`, `k1`, `k2` across all CT C kernels | 0 | 0 | **0** | PASS |
| `--rust-mlkem` | `dk[0..1152]` (`dk_pke`) and `dk[2368..2400]` (`z`) in `mlkem768_decaps` | 0 | 0 | **0** | PASS |

Public fields `ek` (`dk[1152..2336]`) and `H(ek)` (`dk[2336..2368]`) remain defined so FIPS 203 §7.3's public decapsulation-key hash check runs accurately while every secret polynomial and implicit-rejection secret is fully tainted.

## 5. `dudect` Welch's *t*-test & nonparametric quantile timing

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dudect-dark.svg">
  <img alt="Log-scale bar chart of Welch |t| statistics from dudect timing tests against the 4.5 leakage threshold." src="docs/dudect-light.svg" width="100%">
</picture>

In addition to parametric Welch's `|t|`, [`c/dudect_bench.c`](c/dudect_bench.c) reports `max_decile_diff_cyc` — the maximum `|Q₀(p) − Q₁(p)|` across deciles `p = 0.1 … 0.9` after p95 cropping — as a distribution-free quantile check inspired by [`SILENT`](https://arxiv.org/abs/2504.19821) (Dunsche et al., 2025):

| Target | Class 0 vs Class 1 | Samples | Mean 0 (cyc) | Mean 1 (cyc) | Welch `\|t\|` | Max decile Δ (cyc) | Status |
|---|---|--:|--:|--:|--:|--:|---|
| `leaky_fo_select` | mismatch @ 0 vs 1087 | 200,000 | 26.30 | 2,433.60 | **18,392.52** | **2,438.00** | LEAK (control) |
| `kyberslash2_d4_vuln_Os` | `u = 2` vs `u = 3320` (`gcc -Os` `DIV`) | 200,000 | 540.38 | 540.45 | 0.94 | 0.00 | No diff on this CPU ¹ |
| `ct_fo_select` | mismatch @ 0 vs 1087 | 200,000 | 1,402.65 | 1,402.72 | 0.74 | 0.00 | PASS |
| `poly_compress_d4_ct` | `u = 2` vs `u = 3320` (Barrett) | 200,000 | 258.05 | 258.10 | 1.82 | 0.00 | PASS (**2.09× faster**) |
| **`rust_mlkem768_decaps`** | valid `ct` vs corrupted `ct` (FO reject) | 20,000 | 513,986.93 | 515,224.37 | **1.05** | 4,148.00 (0.81%) | PASS |

> [!NOTE]
> ¹ **Why testing the compiled binary matters:** on this x86_64 host VM, `gcc -Os` `kyberslash2_d4_vuln_Os` showed `|t| = 0.94` and `qΔ = 0.00` at `n = 200,000` (unlike Cortex-A7/M4 or Zen 2 boundaries cited in the [KyberSlash paper](https://kyberslash.cr.yp.to/papers.html)), **yet `objdump -d` proved 5 live `DIV` instructions were emitted**. Relying on black-box timing alone on one CPU would silently ship a vulnerable binary — which is why real PQC audits layer `objdump`, `TIMECOP`, and `dudect` / `SILENT`.

## 6. Pure zero-dependency Rust performance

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
make acvp       # stream all 240 official NIST ACVP FIPS 203 vectors
make asm        # objdump div/idiv audit across gcc/clang × 4 flags + Rust -O3/-Os
make timecop    # Valgrind memcheck taint suite (negative control + C11 + Rust FFI)
make dudect     # rdtsc + Welch's t-test + max decile shift suite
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
  src/bin/mlkem-cli.rs   CLI for ACVP streaming, OpenSSL interop & benchmarking
c/
  kyberslash.h           shared header for C11 kernels & Rust FFI
  kyberslash_vuln.c      intentionally vulnerable KyberSlash1/2 & early-exit FO select
  kyberslash_ct.c        constant-time Barrett multiply-shift & branchless FO select
  valgrind_timecop.c     TIMECOP memcheck taint harness
  dudect_bench.c         serialized rdtsc + Welch's t-test + max decile shift harness
scripts/                 verify_acvp.py, interop_openssl.py, audit_asm.py, run_timecop.py, run_dudect.py, plot_ct.py
results/                 verified JSON/Markdown outputs (incl. nist-acvp-fips203.json)
docs/                    6 light/dark SVG charts
.github/workflows/ci.yml Rust fmt/clippy/test + 240/240 ACVP + asm audit + Valgrind TIMECOP + SVGs
```

## Limitations & security

See [`SECURITY.md`](SECURITY.md): this is an educational/research auditing lab, not a production cryptographic library. No SIMD (AVX2/NEON), masking against power/EM DPA, or formal machine-checked proof (`hax`/`Jasmin`) is included yet; timing results were collected on a shared virtualized x86_64 host rather than a bare-metal isolated core or Cortex-M4 board.

## License & citation

Released under the [MIT License](LICENSE). Citation metadata in [`CITATION.cff`](CITATION.cff).
