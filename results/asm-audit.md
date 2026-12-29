| Target | Compiler | Flag | `div`/`idiv` count | Result |
|---|---|---|--:|---|
| `c_vuln` | `gcc` | `-O0` | 0 | PASS (0 `div`) |
| `c_vuln` | `gcc` | `-O2` | 0 | PASS (0 `div`) |
| `c_vuln` | `gcc` | `-O3` | 0 | PASS (0 `div`) |
| `c_vuln` | `gcc` | `-Os` | 5 | LEAK (`DIV` emitted) |
| `c_vuln` | `clang` | `-O0` | 5 | LEAK (`DIV` emitted) |
| `c_vuln` | `clang` | `-O2` | 0 | PASS (0 `div`) |
| `c_vuln` | `clang` | `-O3` | 0 | PASS (0 `div`) |
| `c_vuln` | `clang` | `-Os` | 0 | PASS (0 `div`) |
| `c_ct` | `gcc` | `-O0` | 0 | PASS (0 `div`) |
| `c_ct` | `gcc` | `-O2` | 0 | PASS (0 `div`) |
| `c_ct` | `gcc` | `-O3` | 0 | PASS (0 `div`) |
| `c_ct` | `gcc` | `-Os` | 0 | PASS (0 `div`) |
| `c_ct` | `clang` | `-O0` | 0 | PASS (0 `div`) |
| `c_ct` | `clang` | `-O2` | 0 | PASS (0 `div`) |
| `c_ct` | `clang` | `-O3` | 0 | PASS (0 `div`) |
| `c_ct` | `clang` | `-Os` | 0 | PASS (0 `div`) |
| `rust_mlkem_ct` | `rustc` | `opt-level=3` | 0 | PASS (0 `div` across 11 syms) |
| `rust_mlkem_ct` | `rustc` | `opt-level=s` | 0 | PASS (0 `div` across 11 syms) |
