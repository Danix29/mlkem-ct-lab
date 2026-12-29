#!/usr/bin/env python3
"""Compile and run dudect-style Welch's t-test benchmarks (C11 -Os vuln, C11 CT, Rust ML-KEM-768)."""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
C_DIR = ROOT / "c"
RUST_LIB = ROOT / "rust" / "target" / "release" / "libmlkem_ct.a"


def main() -> int:
    if not RUST_LIB.exists():
        raise SystemExit(f"missing {RUST_LIB}; build Rust release library first")
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mlkem-dudect-") as tmp:
        wd = Path(tmp)
        vuln_obj = wd / "vuln_os.o"
        ct_obj = wd / "ct_o3.o"
        bench_obj = wd / "bench.o"
        binary = wd / "dudect_bench"
        # Compile vulnerable kernels with gcc -Os so / 3329 emits real hardware DIV instructions.
        subprocess.run(["gcc", "-std=c11", "-Os", "-c", str(C_DIR / "kyberslash_vuln.c"), "-o", str(vuln_obj)], check=True)
        subprocess.run(["gcc", "-std=c11", "-O3", "-c", str(C_DIR / "kyberslash_ct.c"), "-o", str(ct_obj)], check=True)
        subprocess.run(["gcc", "-std=c11", "-O2", "-c", str(C_DIR / "dudect_bench.c"), "-o", str(bench_obj)], check=True)
        subprocess.run(
            ["gcc", str(bench_obj), str(vuln_obj), str(ct_obj), str(RUST_LIB), "-lpthread", "-ldl", "-lm", "-o", str(binary)],
            check=True,
        )

        jobs = (
            ("leaky-fo", 200_000, True),
            ("vuln-div", 200_000, None),   # report honestly without forcing an outcome on modern x86_64
            ("ct-fo", 200_000, False),
            ("ct-div", 200_000, False),
            ("rust-decaps", 20_000, False),
        )
        for mode, samples, expected_leak in jobs:
            out = subprocess.check_output([str(binary), mode, str(samples)], text=True).strip()
            row: dict[str, Any] = json.loads(out)
            rows.append(row)
            status = "LEAK" if row["leak_detected"] else "PASS"
            print(
                f"{status:4s} {row['name']:<24} |t|={row['abs_t']:>7.3f}  "
                f"qΔ={row['max_decile_diff_cyc']:>7.2f}  "
                f"mean0={row['mean0_cyc']:>9.2f}  mean1={row['mean1_cyc']:>9.2f}  (n={samples:,})"
            )
            if expected_leak is True and not row["leak_detected"]:
                raise SystemExit(f"negative control {mode} failed to trigger |t| > 4.5!")
            if expected_leak is False and row["leak_detected"]:
                print(f"WARNING: constant-time target {mode} had |t|={row['abs_t']:.3f} > 4.5")

    out_path = ROOT / "results" / "dudect.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps({"threshold_abs_t": 4.5, "results": rows}, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
