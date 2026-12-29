#!/usr/bin/env python3
"""Compile and execute Valgrind/TIMECOP binary taint checks on C11 and Rust ML-KEM-768."""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
C_DIR = ROOT / "c"
RUST_LIB = ROOT / "rust" / "target" / "release" / "libmlkem_ct.a"
ERR_SUM_RE = re.compile(r"ERROR SUMMARY:\s*(\d+)\s+errors?")


def run_mode(binary: Path, mode: str, *, expect_exit: int) -> dict[str, Any]:
    proc = subprocess.run(
        [
            "valgrind",
            "--tool=memcheck",
            "--error-exitcode=42",
            "--track-origins=yes",
            str(binary),
            mode,
        ],
        capture_output=True,
        check=False,
        text=True,
    )
    m = ERR_SUM_RE.search(proc.stderr)
    errors = int(m.group(1)) if m else -1
    passed = proc.returncode == expect_exit
    row = {
        "mode": mode,
        "exit_code": proc.returncode,
        "expected_exit_code": expect_exit,
        "valgrind_errors": errors,
        "stdout": proc.stdout.strip(),
        "passed": passed,
    }
    print(f"{'PASS' if passed else 'FAIL'} {mode:<14} exit={proc.returncode} (exp {expect_exit}) errors={errors}")
    if not passed:
        print(proc.stderr[-1500:])
        raise SystemExit(1)
    return row


def main() -> int:
    if not RUST_LIB.exists():
        raise SystemExit(f"missing {RUST_LIB}; build Rust release library first")
    vg_ver = subprocess.check_output(["valgrind", "--version"], text=True).strip()
    print(f"Using {vg_ver}")
    with tempfile.TemporaryDirectory(prefix="mlkem-timecop-") as tmp:
        binary = Path(tmp) / "valgrind_timecop"
        subprocess.run(
            [
                "gcc",
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                str(C_DIR / "valgrind_timecop.c"),
                str(C_DIR / "kyberslash_vuln.c"),
                str(C_DIR / "kyberslash_ct.c"),
                str(RUST_LIB),
                "-lpthread",
                "-ldl",
                "-lm",
                "-o",
                str(binary),
            ],
            check=True,
        )
        rows = [
            run_mode(binary, "--leaky", expect_exit=42),
            run_mode(binary, "--c-ct", expect_exit=0),
            run_mode(binary, "--rust-mlkem", expect_exit=0),
        ]

    out_path = ROOT / "results" / "timecop-valgrind.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps({"valgrind_version": vg_ver, "results": rows}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
