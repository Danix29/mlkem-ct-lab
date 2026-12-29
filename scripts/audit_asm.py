#!/usr/bin/env python3
"""Audit compiled C11 and Rust ML-KEM binaries for variable-time div/idiv instructions."""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
C_DIR = ROOT / "c"
RUST_MANIFEST = ROOT / "rust" / "Cargo.toml"

DIV_INSN_RE = re.compile(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2}\s+)+\t?(?:rex\S*\s+)?(i?div[bwlq]?)\b")
SYMBOL_RE = re.compile(r"^[0-9a-f]+\s+<([^>]+)>:")

TARGET_C_SYMS = (
    "poly_tomsg_vuln",
    "poly_compress_d4_vuln",
    "poly_compress_d5_vuln",
    "poly_compress_d10_vuln",
    "poly_compress_d11_vuln",
    "poly_tomsg_ct",
    "poly_compress_d4_ct",
    "poly_compress_d5_ct",
    "poly_compress_d10_ct",
    "poly_compress_d11_ct",
    "ct_verify_1088",
    "ct_fo_select",
)

TARGET_RUST_PATTERNS = (
    "mlkem_compress_d",
    "mlkem_ct_eq_mask",
    "mlkem768_decaps",
    "ct_cmov",
    "decaps_internal",
    "kpke_decrypt",
    "kpke_encrypt",
    "ntt",
)


def parse_objdump_divs(disasm: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    cur_sym: str | None = None
    for line in disasm.splitlines():
        sm = SYMBOL_RE.match(line)
        if sm:
            cur_sym = sm.group(1)
            counts[cur_sym] = 0
            continue
        if cur_sym is not None and "\t" in line:
            opcode = line.split("\t", 2)[-1].strip().split()[0]
            if opcode in ("div", "divb", "divw", "divl", "divq", "idiv", "idivb", "idivw", "idivl", "idivq"):
                counts[cur_sym] += 1
    return counts


def audit_c_matrix(wd: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for variant, src in (("vuln", C_DIR / "kyberslash_vuln.c"), ("ct", C_DIR / "kyberslash_ct.c")):
        for cc in ("gcc", "clang"):
            for opt in ("-O0", "-O2", "-O3", "-Os"):
                obj = wd / f"{variant}_{cc}_{opt[1:]}.o"
                subprocess.run([cc, "-std=c11", "-Wall", "-Wextra", opt, "-c", str(src), "-o", str(obj)], check=True)
                dis = subprocess.check_output(["objdump", "-d", str(obj)], text=True)
                counts = parse_objdump_divs(dis)
                relevant = {k: v for k, v in counts.items() if k in TARGET_C_SYMS}
                total_divs = sum(relevant.values())
                rows.append(
                    {
                        "target": f"c_{variant}",
                        "compiler": cc,
                        "opt": opt,
                        "total_div_insns": total_divs,
                        "symbols": relevant,
                    }
                )
    return rows


def audit_rust_archive(opt_label: str, rustflags: str) -> dict[str, Any]:
    import os

    env = dict(os.environ)
    if rustflags:
        env["RUSTFLAGS"] = rustflags
    # Use a distinct target dir for opt-level=s so release artifacts remain opt-level=3.
    target_dir = ROOT / "rust" / ("target" if opt_label == "opt-level=3" else "target-opts")
    env["CARGO_TARGET_DIR"] = str(target_dir)
    subprocess.run(
        ["cargo", "build", "--manifest-path", str(RUST_MANIFEST), "--lib", "--release"],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    # Inspect crate's own object file(s) inside target dir (excludes core/std formatting helpers).
    deps = target_dir / "release" / "deps"
    objs = sorted(deps.glob("mlkem_ct-*.o"))
    archive = target_dir / "release" / "libmlkem_ct.a"
    dis = subprocess.check_output(
        ["objdump", "-d", str(objs[0] if objs else archive)], text=True
    )
    counts = parse_objdump_divs(dis)
    # Keep mlkem-specific symbols only (skip std/core panic formatting).
    mlkem_syms = {
        k: v
        for k, v in counts.items()
        if any(pat in k for pat in TARGET_RUST_PATTERNS) and "fmt" not in k
    }
    return {
        "target": "rust_mlkem_ct",
        "compiler": "rustc",
        "opt": opt_label,
        "total_div_insns": sum(mlkem_syms.values()),
        "symbols_scanned": len(mlkem_syms),
        "symbols_with_div": {k: v for k, v in mlkem_syms.items() if v > 0},
    }


def to_markdown(c_rows: list[dict[str, Any]], rust_rows: list[dict[str, Any]]) -> str:
    lines = [
        "| Target | Compiler | Flag | `div`/`idiv` count | Result |",
        "|---|---|---|--:|---|",
    ]
    for r in c_rows:
        status = "LEAK (`DIV` emitted)" if r["total_div_insns"] > 0 else "PASS (0 `div`)"
        lines.append(f"| `{r['target']}` | `{r['compiler']}` | `{r['opt']}` | {r['total_div_insns']} | {status} |")
    for r in rust_rows:
        status = "LEAK (`DIV` emitted)" if r["total_div_insns"] > 0 else f"PASS (0 `div` across {r['symbols_scanned']} syms)"
        lines.append(f"| `{r['target']}` | `{r['compiler']}` | `{r['opt']}` | {r['total_div_insns']} | {status} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="mlkem-asm-") as tmp:
        c_rows = audit_c_matrix(Path(tmp))
    rust_rows = [
        audit_rust_archive("opt-level=3", ""),
        audit_rust_archive("opt-level=s", "-C opt-level=s"),
    ]

    # Assertions matching the audit contract.
    gcc_os_vuln = next(r for r in c_rows if r["target"] == "c_vuln" and r["compiler"] == "gcc" and r["opt"] == "-Os")
    assert gcc_os_vuln["total_div_insns"] > 0, "expected gcc -Os on kyberslash_vuln.c to emit div!"
    for r in c_rows:
        if r["target"] == "c_ct":
            assert r["total_div_insns"] == 0, f"unexpected div in {r}"
    for r in rust_rows:
        assert r["total_div_insns"] == 0, f"unexpected div in rust {r}"

    md = to_markdown(c_rows, rust_rows)
    print(md)
    out_dir = ROOT / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "asm-audit.json").write_text(
        json.dumps({"c_matrix": c_rows, "rust": rust_rows}, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "asm-audit.md").write_text(md, encoding="utf-8")
    print(f"Wrote {out_dir / 'asm-audit.json'} and {out_dir / 'asm-audit.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
