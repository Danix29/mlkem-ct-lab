#!/usr/bin/env python3
"""Validate mlkem-ct against all 240 official NIST ACVP FIPS 203 test vectors.

Fetches `ML-KEM-keyGen-FIPS203` (75 tests) and `ML-KEM-encapDecap-FIPS203`
(75 encaps + 30 decap incl. modified-ciphertext implicit rejection + 30 dkCheck + 30 ekCheck)
from usnistgov/ACVP-Server and streams them through `mlkem-cli acvp`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "rust" / "target" / "release" / "mlkem-cli"

ACVP_BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files"
KEYGEN_URL = f"{ACVP_BASE}/ML-KEM-keyGen-FIPS203/internalProjection.json"
ENCAP_DECAP_URL = f"{ACVP_BASE}/ML-KEM-encapDecap-FIPS203/internalProjection.json"

PARAM_SHORT = {
    "ML-KEM-512": "512",
    "ML-KEM-768": "768",
    "ML-KEM-1024": "1024",
}


def fetch_json(url: str, cache_dir: Path | None, cache_name: str) -> tuple[dict[str, Any], str]:
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        path = cache_dir / cache_name
        if path.exists():
            raw = path.read_bytes()
            return json.loads(raw), hashlib.sha256(raw).hexdigest()
    req = urllib.request.Request(url, headers={"User-Agent": "mlkem-ct-lab-acvp/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read()
    if cache_dir is not None:
        (cache_dir / cache_name).write_bytes(raw)
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description="Validate mlkem-ct against NIST ACVP FIPS 203.")
    ap.add_argument("--cache-dir", type=Path, default=None, help="optional local vector cache dir")
    ap.add_argument(
        "--out",
        type=Path,
        default=ROOT / "results" / "nist-acvp-fips203.json",
        help="output summary JSON path",
    )
    args = ap.parse_args()

    if not CLI.exists():
        raise SystemExit(
            f"missing {CLI}; run `cargo build --manifest-path rust/Cargo.toml --release`"
        )

    kg_data, kg_sha = fetch_json(KEYGEN_URL, args.cache_dir, "ML-KEM-keyGen-FIPS203.json")
    ed_data, ed_sha = fetch_json(ENCAP_DECAP_URL, args.cache_dir, "ML-KEM-encapDecap-FIPS203.json")

    commands: list[str] = []
    expectations: list[tuple[str, str, str, int, tuple[str, ...]]] = []

    for g in kg_data["testGroups"]:
        pset = str(g["parameterSet"])
        short = PARAM_SHORT[pset]
        for t in g["tests"]:
            commands.append(f"KEYGEN {short} {t['d'].lower()} {t['z'].lower()}")
            expectations.append(
                (
                    "keyGen",
                    pset,
                    "AFT",
                    int(t["tcId"]),
                    (t["ek"].lower(), t["dk"].lower()),
                )
            )

    for g in ed_data["testGroups"]:
        pset = str(g["parameterSet"])
        short = PARAM_SHORT[pset]
        func = str(g["function"])
        ttype = str(g["testType"])
        for t in g["tests"]:
            tc_id = int(t["tcId"])
            if func == "encapsulation":
                commands.append(f"ENCAPS {short} {t['ek'].lower()} {t['m'].lower()}")
                expectations.append(
                    ("encapsulation", pset, ttype, tc_id, (t["c"].lower(), t["k"].lower()))
                )
            elif func == "decapsulation":
                commands.append(f"DECAP {short} {t['dk'].lower()} {t['c'].lower()}")
                expectations.append(("decapsulation", pset, ttype, tc_id, (t["k"].lower(),)))
            elif func == "encapsulationKeyCheck":
                commands.append(f"CHECK_EK {short} {t['ek'].lower()}")
                exp = "PASS" if bool(t["testPassed"]) else "FAIL"
                expectations.append(("encapsulationKeyCheck", pset, ttype, tc_id, (exp,)))
            elif func == "decapsulationKeyCheck":
                commands.append(f"CHECK_DK {short} {t['dk'].lower()}")
                exp = "PASS" if bool(t["testPassed"]) else "FAIL"
                expectations.append(("decapsulationKeyCheck", pset, ttype, tc_id, (exp,)))
            else:
                raise SystemExit(f"unexpected ACVP function: {func!r}")

    payload = "\n".join(commands) + "\n"
    proc = subprocess.run(
        [str(CLI), "acvp"],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
    )
    out_lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if len(out_lines) != len(expectations):
        raise SystemExit(f"output count mismatch: got {len(out_lines)}, expected {len(expectations)}")

    counts: dict[str, dict[str, int]] = {}
    failures: list[str] = []
    for line, (func, pset, ttype, tc_id, exp_tuple) in zip(out_lines, expectations, strict=True):
        key = f"{func}:{pset}"
        bucket = counts.setdefault(key, {"passed": 0, "total": 0})
        bucket["total"] += 1
        actual = tuple(line.split())
        if actual == exp_tuple:
            bucket["passed"] += 1
        else:
            failures.append(f"{func} {pset} ({ttype}) tcId={tc_id}: mismatch")

    total = len(expectations)
    passed = total - len(failures)
    by_function: dict[str, dict[str, int]] = {}
    for key, val in sorted(counts.items()):
        fn = key.split(":", 1)[0]
        agg = by_function.setdefault(fn, {"passed": 0, "total": 0})
        agg["passed"] += val["passed"]
        agg["total"] += val["total"]
        print(f"  {key:<38} {val['passed']:>3}/{val['total']:<3}")

    print(f"TOTAL NIST ACVP FIPS 203: {passed}/{total} PASS")
    if failures:
        for msg in failures[:10]:
            print(f"FAIL: {msg}")
        raise SystemExit(1)

    summary = {
        "source_repo": "https://github.com/usnistgov/ACVP-Server",
        "sources": {
            "keyGen": {"url": KEYGEN_URL, "sha256": kg_sha},
            "encapDecap": {"url": ENCAP_DECAP_URL, "sha256": ed_sha},
        },
        "total_passed": passed,
        "total_vectors": total,
        "by_function": by_function,
        "by_group": counts,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
