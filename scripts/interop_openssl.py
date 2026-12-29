#!/usr/bin/env python3
"""Verify bit-for-bit FIPS 203 interoperability between mlkem-ct (Rust) and OpenSSL 3.5.10.

Checks across ML-KEM-512, ML-KEM-768, and ML-KEM-1024:
  1. KeyGen_internal(d, z) produces byte-identical `ek` and `dk` to OpenSSL 3.5.10.
  2. OpenSSL encaps -> Rust decap yields byte-identical shared secret.
  3. Rust encaps -> OpenSSL decap yields byte-identical shared secret.
  4. Corrupted ciphertext (1-bit flip) -> FO implicit rejection yields byte-identical secret.
"""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "rust" / "target" / "release" / "mlkem-cli"
DOCKER_IMAGE = "pq-tls-lab"

PARAMS: tuple[tuple[str, str, int, int, int], ...] = (
    ("512", "ML-KEM-512", 800, 1632, 768),
    ("768", "ML-KEM-768", 1184, 2400, 1088),
    ("1024", "ML-KEM-1024", 1568, 3168, 1568),
)


def parse_openssl_hex_sections(text: str) -> dict[str, bytes]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        m = re.match(r"^([a-zA-Z0-9_-]+):\s*$", line.strip())
        if m and not line.startswith("    "):
            current = m.group(1)
            sections[current] = []
            continue
        if current and line.startswith("    "):
            hex_part = line.strip().replace(":", "")
            if re.fullmatch(r"[0-9a-fA-F]+", hex_part):
                sections[current].append(hex_part)
    return {k: bytes.fromhex("".join(v)) for k, v in sections.items() if v}


def run_docker_openssl(workdir: Path, script: str) -> str:
    import os

    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "-v",
            f"{workdir}:/work",
            "--entrypoint",
            "sh",
            DOCKER_IMAGE,
            "-c",
            script,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def main() -> int:
    if not CLI.exists():
        raise SystemExit(f"missing {CLI}; run `cargo build --manifest-path rust/Cargo.toml --release`")

    ver_out = subprocess.check_output(
        ["docker", "run", "--rm", "--entrypoint", "openssl", DOCKER_IMAGE, "version"], text=True
    ).strip()
    print(f"Testing against {ver_out}")

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mlkem-interop-") as tmp:
        wd = Path(tmp)
        for short, alg, ek_len, dk_len, ct_len in PARAMS:
            # 1. Generate keypair in OpenSSL and inspect seed/dk/ek.
            text = run_docker_openssl(
                wd,
                f"openssl genpkey -algorithm {alg} -out /work/dk_{short}.pem && "
                f"openssl pkey -in /work/dk_{short}.pem -pubout -out /work/ek_{short}.pem && "
                f"openssl pkey -in /work/dk_{short}.pem -text -noout && "
                f"openssl pkey -in /work/ek_{short}.pem -pubin -outform DER "
                f"-out /work/ek_{short}.der && "
                f"openssl pkeyutl -encap -inkey /work/ek_{short}.pem -pubin "
                f"-out /work/ossl_ct_{short}.bin -secret /work/ossl_ss_{short}.bin",
            )
            sections = parse_openssl_hex_sections(text)
            seed = sections["seed"]
            dk_ossl = sections["dk"]
            ek_der = (wd / f"ek_{short}.der").read_bytes()
            # FIPS 203 raw ek sits at the tail of SubjectPublicKeyInfo BIT STRING DER.
            ek_ossl = ek_der[-ek_len:]
            assert len(seed) == 64, f"{alg} seed len {len(seed)}"
            assert len(dk_ossl) == dk_len, f"{alg} dk len {len(dk_ossl)}"
            assert len(ek_ossl) == ek_len, f"{alg} ek len {len(ek_ossl)}"

            # 2. Rust KeyGen_internal(d, z) == OpenSSL ek & dk byte-for-byte.
            ek_rust_p = wd / f"rust_ek_{short}.bin"
            dk_rust_p = wd / f"rust_dk_{short}.bin"
            subprocess.run(
                [
                    str(CLI),
                    "keygen",
                    "--param",
                    short,
                    "--seed-hex",
                    seed.hex(),
                    "--ek-out",
                    str(ek_rust_p),
                    "--dk-out",
                    str(dk_rust_p),
                ],
                check=True,
            )
            ek_match = ek_rust_p.read_bytes() == ek_ossl
            dk_match = dk_rust_p.read_bytes() == dk_ossl
            assert ek_match, f"{alg} ek mismatch vs OpenSSL!"
            assert dk_match, f"{alg} dk mismatch vs OpenSSL!"

            # 3. OpenSSL encaps -> Rust decap.
            ossl_ct_p = wd / f"ossl_ct_{short}.bin"
            ossl_ss = (wd / f"ossl_ss_{short}.bin").read_bytes()
            assert len(ossl_ct_p.read_bytes()) == ct_len
            rust_decap_hex = subprocess.check_output(
                [
                    str(CLI),
                    "decap",
                    "--param",
                    short,
                    "--dk-file",
                    str(dk_rust_p),
                    "--ct-file",
                    str(ossl_ct_p),
                ],
                text=True,
            ).strip()
            ossl_to_rust_match = bytes.fromhex(rust_decap_hex) == ossl_ss
            assert ossl_to_rust_match, f"{alg} OpenSSL->Rust shared secret mismatch!"

            # 4. Rust encaps -> OpenSSL decap.
            m_hex = (bytes(range(32))).hex()
            rust_ct_p = wd / f"rust_ct_{short}.bin"
            rust_ss_p = wd / f"rust_ss_{short}.bin"
            subprocess.run(
                [
                    str(CLI),
                    "encaps",
                    "--param",
                    short,
                    "--ek-file",
                    str(ek_rust_p),
                    "--m-hex",
                    m_hex,
                    "--ct-out",
                    str(rust_ct_p),
                    "--ss-out",
                    str(rust_ss_p),
                ],
                check=True,
            )
            rust_ss = rust_ss_p.read_bytes()

            # 5. Flip 1 bit of ciphertext -> FO implicit rejection in both stacks.
            bad_ct = bytearray(rust_ct_p.read_bytes())
            bad_ct[len(bad_ct) // 2] ^= 0x01
            bad_ct_p = wd / f"bad_ct_{short}.bin"
            bad_ct_p.write_bytes(bytes(bad_ct))

            run_docker_openssl(
                wd,
                f"openssl pkeyutl -decap -inkey /work/dk_{short}.pem "
                f"-in /work/rust_ct_{short}.bin -secret /work/ossl_decap_{short}.bin && "
                f"openssl pkeyutl -decap -inkey /work/dk_{short}.pem "
                f"-in /work/bad_ct_{short}.bin -secret /work/ossl_rej_{short}.bin",
            )
            ossl_decap = (wd / f"ossl_decap_{short}.bin").read_bytes()
            rust_to_ossl_match = ossl_decap == rust_ss
            assert rust_to_ossl_match, f"{alg} Rust->OpenSSL shared secret mismatch!"

            rust_rej_hex = subprocess.check_output(
                [
                    str(CLI),
                    "decap",
                    "--param",
                    short,
                    "--dk-file",
                    str(dk_rust_p),
                    "--ct-file",
                    str(bad_ct_p),
                ],
                text=True,
            ).strip()
            ossl_rej = (wd / f"ossl_rej_{short}.bin").read_bytes()
            rej_match = bytes.fromhex(rust_rej_hex) == ossl_rej and ossl_rej != rust_ss
            assert rej_match, f"{alg} implicit rejection mismatch vs OpenSSL!"

            row = {
                "algorithm": alg,
                "ek_bytes": ek_len,
                "dk_bytes": dk_len,
                "ct_bytes": ct_len,
                "keygen_ek_exact_match": ek_match,
                "keygen_dk_exact_match": dk_match,
                "openssl_encaps_to_rust_decap": ossl_to_rust_match,
                "rust_encaps_to_openssl_decap": rust_to_ossl_match,
                "implicit_rejection_exact_match": rej_match,
                "valid_ss_hex_prefix": rust_ss.hex()[:16],
                "rejected_ss_hex_prefix": ossl_rej.hex()[:16],
            }
            results.append(row)
            print(f"PASS {alg}: ek/dk/encap/decap/FO-reject ALL byte-for-byte identical!")

    out_path = ROOT / "results" / "openssl-3.5.10-interop.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps({"openssl_version": ver_out, "results": results}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
