#!/usr/bin/env python3
"""Generate light/dark stdlib-only SVG charts for mlkem-ct-lab results."""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"
DOCS = ROOT / "docs"

THEMES: dict[str, dict[str, Any]] = {
    "light": {
        "surface": "#ffffff",
        "text": "#1f2328",
        "muted": "#59636e",
        "grid": "#d1d9e0",
        "danger": "#b42318",
        "ok": "#1baf7a",
        "c0": "#2a78d6",
        "c1": "#eb6834",
        "c2": "#1baf7a",
    },
    "dark": {
        "surface": "#0d1117",
        "text": "#f0f6fc",
        "muted": "#9198a1",
        "grid": "#3d444d",
        "danger": "#f97583",
        "ok": "#199e70",
        "c0": "#3987e5",
        "c1": "#d95926",
        "c2": "#199e70",
    },
}

FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI','Noto Sans',Helvetica,Arial,sans-serif"
W = 760


def _header(
    height: int,
    t: dict[str, Any],
    aria: str,
    title: str,
    subtitle: str,
) -> list[str]:
    return [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{height}" '
            f'viewBox="0 0 {W} {height}" font-family="{FONT}" role="img" aria-label="{escape(aria)}">'
        ),
        f'<rect width="{W}" height="{height}" fill="{t["surface"]}"/>',
        (
            f'<text x="20" y="30" font-size="16" font-weight="600" fill="{t["text"]}">'
            f"{escape(title)}</text>"
        ),
        f'<text x="20" y="50" font-size="12" fill="{t["muted"]}">{escape(subtitle)}</text>',
    ]


def asm_audit_svg(data: dict[str, Any], theme: str) -> str:
    t = THEMES[theme]
    rows: list[dict[str, Any]] = list(data["c_matrix"]) + list(data["rust"])
    left, right, top = 220, 80, 82
    row_h, bar_h = 24, 14
    plot_w = W - left - right
    max_div = max(max(int(r["total_div_insns"]) for r in rows), 5)
    xmax = ((max_div + 4) // 5) * 5
    sx = plot_w / xmax
    rows_h = len(rows) * row_h
    height = top + rows_h + 34

    out = _header(
        height,
        t,
        "Count of variable-time div and idiv instructions across C11 and Rust ML-KEM builds",
        "Assembly audit: variable-time div/idiv instructions emitted",
        "objdump -d across {gcc, clang} × {-O0, -O2, -O3, -Os} and Rust opt-level={3, s}.",
    )
    axis_y = top + rows_h
    step = max(1, xmax // 5)
    for v in range(0, xmax + 1, step):
        x = left + v * sx
        out.append(
            f'<line x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="{t["grid"]}" stroke-width="1"/>'
        )
        out.append(
            f'<text x="{x:.1f}" y="{axis_y + 16}" font-size="11" fill="{t["muted"]}" '
            f'text-anchor="middle">{v}</text>'
        )
    out.append(
        f'<text x="{left + plot_w}" y="{axis_y + 30}" font-size="11" fill="{t["muted"]}" '
        f'text-anchor="end">div / idiv count</text>'
    )

    y = top + 4
    for r in rows:
        label = f"{r['target']} · {r['compiler']} {r['opt']}"
        val = int(r["total_div_insns"])
        color = t["danger"] if val > 0 else t["ok"]
        out.append(
            f'<text x="{left - 10}" y="{y + bar_h - 2}" font-size="11" '
            f'fill="{t["text"]}" text-anchor="end">{escape(label)}</text>'
        )
        if val > 0:
            bw = max(val * sx, 3.0)
            out.append(
                f'<rect x="{left}" y="{y}" width="{bw:.1f}" height="{bar_h}" rx="3" fill="{color}">'
                f"<title>{escape(label)}: {val} div/idiv</title></rect>"
            )
            out.append(
                f'<text x="{left + bw + 6:.1f}" y="{y + bar_h - 2}" font-size="11" '
                f'font-weight="600" fill="{t["danger"]}">{val} DIV</text>'
            )
        else:
            out.append(
                f'<circle cx="{left + 6}" cy="{y + bar_h / 2:.1f}" r="4" fill="{color}"/>'
            )
            out.append(
                f'<text x="{left + 16}" y="{y + bar_h - 2}" font-size="11" '
                f'fill="{t["ok"]}">0 (PASS)</text>'
            )
        y += row_h
    out.append("</svg>")
    return "\n".join(out) + "\n"


def dudect_svg(data: dict[str, Any], theme: str) -> str:
    t = THEMES[theme]
    rows: list[dict[str, Any]] = list(data["results"])
    thresh = float(data.get("threshold_abs_t", 4.5))
    left, right, top = 210, 96, 86
    row_h, bar_h = 34, 18
    plot_w = W - left - right
    # Log-like compression for extreme |t| (e.g. >100 on early-exit negative control).
    max_raw = max(max(float(r["abs_t"]) for r in rows), 10.0)

    def x_map(val: float) -> float:
        return left + plot_w * (math.log10(1.0 + val) / math.log10(1.0 + max_raw * 1.15))

    rows_h = len(rows) * row_h
    height = top + rows_h + 38
    out = _header(
        height,
        t,
        "Welch t-test absolute values from dudect timing leakage benchmark",
        "dudect timing check: Welch's |t| (log scale)",
        "Randomized interleaved rdtsc trials, 95th-percentile cropped. Leak threshold |t| > 4.5.",
    )
    axis_y = top + rows_h
    for tick in (0, 1, 4.5, 10, 50, 100, 500):
        if tick > max_raw * 1.15:
            continue
        x = x_map(float(tick))
        is_th = tick == thresh
        stroke = t["danger"] if is_th else t["grid"]
        dash = ' stroke-dasharray="4,3"' if is_th else ""
        out.append(
            f'<line x1="{x:.1f}" y1="{top - 8}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="{stroke}" stroke-width="{"1.8" if is_th else "1"}"{dash}/>'
        )
        txt = "|t|=4.5" if is_th else str(int(tick))
        out.append(
            f'<text x="{x:.1f}" y="{axis_y + 16}" font-size="10" '
            f'font-weight="{"600" if is_th else "400"}" '
            f'fill="{t["danger"] if is_th else t["muted"]}" text-anchor="middle">{txt}</text>'
        )
    out.append(
        f'<text x="{left + plot_w}" y="{axis_y + 32}" font-size="11" fill="{t["muted"]}" '
        f'text-anchor="end">Welch |t| (log₁₀(1 + |t|) scale)</text>'
    )

    y = top + 8
    for r in rows:
        name = str(r["name"])
        abs_t = float(r["abs_t"])
        leak = bool(r["leak_detected"])
        color = t["danger"] if leak else t["ok"]
        bw = max(x_map(abs_t) - left, 2.0)
        out.append(
            f'<text x="{left - 10}" y="{y + bar_h - 4}" font-size="11" '
            f'fill="{t["text"]}" text-anchor="end">{escape(name)}</text>'
        )
        out.append(
            f'<rect x="{left}" y="{y}" width="{bw:.1f}" height="{bar_h}" rx="3" fill="{color}">'
            f"<title>{escape(name)}: |t|={abs_t:.3f}</title></rect>"
        )
        tag = "LEAK" if leak else "PASS"
        out.append(
            f'<text x="{left + bw + 6:.1f}" y="{y + bar_h - 4}" font-size="10" '
            f'font-weight="600" fill="{color}">{abs_t:.2f} ({tag})</text>'
        )
        y += row_h
    out.append("</svg>")
    return "\n".join(out) + "\n"


def perf_svg(data: dict[str, Any], theme: str) -> str:
    t = THEMES[theme]
    rows: list[dict[str, Any]] = list(data["results"])
    left, right, top = 120, 90, 96
    bar_h, row_h, gap = 12, 16, 12
    plot_w = W - left - right
    max_us = max(
        max(float(r["keygen_us"]), float(r["encaps_us"]), float(r["decaps_us"])) for r in rows
    )
    step = 100 if max_us <= 600 else 250
    xmax = ((int(max_us) // step) + 1) * step
    sx = plot_w / xmax
    group_h = 3 * row_h
    rows_h = len(rows) * group_h + max(0, len(rows) - 1) * gap
    height = top + rows_h + 38

    out = _header(
        height,
        t,
        "Mean latency in microseconds of zero-dependency Rust FIPS 203 ML-KEM operations",
        "mlkem-ct (zero-dep Rust) latency per operation",
        "Single-threaded opt-level=3 + thin LTO, constant-time Barrett arithmetic (no SIMD).",
    )
    lx = 20
    for name, color in (("KeyGen", t["c0"]), ("Encaps", t["c2"]), ("Decaps", t["c1"])):
        out.append(f'<rect x="{lx}" y="64" width="10" height="10" rx="2" fill="{color}"/>')
        out.append(f'<text x="{lx + 15}" y="73" font-size="12" fill="{t["text"]}">{name}</text>')
        lx += 95

    axis_y = top + rows_h + 4
    for v in range(0, xmax + 1, step):
        x = left + v * sx
        out.append(
            f'<line x1="{x:.1f}" y1="{top - 6}" x2="{x:.1f}" y2="{axis_y}" '
            f'stroke="{t["grid"]}" stroke-width="1"/>'
        )
        out.append(
            f'<text x="{x:.1f}" y="{axis_y + 16}" font-size="11" fill="{t["muted"]}" '
            f'text-anchor="middle">{v}</text>'
        )
    out.append(
        f'<text x="{left + plot_w}" y="{axis_y + 31}" font-size="11" fill="{t["muted"]}" '
        f'text-anchor="end">µs / operation (lower is faster)</text>'
    )

    y = top + 4
    for r in rows:
        out.append(
            f'<text x="{left - 12}" y="{y + row_h + 8}" font-size="12" font-weight="600" '
            f'fill="{t["text"]}" text-anchor="end">{escape(str(r["param"]))}</text>'
        )
        for idx, (key, color) in enumerate(
            (("keygen_us", t["c0"]), ("encaps_us", t["c2"]), ("decaps_us", t["c1"]))
        ):
            val = float(r[key])
            ry = y + idx * row_h
            bw = max(val * sx, 2.0)
            out.append(
                f'<rect x="{left}" y="{ry}" width="{bw:.1f}" height="{bar_h}" rx="2" fill="{color}">'
                f"<title>{escape(str(r['param']))} {key}: {val:.1f} us</title></rect>"
            )
            out.append(
                f'<text x="{left + bw + 6:.1f}" y="{ry + 10}" font-size="10" '
                f'fill="{t["text"]}">{val:.1f} µs</text>'
            )
        y += group_h + gap
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main() -> int:
    DOCS.mkdir(parents=True, exist_ok=True)
    jobs = (
        ("asm-audit", RESULTS / "asm-audit.json", asm_audit_svg),
        ("dudect", RESULTS / "dudect.json", dudect_svg),
        ("mlkem-perf", RESULTS / "perf.json", perf_svg),
    )
    for stem, src, fn in jobs:
        if not src.exists():
            print(f"SKIP {stem} ({src} missing)")
            continue
        data = json.loads(src.read_text(encoding="utf-8"))
        for theme in THEMES:
            path = DOCS / f"{stem}-{theme}.svg"
            path.write_text(fn(data, theme), encoding="utf-8")
            print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
