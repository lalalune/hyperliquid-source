#!/usr/bin/env python3
"""Rebuild three rejected variants of the packet crate and print the add_samples size.

Each variant copies src/node115-risk-average-samples to a temporary directory, applies one
text edit to l1/src/lib.rs, builds with verify.py flags and reports the built function size
against the 360-byte target FDE. No credit is taken from these builds.
"""
import shutil
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402

CRATE = ROOT / "src" / "node115-risk-average-samples"
VARIANTS = [
    ("pub stand-ins (exported, GOT calls)", [
        ("    fn update(", "    pub fn update("),
        ("    fn entry(", "    pub fn entry("),
        ("    fn or_default(", "    pub fn or_default("),
    ]),
    ("update takes now: &Time", [
        ("fn update(&mut self, now: Time,", "fn update(&mut self, now: &Time,"),
        (".update(*now, px", ".update(now, px"),
    ]),
    ("or_default without escaping its Entry", [
        ("        black_box(&self);\n", ""),
    ]),
]


def main():
    print("target 0x447f950 FDE bytes:", verify.Target().fde_extent(0x447f950))
    for name, edits in VARIANTS:
        with tempfile.TemporaryDirectory(prefix="node115-risk-avs-var-") as temp:
            crate = Path(temp) / "node115-risk-average-samples"
            shutil.copytree(CRATE, crate, ignore=shutil.ignore_patterns("target"))
            text = (crate / "Cargo.toml").read_text().replace("../", str(CRATE.parent) + "/")
            (crate / "Cargo.toml").write_text(text)
            lib = crate / "l1" / "src" / "lib.rs"
            src = lib.read_text()
            for old, new in edits:
                if old == new:
                    continue
                if old not in src:
                    raise SystemExit(name + ": edit anchor missing: " + old)
                src = src.replace(old, new)
            lib.write_text(src)
            funcs = verify.build(crate)
            body, _ = verify.pick(funcs, {"symbol": ["9hl_avs_l1", "11add_samples"]})
            print(f"{name}: built {len(body)} B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
