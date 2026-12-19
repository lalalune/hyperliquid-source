"""Split research/work-items/RE-004-node115-user-slice-volume into the files its node #115 Locations name (issue 3913).

Same moves as split_cap.py for the perp, spot and scaled additions. The addition in accumulate() goes through
total::notional_total, a plain function in its own module (codegen unit) that calls add_notional: #115 holds two equal
copies of the impl_ntl.rs:682:1 Location (0x6493948, 0x64aa3c8), and with one shared copy LLVM merges the two overflow
reports (variant merged, 1,151 B instead of 1,188 B). That module is a build device, not a claim about the node source.
Usage: split_slice.py <output package> [merged|original]
"""
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PACKET = ROOT / "research/work-items/RE-004-node115-user-slice-volume"
H = chr(35)
sys.path.insert(0, str(HERE))
from split_cap import MODULES, module  # noqa: E402

TOTAL = ("// SPDX-License-Identifier: MIT\n//! Second codegen unit for the accumulate addition (build device).\n"
         "pub(crate) fn notional_total(a: u64, b: u64) -> u64 {\n    super::add_notional(a, b)\n}\n")


def split(out, variant="split"):
    out = Path(out)
    (out / "src/qtys").mkdir(parents=True, exist_ok=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(PACKET / name, out / name)
    s = (PACKET / "src/lib.rs").read_text()
    if variant != "original":
        edits = [
            ("use indexmap::IndexMap;", "use indexmap::IndexMap;\nmod raw_vlm;\nmod scaled_vlm;\nmod total;"),
            ("// Both perp additions use the same impl_ntl.rs diagnostic location.\n" + H + "[inline(always)]\n"
             "fn add_notional(a: u64, b: u64) -> u64 {\n    add(a, b)\n}\n",
             H + "[path = \"qtys/impl_ntl.rs\"]\nmod impl_ntl;\nuse impl_ntl::add_notional;\n"),
            ("    (add(scaled, a), add(raw, b))\n", "    (scaled_vlm::scaled_add(scaled, a), raw_vlm::raw_add(raw, b))\n"),
            ("    add(seed, scaled)\n",
             "    add_notional(seed, scaled)\n" if variant == "merged" else "    total::notional_total(seed, scaled)\n"),
        ]
        for old, new in edits:
            assert s.count(old) == 1, old
            s = s.replace(old, new)
        for path, line, col, name in MODULES:
            (out / path.replace("l1/", "", 1)).write_text(module(path, line, col, name))
        (out / "src/total.rs").write_text(TOTAL)
    (out / "src/lib.rs").write_text(s)


if __name__ == "__main__":
    split(sys.argv[1], *sys.argv[2:])
