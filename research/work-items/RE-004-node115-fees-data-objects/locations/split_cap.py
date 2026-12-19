"""Split src/node115-fees/src/open_order_cap.rs into the workspace files that its node #115 Locations name (issue 3913).

The add calls move, unchanged, into inline(always) wrappers placed at l1/src/raw_vlm.rs:17:21, l1/src/scaled_vlm.rs:16:21
and l1/src/qtys/impl_ntl.rs:682:1. Usage: split_cap.py <output tree>. Nothing else in the source changes.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
SOURCE = ROOT / "src/node115-fees/src/open_order_cap.rs"
H = chr(35)
MODULES = [("l1/src/raw_vlm.rs", 17, 21, "raw_add"), ("l1/src/scaled_vlm.rs", 16, 21, "scaled_add"),
           ("l1/src/qtys/impl_ntl.rs", 682, 1, "add_notional")]


def module(path, line, col, name):
    lines = ["// SPDX-License-Identifier: MIT",
             "//! Node 115 Location %s:%d:%d (issue 3913); the padding keeps the add call there." % (path, line, col)]
    while len(lines) < line - 3:
        lines.append("")
    call = "super::add(a, b)"
    lines += [H + "[inline(always)]", "pub(crate) fn %s(a: u64, b: u64) -> u64 {" % name, " " * (col - 1) + call, "}"]
    assert lines[line - 1].index(call) + 1 == col
    return "\n".join(lines) + "\n"


def split(out):
    s = SOURCE.read_text()
    edits = [
        ("// Both perp additions use the same impl_ntl.rs diagnostic location.\n" + H + "[inline(always)]\n"
         "fn add_notional(a: u64, b: u64) -> u64 {\n    add(a, b)\n}\n",
         H + "[path = \"qtys/impl_ntl.rs\"]\nmod impl_ntl;\nuse impl_ntl::add_notional;\nmod raw_vlm;\nmod scaled_vlm;\n"),
        ("    (add(scaled, a), add(raw, b))\n", "    (scaled_vlm::scaled_add(scaled, a), raw_vlm::raw_add(raw, b))\n"),
        ("    let total = add(scaled, sub);\n", "    let total = scaled_vlm::scaled_add(scaled, sub);\n"),
    ]
    for old, new in edits:
        assert s.count(old) == 1, old
        s = s.replace(old, new)
    out = Path(out)
    (out / "l1/src/qtys").mkdir(parents=True, exist_ok=True)
    (out / "l1/src/open_order_cap.rs").write_text(s)
    for path, line, col, name in MODULES:
        (out / path).write_text(module(path, line, col, name))


if __name__ == "__main__":
    split(sys.argv[1])
