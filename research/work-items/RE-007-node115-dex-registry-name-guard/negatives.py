#!/usr/bin/env python3
"""Negative controls: rebuild main.rs with alternative spellings of the name-length guard.

Only the guard line differs; everything else (ext.rs, flags, comparison) is the same as rebuild.py.
Prints one line per variant with length, relocation-qualified verdict and raw-equal byte count.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET_DIR))
import rebuild as rb  # noqa: E402

GUARD = "if name.len().min(101) == 101 {"
VARIANTS = [
    ("min101_eq_101 (committed)", GUARD),
    ("len_ge_101", "if name.len() >= 101 {"),
    ("len_gt_100", "if name.len() > 100 {"),
    ("not_len_le_100", "if !(name.len() <= 100) {"),
    ("not_len_lt_101", "if !(name.len() < 101) {"),
]


def main() -> int:
    spec = rb.WINDOW_SPECS[0]
    s, e = spec["start"], spec["end"]
    bin_data = rb.BINARY_PATH.read_bytes()
    text_va, text_off = rb.read_target_text_info(bin_data)
    tgt = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
    main_src = (PACKET_DIR / "main.rs").read_text(encoding="utf-8")
    assert main_src.count(GUARD) == 1
    flags = ["-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "relocation-model=pie", "-C", "codegen-units=1"]
    qualified = []
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        ext_lib = tdir / "libext.rlib"
        subprocess.check_call(["rustc", "+1.95.0", "--edition=2021", "--crate-name", "ext", "--crate-type=rlib", *flags,
                               "-o", str(ext_lib), str(PACKET_DIR / "ext.rs")])
        for name, guard in VARIANTS:
            src = tdir / "main.rs"
            src.write_text(main_src.replace(GUARD, guard), encoding="utf-8")
            obj = tdir / "main.o"
            subprocess.check_call(["rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", *flags,
                                   "--extern", f"ext={ext_lib}", "--emit=obj", "-o", str(obj), str(src)])
            funcs = rb.extract_compiled_functions(obj.read_bytes())
            cands = [k for k in funcs if spec["symbol_substr"] in k]
            assert len(cands) == 1, cands
            body, rels = funcs[cands[0]]
            raw_eq = sum(a == b for a, b in zip(body, tgt))
            ok = len(body) == len(tgt) and rb.bp.compare(body, tgt, rels)["relocation_qualified"]
            if ok:
                qualified.append(name)
            print(f"{name}: len={len(body)} target={len(tgt)} positional_equal_bytes={raw_eq} "
                  f"{'relocation-qualified' if ok else 'DIFF'}")
    print(f"qualified variants: {qualified}")
    return 0 if qualified == [VARIANTS[0][0]] else 1


if __name__ == "__main__":
    raise SystemExit(main())
