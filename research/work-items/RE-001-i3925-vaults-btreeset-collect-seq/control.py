#!/usr/bin/env python3
"""Negative control for RE-001-i3925-vaults-btreeset-collect-seq.

Copies harness/ to a temporary directory, blanks the single line that calls ser_unknown() (line count unchanged, so
the function is dead and UnknownLengthCompound::from<Vec<u8>, StructMapConfig> has one CGU user only), rebuilds with
the same toolchain and reports the 701-B collect_seq against 0x2236530. Expected: relocation-unqualified, with the
depth/config loads above the malloc call (LLVM ArgumentPromotion of the internal from).
"""
import shutil
import tempfile
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3925_btreeset_verify", HERE / "verify.py")
M = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M)
V = M.V
CALL = '    println!("{}", ser_unknown().len());'


def main():
    data = V.load_target()
    target = V.va_bytes(data, 0x2236530, M.SIZE)
    with tempfile.TemporaryDirectory(prefix="i3925-btreeset-control-") as tmp:
        shutil.copytree(HERE / "harness", Path(tmp) / "harness")
        main_rs = Path(tmp) / "harness/src/main.rs"
        lines = main_rs.read_text().split(chr(10))
        if not (lines.count(CALL) == 1):
            raise AssertionError()
        lines[lines.index(CALL)] = ""
        main_rs.write_text(chr(10).join(lines))
        V.HERE = Path(tmp)
        V.BIN_NAME = M.BIN_NAME
        V.SYMBOL_PART = M.SYMBOL_PART
        V.EXPECTED = {M.SIZE}
        funcs = V.rebuild()
    print("control build: 701-B collect_seq instances:", len(funcs))
    best = None
    for sym, body, relocs in funcs:
        plain = [{k: r[k] for k in ("offset", "kind", "width", "addend")} for r in relocs]
        res = V.bp.compare(body, target, plain)
        n = len(res["non_relocation_difference_offsets"])
        print(" ", sym[-40:], "relocation_qualified", res["relocation_qualified"], "non-relocation differing bytes", n)
        best = n if best is None else min(best, n)
    if not (best and best > 0):
        raise AssertionError("control unexpectedly matches")
    print("CONTROL: without the second from user no 701-B instance matches 0x2236530 (min", best, "differing bytes)")


if __name__ == "__main__":
    main()
