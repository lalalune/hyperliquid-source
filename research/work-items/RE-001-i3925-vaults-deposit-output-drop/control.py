#!/usr/bin/env python3
"""Negative controls for RE-001-i3925-vaults-deposit-output-drop.

Copies harness/ to a temporary directory, swaps the DepositOutput variant 15 field list (or the whole enum for
the batch-2 placeholder), rebuilds, and reports the DepositOutput drop glue size and whether it is
relocation-qualified at 0x44e1250. Expected: the packet layout matches; declaring the Option<u64> last also matches
(rustc reorders fields, so declaration order is not determined); every other field list and the batch-2
placeholder do not.
"""
import importlib.util
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3925_dout_verify", HERE / "verify.py")
M = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M)
V = M.V
PACKET_V15 = "V15(Option<u64>, String, String),"
VARIANTS = [
    ("packet: V15(Option<u64>, String, String)", PACKET_V15),
    ("V15(u64, u64, String, String)", "V15(u64, u64, String, String),"),
    ("V15(String, String, Option<u64>) (declaration order only)", "V15(String, String, Option<u64>),"),
    ("V15([u64; 2], String, String)", "V15([u64; 2], String, String),"),
    ("V15(Option<u32>, String, String)", "V15(Option<u32>, String, String),"),
    ("batch-2 placeholder enum", None),
]


def run(label, v15, data):
    with tempfile.TemporaryDirectory(prefix="i3925-doutc-") as tmp:
        shutil.copytree(HERE / "harness", Path(tmp) / "harness", ignore=shutil.ignore_patterns("target"))
        vault = Path(tmp) / "harness/base/src/vault.rs"
        if v15 is None:
            sib = M.ROOT / "research/work-items/RE-001-i3925-vaults-vault-drop-glue/harness/base/src/vault.rs"
            vault.write_text(sib.read_text())
        else:
            text = vault.read_text()
            if not (text.count(PACKET_V15) == 1):
                raise AssertionError()
            vault.write_text(text.replace(PACKET_V15, v15))
        M.HERE = Path(tmp)
        try:
            funcs, table = M.build()
        finally:
            M.HERE = HERE
    rows = [(s, b, r) for s, (b, r) in funcs.items() if M.DROP_SYM in s]
    if not rows:
        print(label, "-> no out-of-line DepositOutput drop glue")
        return False
    out = []
    for s, b, r in rows:
        ok = False
        if len(b) == M.SIZE:
            plain = [dict((k, x[k]) for k in ("offset", "kind", "width", "addend")) for x in r]
            ok = V.bp.compare(b, V.va_bytes(data, M.START, M.SIZE), plain)["relocation_qualified"]
        out.append((len(b), ok))
    print(label, "-> DepositOutput drop glue (size B, relocation_qualified at 0x44e1250):", out)
    return any(ok for n, ok in out)


def main():
    data = V.load_target()
    results = [run(label, v15, data) for label, v15 in VARIANTS]
    if not (results == [True, False, True, False, False, False]):
        raise AssertionError(results)
    print("CONTROLS PASS: only a wide-niche 16-byte field beside the two Strings matches (any declaration order)")


if __name__ == "__main__":
    main()
