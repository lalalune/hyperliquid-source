#!/usr/bin/env python3
"""Negative control for RE-001-i3925-vaults-vault-drop-glue: build harness/ without l1/src/consume.rs.

Without a second user of the B-tree IntoIter::dying_next instances, LLVM inlines dying_next into
BTreeMap::drop, which then stays out of line, and drop_in_place::<Vault> is not the 367-byte target shape.
Prints the drop glue size of the control build and fails if it is 367 bytes.
"""
import importlib.util
import shutil
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("i3925_vault_drop_glue_verify", HERE / "verify.py")
D = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D)


def main():
    with tempfile.TemporaryDirectory(prefix="i3925-vdrop-ctl-") as tmp:
        work = Path(tmp) / "pkt"
        shutil.copytree(HERE / "harness", work / "harness")
        lib = work / "harness/l1/src/lib.rs"
        text = lib.read_text()
        text = text.replace("pub mod consume;\n", "").replace("    consume::anchor();\n", "")
        if not ("consume" not in text):
            raise AssertionError()
        lib.write_text(text)
        (work / "harness/l1/src/consume.rs").unlink()
        D.HERE = work
        funcs = D.build_functions()
    sizes = sorted(len(b) for s, (b, r) in funcs.items() if D.DROP_SYM in s)
    print("control build (no consume.rs): drop_in_place::<Vault> sizes", sizes)
    if not (sizes and D.SIZE not in sizes):
        raise AssertionError(sizes)
    print("CONTROL OK: target shape needs the second dying_next user")


if __name__ == "__main__":
    main()
