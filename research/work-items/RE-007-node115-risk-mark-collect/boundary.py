#!/usr/bin/env python3
"""Profile experiment behind this packet's build settings (negative results included).
Rebuilds the packet crate with lto in (false, thin) and codegen-units in (16, 256), using
cargo's CARGO_PROFILE_RELEASE_* overrides, and prints for each build whether
Folder::consume_iter and Producer::fold_with exist as separate functions and their sizes.
Only builds first-party Rust; it never runs the captured node.
"""
import json
import os
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(PACKET))
import verify  # noqa: E402


def main():
    crate = ROOT / json.loads((PACKET / "packet.json").read_text())["crate"]
    for lto in ("false", "thin"):
        for cgu in ("16", "256"):
            os.environ["CARGO_PROFILE_RELEASE_LTO"] = lto
            os.environ["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = cgu
            funcs = verify.build(crate)
            helper = [k for k in funcs if "6helper" in k and "17FilterMapConsumer" in k and "join_context" not in k]
            body, rels = funcs[helper[0]]
            called = sorted({lab for r in rels for lab, part in (("consume_iter", "12consume_iter"),
                                                                 ("fold_with", "9fold_with"))
                             if part in r["symbol"] and "15FilterMapFolder" in r["symbol"]})
            sizes = [len(b) for k, (b, _r) in funcs.items()
                     if "12consume_iter" in k and "15FilterMapFolder" in k]
            print(f"lto={lto} codegen-units={cgu}: helper {len(body)} B calls {called or 'neither (both inlined)'}; "
                  f"consume_iter body {str(sizes[0]) + ' B' if sizes else 'absent'} "
                  "(target: helper 808 B calls consume_iter 647 B, fold_with inlined)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
