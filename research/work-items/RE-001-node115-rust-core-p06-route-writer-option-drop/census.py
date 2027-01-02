#!/usr/bin/env python3
"""Select, register and recheck the function of scope.tsv (part list rust-core-p06) that probe/ reproduces:
drop_in_place of the route writer slot (stand-in enum Slot { Open(base::records::Writer), Off, Pending }),
built by build.sh (evm crate with 16 codegen units).

census.py --write OUT/release/deps                         compare post-ThinLTO objects with uncovered functions of scope.tsv
census.py --register                                      write the byte-window shard and pin the evidence digests
census.py --verify [--rebuild DIRS]                       recheck the packet, optionally against fresh objects
The ELF, object, operand and attribution checks are those of RE-010-alt-trading-state-json-decoders/census.py.
"""
import argparse
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py"
spec = importlib.util.spec_from_file_location("json_census", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = HERE


def occupied():
    """Skip everything outside scope.tsv and everything another packet already registered."""
    plan = json.loads((HERE / "plan.json").read_text())
    scope = set(int(x.split("\t")[0], 16) for x in (HERE / "scope.tsv").read_text().splitlines()[1:])
    reg = base.byte_progress.load_registry(base.ROOT)
    taken = sorted((w["start"], w["end"]) for w in reg["windows"] if w["target"] == "node115" and not w["id"].startswith(plan["prefix"]))
    starts = [a for a, _ in taken]

    def hit(a, e):
        i = base.bisect.bisect_left(starts, e)
        return a not in scope or any(y > a for _, y in taken[max(0, i - 3):i])
    return hit


plain_register = base.register


def attribution(symbol, plan, text):
    """Compiler drop glue of the storage route writer slot: storage component, rust-core dependency, as for
    the sibling route releases 0x3cef1c0 and 0x3d0ef60 (RE-009-i3910-storage-relocations-wave4)."""
    _p = "core::ptr::drop_in_place<evm::routes::Slot>"
    if symbol == _p or (symbol.startswith(_p) and not (symbol[len(_p)].isalnum() or symbol[len(_p)] == "_")):
        return "storage", "rust-core"
    return None, None


def register():
    """Register as the shared code does; the label says the slot type is a stand-in."""
    plain_register()
    plan = json.loads((HERE / "plan.json").read_text())
    path = base.ROOT / plan["shard"]
    shard = json.loads(path.read_text())
    for w in shard["windows"]:
        w["label"] = ("core (rustc 1.95.0) drop_in_place of the EVM route writer slot holding the rolling record writer"
                      " (stand-in enum: Open(Writer) plus two empty forms; Writer from RE-012-node115-node-runtime-rejection-task)"
                      " (0x%x)" % w["start"])
    path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")


base.occupied = occupied
base.attribution = attribution

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="DIRS")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="DIRS")
    a = p.parse_args()
    if a.write:
        base.write(a.write)
    if a.register:
        register()
    if a.verify:
        d = base.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
