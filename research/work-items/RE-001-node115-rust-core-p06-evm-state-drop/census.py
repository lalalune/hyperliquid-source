#!/usr/bin/env python3
"""Select, register and recheck the function of scope.tsv (part list rust-core-p06) that harness/ reproduces:
drop_in_place::<Engine> of the 9,944-byte EVM root (layout stand-ins after RE-001-node115-record-drops/engine.rs; the three
table drops, the block body and context releases and the hub Arc slow path stay out of line), built by build.sh with 16 codegen units.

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
    plan = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
    scope = set(int(x.split("\t")[0], 16) for x in (HERE / "scope.tsv").read_text(encoding="utf-8").splitlines()[1:])
    reg = base.byte_progress.load_registry(base.ROOT)
    taken = sorted((w["start"], w["end"]) for w in reg["windows"] if w["target"] == "node115" and not w["id"].startswith(plan["prefix"]))
    starts = [a for a, _ in taken]

    def hit(a, e):
        i = base.bisect.bisect_left(starts, e)
        return a not in scope or any(y > a for _, y in taken[max(0, i - 3):i])
    return hit


plain_register = base.register


def register():
    """Register as the shared code does; the labels say the types are layout stand-ins."""
    plain_register()
    plan = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))
    path = base.ROOT / plan["shard"]
    shard = json.loads(path.read_text(encoding="utf-8"))
    for w in shard["windows"]:
        w["label"] = ("core (rustc 1.95.0) " + re.sub(r"::h[0-9a-f]{16}", "", w["label"]).replace("esprobe::", "")
                      + " [layout stand-in types after RE-001-node115-record-drops engine.rs: 9,944-byte EVM root with three 0x908-byte tables, hub Arc, history, block, two contexts, token vectors, transfer queue and disabled set]")
    path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")


base.occupied = occupied


def objects(objdir, crate):
    """The bin crate keeps its own post-ThinLTO units as esprobe-<hash>.<unit>.rcgu.o (no second .rcgu.o suffix)."""
    out = []
    for d in str(objdir).split(","):
        out.extend(sorted(base.glob.glob(f"{d}/{crate}-*.rcgu.o")))
    return [Path(p) for p in out]


base.objects = objects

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
