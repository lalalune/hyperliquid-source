#!/usr/bin/env python3
"""Select, register and recheck the #115 functions of scope.tsv that this packet's workspace reproduces: node115-base
read_from_file instantiated for LtHashes (see build.sh and README.md).

census.py --write DIRS               compare post-ThinLTO objects (comma-separated) with uncovered functions of scope.tsv
census.py --register                 write the byte-window shard and pin the evidence digests
census.py --verify [--rebuild DIRS]  recheck the packet, optionally against fresh objects
The ELF, object and operand checks are those of the trading-state JSON packet.
"""
import argparse
import hashlib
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


def attribution(symbol, plan, text):
    """The only caller of the LtHashes instance is the EVM state loader 0x38c2690 (l1/src/evm/evm_db.rs, owner evm)."""
    if symbol.startswith("model::read_from_file::") and "LtHashes" in symbol:
        return "evm", None
    return None, None


plain_register = base.register


def register():
    """Register as the shared code does, with a label that names the instance and its caller."""
    plain_register()
    plan = json.loads((HERE / "plan.json").read_text())
    path = base.ROOT / plan["shard"]
    shard = json.loads(path.read_text())
    for w in shard["windows"]:
        w["label"] = (f"node115-base read_from_file::<LtHashes> (expand, is_file, .rmp/JSON dispatch) instance called only from the "
                      f"EVM state loader 0x38c2690 (0x{w['start']:x}) [LtHashes is a layout stand-in: three (u64, u64, [u8; 2048]) rows]")
        w["source_kind"] = "first-party clean-room rebuild"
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
