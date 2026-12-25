#!/usr/bin/env python3
"""Select, register and recheck the #115 functions that the EVM checkpoint harness with transaction-vector roots reproduces.

census.py --write DIR              compare the post-ThinLTO objects in DIR with every function no other packet registers
census.py --register               write the byte-window shard and pin the evidence digests
census.py --verify [--rebuild DIR] recheck the packet, optionally against fresh objects
The ELF, object, operand and attribution checks are those of the trading-state JSON packet.
"""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py"
spec = importlib.util.spec_from_file_location("json_census", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = HERE


def occupied():
    """Skip everything another packet already registered, and the matches another worker is registering."""
    plan = json.loads((HERE / "plan.json").read_text())
    own, others = plan["prefix"], {int(a, 16) for a in plan["left_to_others"]}
    reg = base.byte_progress.load_registry(base.ROOT)
    taken = sorted((w["start"], w["end"]) for w in reg["windows"] if w["target"] == "node115" and not w["id"].startswith(own))
    starts = [a for a, _ in taken]

    def hit(a, e):
        if a in others:
            return True
        i = base.bisect.bisect_left(starts, e)
        return any(y > a for _, y in taken[max(0, i - 3):i])
    return hit


shared_attribution = base.attribution


def attribution(symbol, *rest, **kw):
    """The shared rule credits these to `alloc` because the type name starts with `Vec`; the code is serde_core's vector visitor."""
    if "deserialize::VecVisitor<" in symbol and " as serde_core::de::Visitor>::visit_seq" in symbol:
        return "foundation", "vendored-crates"
    return shared_attribution(symbol, *rest, **kw)


base.occupied = occupied
base.attribution = attribution
if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="DIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="DIR")
    a = p.parse_args()
    if a.write:
        base.write(a.write)
    if a.register:
        base.register()
    if a.verify:
        d = base.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
