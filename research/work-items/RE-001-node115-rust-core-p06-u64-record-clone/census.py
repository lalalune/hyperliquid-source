#!/usr/bin/env python3
"""Select, register and recheck the function of scope.tsv (part list rust-core-p06) that probe/ reproduces:
the derived Clone of the book UntriggeredOrder model (probe/rec/src/lib.rs), built by build.sh (rec crate with 16
codegen units).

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
    """Derived Clone of the book's own order type: orderbook component, first-party code (the callers are the book user
    state clones, e.g. node115-orderbook-row-clone-39161e0)."""
    _p = "<rec::UntriggeredOrder as core::clone::Clone>::clone"
    if symbol == _p or (symbol.startswith(_p) and not (symbol[len(_p)].isalnum() or symbol[len(_p)] == "_")):
        return "orderbook", None
    if symbol.startswith("core::ops::function::impls::<impl core::ops::function::FnMut<A> for &mut F>::call_mut"):
        return "orderbook", None    # the filter_map closure of rec::project (only scope.tsv extents are compared)
    return None, None


def register():
    """Register as the shared code does; the label says which field types are inferred."""
    plain_register()
    plan = json.loads((HERE / "plan.json").read_text())
    path = base.ROOT / plan["shard"]
    shard = json.loads(path.read_text())
    for w in shard["windows"]:
        if w["start"] in (0x38de120, 0x5944c30):
            w["label"] = ("book trigger-order filter_map closure |(oid, o)| Trigger(t) => Some((oid, t.clone())), called by the"
                          " L1Map row208 collect (RE-002-node115-l1map-row208-collect); TriggerOrder model with some scalar types"
                          " inferred from layout, see README (0x%x)" % w["start"])
            continue
        w["label"] = ("<UntriggeredOrder as Clone>::clone, derived Clone of the book trigger / trailing-stop order"
                      " (BookUserState.u value; names from the state-JSON harness, some scalar types inferred from layout,"
                      " see README) (0x%x)" % w["start"])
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
