#!/usr/bin/env python3
"""Select, register and recheck the function of scope.tsv (part list rust-core-p06) that probe/ reproduces:
drop_in_place::<alloy_consensus::Signed<EthereumTypedTransaction<TxEip4844>>> (vendored alloy-consensus 2.1.1),
built by build.sh (signed_tx_probe crate with 16 codegen units, bytes 1.11.1).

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
    """Compiler drop glue of a published-crate type (alloy-consensus): foundation component, vendored-crates
    dependency, as for the Alloy windows of RE-002-node115-deps-wave-alloy-serde."""
    if symbol.startswith("core::ptr::drop_in_place<alloy_consensus::signed::Signed<") and "EthereumTypedTransaction<alloy_consensus::transaction::eip4844::TxEip4844>>>" in symbol:
        return "foundation", "vendored-crates"
    return None, None


def register():
    """Register as the shared code does; the label names the vendored type."""
    plain_register()
    plan = json.loads((HERE / "plan.json").read_text())
    path = base.ROOT / plan["shard"]
    shard = json.loads(path.read_text())
    for w in shard["windows"]:
        w["label"] = ("alloy-consensus 2.1.1 (vendored) drop_in_place::<Signed<EthereumTypedTransaction<TxEip4844>>>:"
                      " arms Legacy/2930/1559/4844/7702, then the OnceLock<B256> hash Drop (0x%x)" % w["start"])
    path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")


base.occupied = occupied
base.attribution = attribution

if __name__ == "__main__":
    p = argparse.ArgumentParser(allow_abbrev=False)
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
