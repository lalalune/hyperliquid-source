#!/usr/bin/env python3
"""Select, register and recheck the #115 functions of scope.tsv reproduced by build.sh.

census.py --write OBJDIR              compare post-ThinLTO objects with the uncovered functions of scope.tsv
census.py --register                  write the byte-window shard and pin the evidence digests
census.py --verify [--rebuild OBJDIR] recheck the packet, optionally against fresh objects
The ELF, object and operand checks are those of the trading-state JSON packet.
"""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("json_census", HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = HERE
plain = base.attribution


def occupied():
    """Skip everything outside scope.tsv and everything another packet already registered."""
    plan = json.loads((HERE / "plan.json").read_text())
    scope = {int(x.split("\t")[0], 16) for x in (HERE / "scope.tsv").read_text().splitlines()[1:]}
    taken = [(w["start"], w["end"]) for w in base.byte_progress.load_registry(base.ROOT)["windows"]
             if w["target"] == "node115" and not w["id"].startswith(plan["prefix"])]
    return lambda a, e: a not in scope or any(s < e and a < f for s, f in taken)


def attribution(symbol, plan, text):
    """impl blocks whose symbol starts with a core or alloc type, but whose code is serde_core's."""
    if symbol.startswith(("<core::marker::PhantomData<T> as serde_core::", "<<alloc::vec::Vec<_> as serde_core::")):
        return "foundation", "vendored-crates"
    if symbol.startswith("<alloc::collections::btree"):
        return "foundation", "rust-alloc"
    return plain(symbol, plan, text)


base.occupied = occupied
base.attribution = attribution
if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    a = p.parse_args()
    if a.write:
        base.write(a.write)
    if a.register:
        base.register()
    if a.verify:
        d = base.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
