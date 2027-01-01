#!/usr/bin/env python3
"""Select, register and recheck the #115 functions of scope.tsv that the FirewallIps probe build reproduces.

census.py --write DIRS               compare post-ThinLTO objects (comma-separated) with uncovered functions of scope.tsv
census.py --register                 write the byte-window shard and pin the evidence digests
census.py --verify [--rebuild DIRS]  recheck the packet, optionally against fresh objects
The ELF, object and operand checks are those of the trading-state JSON packet.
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


plain_attribution = base.attribution


def attribution(symbol, plan, text):
    """`impl DeserializeSeed for PhantomData` is serde_core code although its symbol starts with `core::`."""
    if symbol.startswith("<core::marker::PhantomData<T> as serde_core::"):
        return "foundation", "vendored-crates"
    return plain_attribution(symbol, plan, text)


def objects(objdir, crate):
    """The probe is a bin crate: its post-ThinLTO objects are <crate>-<hash>.<crate>.<hash>-cgu.NN.rcgu.o."""
    out = []
    for d in str(objdir).split(","):
        out.extend(p for p in sorted(base.glob.glob(f"{d}/{crate}-*.{crate}.*-cgu.*.rcgu.o")) if "no-opt" not in p)
    return [Path(p) for p in out]


base.objects = objects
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
        base.register()
    if a.verify:
        d = base.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
