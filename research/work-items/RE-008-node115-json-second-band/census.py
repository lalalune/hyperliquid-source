#!/usr/bin/env python3
"""Compare the staged alt-state JSON builds with every open #115 function, register and recheck the equal ones.

census.py --write DIR[,DIR]          compare post-ThinLTO objects with functions no other packet registered
census.py --register                 write the byte-window shard and pin the evidence digests
census.py --verify [--rebuild DIRS]  recheck the packet, optionally against fresh objects
The ELF, object and operand checks are those of the trading-state JSON packet. Components come from the function-owner
table, dependencies from the crate that defines the compiled function.
"""
import argparse
import csv
import glob
import gzip
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py"


def load(here, base=BASE):
    spec = importlib.util.spec_from_file_location("json_census", base)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.HERE = here
    plan = json.loads((here / "plan.json").read_text(encoding="utf-8"))
    skip = {int(a, 16) for a in plan.get("skip", ())}

    def objects(objdir, crate):
        return [Path(p) for d in str(objdir).split(",") for p in sorted(glob.glob(f"{d}/*.rcgu.o.rcgu.o"))]

    def occupied():
        reg = m.byte_progress.load_registry(m.ROOT)
        taken = sorted((w["start"], w["end"]) for w in reg["windows"]
                       if w["target"] == "node115" and not w["id"].startswith(plan["prefix"]))
        starts = [a for a, _ in taken]

        def hit(a, e):
            i = m.bisect.bisect_left(starts, e)
            return a in skip or any(y > a for _, y in taken[max(0, i - 3):i])
        return hit

    def attribution(symbol, plan, text):
        head = symbol.lstrip("<&").removeprefix("mut ").lstrip("<&")
        if head.startswith("alloc::vec::Vec<_> as serde_core::de::Deserialize>::"):
            return "foundation", "vendored-crates"
        for prefix, dep in (("core::", "rust-core"), ("alloc::", "rust-alloc"), ("std::", "rust-std")):
            if head.startswith(prefix):
                return "foundation", dep
        if head.startswith(("serde_json::", "rmp_serde::", "serde_core::", "serde::", "indexmap::", "hashbrown::")):
            return "foundation", "vendored-crates"
        return "foundation", None

    m.objects, m.occupied, m.attribution = objects, occupied, attribution
    plain = m.write

    def write(dirs):
        """Compare, then take the component of each function from the owner table where that names one."""
        plain(dirs)
        path = here / "census.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        owners = {}
        table = m.ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
        with gzip.open(table, "rt") as f:
            for r in csv.DictReader(f, delimiter="\t"):
                owners[int(r["start_va"], 16)] = r["owner"]
        for w in doc["windows"]:
            kind, _, name = owners.get(w["start"], "").partition(":")
            if kind == "component" and w["dependency"] in (None, "vendored-crates"):
                w["component"] = name
            print(hex(w["start"]), w["end"] - w["start"], w["component"], w["dependency"], w["symbol"][:150])
        path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
    m.write = write
    return m


def main(here, base=BASE):
    m = load(here, base)
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="DIRS")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="DIRS")
    a = p.parse_args()
    if a.write:
        m.write(a.write)
    if a.register:
        m.register()
    if a.verify:
        d = m.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")


if __name__ == "__main__":
    main(HERE)
