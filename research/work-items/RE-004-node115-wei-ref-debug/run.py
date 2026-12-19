#!/usr/bin/env python3
"""Build, select, register and recheck the Wei reference Debug formatter of node #115.

run.py --build OUT                     compile harness/wei.rs into OUT
run.py --write DIR                     select uncovered windows from the object of that build
run.py --register                      add the saved windows to the registry
run.py --verify [--rebuild DIR]        recheck the saved packet, optionally against fresh objects
"""
import argparse
import glob
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / "RE-008-alt-state-decoders/census.py"
spec = importlib.util.spec_from_file_location("wei_ref_debug_census", TOOL)
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
PLAN = json.loads((HERE / "plan.json").read_text())


def objects(objdir, crate):
    """The one object of the single-unit, non-LTO rustc compile of harness/wei.rs."""
    return [Path(objdir) / (crate + ".o")]


census.objects = objects

def attribution(symbol, plan, text):
    """Only the formatter of the record type itself is credited; its operands load the name text (Wei)."""
    if re.search(plan["stand_ins"], symbol):
        return None, None
    for item in plan["records"]:
        if symbol == "wei_ref_debug" and any(
                n.encode() in x for n in item["names"] for x in text):
            return item["component"], None
    return None, None


census.attribution = attribution


def build(out):
    """rustc 1.95.0, opt-level 3, one unit, no LTO, as RE-001-i11355-w15n1-wei-format compiles its sibling."""
    crate = PLAN["crate"]
    Path(out).mkdir(parents=True, exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "--crate-name", crate, "-C", "opt-level=3", "-C", "panic=unwind",
                    "--crate-type=lib", "--emit=obj", str(HERE / "harness/wei.rs"), "-o", str(Path(out) / (crate + ".o"))],
                   check=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--build")
    p.add_argument("--write")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild")
    a = p.parse_args()
    if a.build:
        build(a.build)
    if a.write:
        census.write(a.write)
    if a.register:
        census.register()
    if a.verify:
        d = census.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
