#!/usr/bin/env python3
"""Build, select, register and recheck the IpOverrides MessagePack byte-sequence decoder of node #115.

run.py --build OUT                     build harness/ into OUT
run.py --write DIR                     select uncovered windows from the post-ThinLTO objects of that build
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
spec = importlib.util.spec_from_file_location("ip_overrides_census", TOOL)
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
PLAN = json.loads((HERE / "plan.json").read_text())


def objects(objdir, crate):
    """The post-ThinLTO objects of the bin crate itself."""
    return [Path(p) for p in sorted(glob.glob(f"{objdir}/{crate}-*.{crate}.*-cgu.*.rcgu.o"))]


census.objects = objects

VISIT_SEQ = (r" as serde_core::de::Deserialize>::deserialize::__Visitor as serde_core::de::Visitor>"
             r"::visit_seq::<serde_core::de::value::SeqDeserializer<")


def attribution(symbol, plan, text):
    """Only the record visitor is credited. It reads no strings itself; its owner comes from the field visitor
    0x1839920 that the same #115 caller 0x1bb2790 uses, whose keys are enabled and ip_to_override_index."""
    if re.search(plan["stand_ins"], symbol):
        return None, None
    for item in plan["records"]:
        if symbol.startswith("<<" + plan["crate"] + "::" + item["type"] + VISIT_SEQ):
            return item["component"], None
    return None, None


census.attribution = attribution


def build(out):
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
                   cwd=HERE / "harness", env=env, check=True)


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
