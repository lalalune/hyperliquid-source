#!/usr/bin/env python3
"""Build, select, register and recheck the derived Clone of an EVM database and an L1Map in node #115 (0x518d140).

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
spec = importlib.util.spec_from_file_location("evm_db_pair_clone_census", TOOL)
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
PLAN = json.loads((HERE / "plan.json").read_text())


def objects(objdir, crate):
    """The post-ThinLTO objects of the bin crate itself."""
    return [Path(p) for p in sorted(glob.glob(f"{objdir}/{crate}-*.{crate}.*-cgu.*.rcgu.o"))]


census.objects = objects

def attribution(symbol, plan, text):
    """Only the pair Clone is credited. EvmDb and the L1Map rows are stand-ins; their own bodies are not claimed."""
    if re.search(plan["stand_ins"], symbol):
        return None, None
    for item in plan["records"]:
        if symbol == "<" + plan["crate"] + "::" + item["type"] + " as core::clone::Clone>::clone":
            return item["component"], None
    return None, None


census.attribution = attribution


def build(out):
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
               RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
                   cwd=HERE / "harness", env=env, check=True)


def dests(objdir):
    """Print, for each relocated field, the object symbol and the #115 destination it decodes to."""
    import struct
    t = census.Target()
    doc = json.loads((HERE / "census.json").read_text())
    names = {}
    for p in objects(objdir, doc["crate"]):
        obj = census.Obj(p)
        for fn in obj.funcs:
            names[fn[0]] = fn
    for w in doc["windows"]:
        fn = next(f for f in names.values() if __import__("hashlib").sha256(f[1]).hexdigest() == w["body_sha256"])
        for off, kind, sym, addend in fn[2]:
            field = struct.unpack("<i", t.read(w["start"] + off, 4))[0]
            dest = w["start"] + off + 4 + field
            if kind in census.GOT:
                slot = dest - 4 - addend
                print(f"{w['start'] + off:#x} GOT slot {slot:#x} -> {t.rel.get(slot, 0):#x} {sym.name[:90]}")
            else:
                print(f"{w['start'] + off:#x} direct {dest:#x} {sym.name[:90]}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--build")
    p.add_argument("--write")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild")
    p.add_argument("--dests")
    a = p.parse_args()
    if a.build:
        build(a.build)
    if a.write:
        census.write(a.write)
    if a.register:
        census.register()
    if a.dests:
        dests(a.dests)
    if a.verify:
        d = census.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
