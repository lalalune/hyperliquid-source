#!/usr/bin/env python3
"""Build, select, register and recheck the IpOverrides MessagePack record reader (rmp any_inner) of node #115.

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
    """The post-ThinLTO objects of the library crate, as linked into the binary crate."""
    return [Path(p) for p in sorted(glob.glob(f"{objdir}/{crate}-*.{crate}-*.rcgu.o.rcgu.o"))]


census.objects = objects

READER = ("<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<"
          "{crate}::{type} as serde_core::de::Deserialize>::deserialize::__Visitor>")


def attribution(symbol, plan, text):
    """Only the record reader is credited. Its owner follows from the callees of both #115 copies: the field
    visitor 0x1839920 (keys enabled and ip_to_override_index) and the record visit_seq 0x1834fa0 / 0x480d3a0,
    registered by RE-012-node115-ip-overrides-bytes-seq."""
    if re.search(plan["stand_ins"], symbol):
        return None, None
    for item in plan["records"]:
        if symbol == READER.format(crate=plan["crate"], type=item["type"]):
            return item["component"], None
    return None, None


census.attribution = attribution


FLAGS = "-C save-temps -C symbol-mangling-version=v0"
IMPORT_LIMIT = " -C llvm-args=-import-instr-limit=70"


def build(out, control=False):
    """control=True drops the ThinLTO import limit (negative control)."""
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0",
               RUSTFLAGS=FLAGS + ("" if control else IMPORT_LIMIT))
    for k in ("CARGO_ENCODED_RUSTFLAGS", "RUSTC_BOOTSTRAP"):
        env.pop(k, None)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
                   cwd=HERE / "harness", env=env, check=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--build")
    p.add_argument("--control", action="store_true", help="with --build: no -import-instr-limit=70")
    p.add_argument("--write")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild")
    a = p.parse_args()
    if a.build:
        build(a.build, a.control)
    if a.write:
        census.write(a.write)
    if a.register:
        census.register()
    if a.verify:
        d = census.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
