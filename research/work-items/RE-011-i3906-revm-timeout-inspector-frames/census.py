#!/usr/bin/env python3
"""Census of the revm timeout inspector frames packet: the shared census.py of RE-010-alt-trading-state-json-decoders with this packet's attribution rule.

census.py --write OBJDIRS | --register | --verify [--rebuild OBJDIRS]   (OBJDIRS: comma-separated)
"""
import argparse, glob, importlib.util, re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shared_census", HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py")
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
C.HERE = HERE


def objects(objdir, crate):
    """Every post-ThinLTO ELF object of the harness binary (library and binary units; bitcode is skipped)."""
    paths = [Path(p) for d in str(objdir).split(",") for p in sorted(glob.glob(f"{d}/*.rcgu.o"))]
    return [p for p in paths if p.read_bytes()[:4] == b"\x7fELF"]


def attribution(symbol, plan, text):
    """Only revm-inspector frame_start and frame_end are credited, to evm as vendored-crates (revm-inspector 41.0.0).

    Every other body of the probe is context; equal ones are registered elsewhere or not claimed here."""
    if re.match(r"revm_inspector::handler::frame_(start|end)(::h[0-9a-f]+)?$", symbol):
        return "evm", "vendored-crates"
    return None, None


C.objects, C.attribution = objects, attribution

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    a = p.parse_args()
    if a.write:
        C.write(a.write)
    if a.register:
        C.register()
    if a.verify:
        d = C.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
