#!/usr/bin/env python3
"""Census of this packet (adapted from RE-001-node115-p06-f64-outline): the shared census.py of RE-010-alt-trading-state-json-decoders with this packet's attribution rule.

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
    seen = set()
    unique = [p for p in paths if not (str(p) in seen or seen.add(str(p)))]
    return [p for p in unique if p.read_bytes()[:4] == b"\x7fELF"]


def attribution(symbol, plan, text):
    """Only the {t, v} Latest record writer is credited here: it is the value writer of the abci v/m/b record
    (0x3673480, RE-001-node115-p06-f64-outline), like the Latest writers of RE-001-node115-stream-latest."""
    head = "<" + plan["crate"] + "::Latest as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<"
    if symbol.startswith(head):
        return "abci", None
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
