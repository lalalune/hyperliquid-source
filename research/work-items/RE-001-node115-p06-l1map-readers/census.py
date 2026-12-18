#!/usr/bin/env python3
"""Census of this packet: the shared census.py of RE-010-alt-trading-state-json-decoders with this packet attribution rule.

census.py --write OBJDIR | --register | --verify [--rebuild OBJDIR]
"""
import argparse, glob, importlib.util, re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shared_census", HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py")
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
C.HERE = HERE


def objects(objdir, crate):
    return [Path(p) for p in sorted(glob.glob(f"{objdir}/*.rcgu.o.rcgu.o"))]


def attribution(symbol, plan, text):
    """The map reader is base code whatever its row type; library code keeps its dependency tag."""
    if re.match(r"<+" + plan["crate"] + r"::l1::Rows<.* as serde_core::de::Visitor>::visit_(map|seq)", symbol):
        return "foundation", None
    head = re.sub(r"^[<&]*(mut )?", "", symbol)
    for prefix, dep in (("core::", "rust-core"), ("alloc::", "rust-alloc"), ("std::", "rust-std")):
        if head.startswith(prefix):
            return "foundation", dep
    if re.match(r"(serde_json|rmp_serde|serde_core|serde|rmp)::", head):
        return "foundation", "vendored-crates"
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
