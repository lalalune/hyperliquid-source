#!/usr/bin/env python3
"""Census of this packet: the shared census.py of RE-010-alt-trading-state-json-decoders with this packet attribution rule.

census.py --write OBJDIRS | --keep OLD_BODIES | --register | --verify [--rebuild OBJDIRS]   (OBJDIRS: comma-separated)
"""
import argparse, glob, hashlib, importlib.util, json, re
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("shared_census", HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py")
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
C.HERE = HERE


def objects(objdir, crate):
    return [Path(p) for d in str(objdir).split(",") for p in sorted(glob.glob(f"{d}/*.rcgu.o.rcgu.o"))]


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


def keep(old_path):
    """Put the bodies of an earlier bodies.bin first, unchanged: other shards point into this file by offset."""
    old = Path(old_path).read_bytes()
    pool, doc = (HERE / "bodies.bin").read_bytes(), json.loads((HERE / "census.json").read_text())
    new, where = bytearray(old), {}
    for w in doc["windows"]:
        body = pool[w["offset"]:w["offset"] + w["end"] - w["start"]]
        if not (hashlib.sha256(body).hexdigest() == w["body_sha256"]):
            raise AssertionError(hex(w["start"]))
        if body not in where:
            i = old.find(body)
            where[body] = i if i >= 0 else len(new)
            if i < 0:
                new += body
        w["offset"] = where[body]
    doc["unique_bodies"] = len(where)
    (HERE / "bodies.bin").write_bytes(bytes(new))
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    print("kept", len(old), "bytes; bodies.bin now", len(new), "bytes")

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="OBJDIR")
    p.add_argument("--keep", metavar="OLD_BODIES")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="OBJDIR")
    a = p.parse_args()
    if a.write:
        C.write(a.write)
    if a.keep:
        keep(a.keep)
    if a.register:
        C.register()
    if a.verify:
        d = C.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
