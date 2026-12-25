#!/usr/bin/env python3
"""Census of this packet (adapted from RE-001-i3912-latest-rate-value-writer): the shared census.py of RE-010-alt-trading-state-json-decoders with this packet's attribution rule.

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
    """Only the pretty serde_json Book writer is credited here (owner orderbook, like the registered Book::serialize windows
    0x38ccfd0 0x38cd250 0x38cd640 0x38cdbb0 of RE-006-book-writers-23f7e60). Its field keys must appear among the operand constants."""
    head = "<" + plan["crate"] + "::BookDirect as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter>>"
    if symbol == head and all(any(k in x for x in text) for k in (b"halfs", b"oid_to_key", b"cloid_tracker", b"last_trade_px")):
        return "orderbook", None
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
