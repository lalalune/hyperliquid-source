#!/usr/bin/env python3
"""Select, register and recheck the #115 JSON writers of orders, order relationships and u64 sets that the harness reproduces.

census.py --write DIR              compare the objects of `build.sh DIR` with every function no other packet registers
census.py --register               write the byte-window shard and pin the evidence digests
census.py --verify [--rebuild DIR] recheck the packet, optionally against fresh objects
The ELF, object and operand checks are those of the trading-state JSON packet.
"""
import argparse
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py"
spec = importlib.util.spec_from_file_location("json_census", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = HERE
BINARIES = [line.split("\t")[0] for line in (HERE / "builds.tsv").read_text().splitlines()]


def objects(directory, _crate):
    """Post-LTO objects of the harness binaries."""
    return [o for b in BINARIES for o in sorted(Path(directory).glob(f"{b}/release/deps/{b}-*.{b}.*.rcgu.o"))]


def attribution(symbol, _plan, _text):
    """A derived writer of an order type is action-wire code; every other body is an instance of a published serde_json writer."""
    if re.search(r"order::(Trigger|OrderTypeWire) as .*Serialize>::serialize::<&mut serde_json::ser::Serializer", symbol):
        return "action-wire", None
    return ("foundation", "vendored-crates") if "serde_json::ser::Compound" in symbol else (None, None)


def occupied():
    """Extents of other packets. The compact Trigger writer 0x2762a10 is registered by RE-010-i3912-json-trigger."""
    hit = listed()
    return lambda start, end: start == 0x2762A10 or hit(start, end)


listed = base.occupied
base.objects, base.attribution, base.occupied = objects, attribution, occupied
if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", metavar="DIR")
    p.add_argument("--register", action="store_true")
    p.add_argument("--verify", action="store_true")
    p.add_argument("--rebuild", metavar="DIR")
    a = p.parse_args()
    if a.write:
        base.write(a.write)
    if a.register:
        base.register()
    if a.verify:
        d = base.verify(a.rebuild)
        print("verified", d["windows_total"], "windows", d["bytes_total"], "bytes", d["raw_equal_bytes"], "raw-equal")
