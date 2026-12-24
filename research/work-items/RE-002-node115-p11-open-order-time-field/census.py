#!/usr/bin/env python3
"""Select, register and recheck the #115 time-field JSON writer of the open order (0x260d6a0) built by the RE-008 open-order harness.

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
    """Only the serialize_field instance of the time field (Millis); everything else is registered by RE-008-node115-open-order-json-writers."""
    if "Millis" in symbol and "serde_json::ser::Compound" in symbol:
        return "foundation", "vendored-crates"
    return None, None


base.objects, base.attribution = objects, attribution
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
