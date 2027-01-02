#!/usr/bin/env python3
"""Select, register and recheck the #115 pretty JSON writers that the state-writer harness reproduces.

census.py --write DIR              compare the objects of `build.sh DIR` with every function no other packet registers
census.py --register               write the byte-window shard and pin the evidence digests
census.py --verify [--rebuild DIR] recheck the packet, optionally against fresh objects
The ELF, object and operand checks are those of the trading-state JSON packet.
"""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-alt-trading-state-json-decoders/census.py"
spec = importlib.util.spec_from_file_location("json_census", BASE)
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
base.HERE = HERE


def objects(directory, _crate):
    """Post-LTO objects of the harness binaries (one directory per codegen-unit count)."""
    return sorted(p for n in ("psw_rows", "psw_sets", "pretty_state_writers")
                  for p in sorted(Path(directory).glob(f"units-*/release/deps/{n}-*.{n}.*.rcgu.o")))


def attribution(symbol, _plan, _text):
    """Every body is an instance of a serde_json or serde writer: no first-party credit."""
    return ("foundation", "vendored-crates") if "serde_json::ser::" in symbol else (None, None)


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
