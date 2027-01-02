"""Isolate a helper mismatch in the previous u8 packet without editing that packet."""
import json
from pathlib import Path
import re
import runpy
import sys

parent = Path(__file__).resolve().parent.with_name("RE-005-i3912-action-u8")
check = runpy.run_path(str(parent / "check.py"))
previous = json.loads((parent / "comparison.json").read_bytes())
current, blob = check["collect"](Path(sys.argv[1]))
check["check"](current, blob)
if not (blob == (parent / "bodies.bin").read_bytes()):
    raise AssertionError()
print("Identical reader bytes", len(blob))
before, after = [doc["details"]["0x2bd8480"]["calls"].pop("7932")
                 for doc in (previous, current)]
for doc in (previous, current):
    row = doc["details"]["0x2bd8480"]
    row["name"] = re.sub(r"17h[0-9a-f]{16}E$", "", row["name"])
    for control in row["controls"]:
        control[0] = re.sub(r"17h[0-9a-f]{16}E$", "", control[0])
    row["controls"].sort()
if not (current == previous):
    raise AssertionError()
if not (before["address"] == after["address"] == 0x207bec0):
    raise AssertionError()
if not (before["target"] == after["target"] and before["symbol"] == after["symbol"]):
    raise AssertionError()
for name, row in (("recorded", before), ("rebuilt", after)):
    print(name, hex(row["address"]), "target", row["extent"], "source", row["length"], row["source"])
