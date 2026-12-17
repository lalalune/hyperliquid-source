"""List every call or jump destination of the records and whether a registered window starts there.

A destination with no registered window is not checked beyond being an FDE start (see README, Unknowns).
"""
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, "tools")
from byte_progress import load_registry

ITEM = Path("research/work-items/RE-001-node115-upper-l1map-row-drops")
report = json.loads((ITEM / "records.json").read_text())
reg = {int(w["start"]): w["id"] for w in load_registry(".")["windows"] if w["target"] == "node115"}
status = collections.Counter()
for r in report["records"]:
    for o in r["operands"]:
        d = o.get("destination")
        if d is None or o.get("imported") or "location" in o or "bytes" in o:
            continue
        own = reg.get(int(d, 16), "")
        kind = "registered" if own else "unregistered"
        status[kind] += 1
        if not own:
            print("0x%x" % r["start"], "+%d" % o["offset"], d, kind)
print(dict(status))
