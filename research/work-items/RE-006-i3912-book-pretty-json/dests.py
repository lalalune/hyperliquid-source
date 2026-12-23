"""Print the #115 destination of every relocation field of the two windows in census.json, side by side (static read of the ELF)."""
import json, struct
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300
doc = json.loads((HERE / "census.json").read_text())
a, b = doc["windows"]
print("offset type", hex(a["start"]), hex(b["start"]), "same-destination")
for ra, rb in zip(a["relocations"], b["relocations"]):
    assert ra == rb
    da, db = [w["start"] + ra["offset"] + 4 + struct.unpack("<i", raw[w["start"] - TEXT_VA + TEXT_OFF + ra["offset"]:][:4])[0] for w in (a, b)]
    print("%#05x %d %#x %#x %s" % (ra["offset"], ra["type"], da, db, da == db))
