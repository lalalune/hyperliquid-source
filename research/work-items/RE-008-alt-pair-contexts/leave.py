"""Drop windows owned by another worker part list from census.json and repack bodies.bin.

Run after census.py --packet P --write OBJDIR, before --register:
    python3 leave.py 0x1921060 0x333eef0 0x4b813b0
"""
import json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
drop = set(int(a, 0) for a in sys.argv[1:])
doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
pool = (HERE / "bodies.bin").read_bytes()
kept = [w for w in doc["windows"] if w["start"] not in drop]
assert len(doc["windows"]) - len(kept) == len(drop), "unknown address"
new, where = bytearray(), dict()
for w in kept:
    old = w["offset"]
    if old not in where:
        where[old] = len(new)
        new += pool[old:old + w["end"] - w["start"]]
    w["offset"] = where[old]
doc.update(windows_total=len(kept), bytes_total=sum(w["end"] - w["start"] for w in kept),
           raw_equal_bytes=sum(w["raw_equal_bytes"] for w in kept), unique_bodies=len(where), windows=kept)
doc["not_selected"]["left to another part list"] = len(drop)
(HERE / "bodies.bin").write_bytes(new)
(HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
print("kept", len(kept), "windows", doc["bytes_total"], "bytes")
