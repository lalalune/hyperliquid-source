#!/usr/bin/env python3
"""List registered node115 windows (index list and every shard) meeting the given extents.

Usage: overlap_query.py START..END [START..END ...]   (hex, end exclusive)
Run from the repository root. Prints the registry window count and every
(id, start, end) that overlaps one of the extents; [] means none.
"""
import json
import sys
from pathlib import Path

bw = json.loads(Path("research/byte-windows.json").read_text())
ws = list(bw["windows"])
for rel in bw.get("shards", []):
    ws += json.loads(Path(rel).read_text())["windows"]
ext = [tuple(int(x, 16) for x in a.split("..")) for a in sys.argv[1:]]
hits = sorted((w["id"], w["start"], w["end"]) for w in ws
              if w.get("target") == "node115"
              and any(w["start"] < e and s < w["end"] for s, e in ext))
print(f"{len(ws)} registered windows; {hits}")
