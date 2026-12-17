"""Read-only overlap check against a locally fetched revision; no networking."""
import json
import subprocess
import sys

revision = subprocess.check_output(["git", "rev-parse", sys.argv[1] if len(sys.argv)>1 else "origin/main"], text=True).strip()
seen = set()
windows = []
def load(path):
    assert path not in seen, path
    seen.add(path)
    doc = json.loads(subprocess.check_output(["git", "show", f"{revision}:{path}"]))
    windows.extend(doc["windows"])
    for shard in doc.get("shards", []):
        load(shard)
load("research/byte-windows.json")
rows=[]
for start in (0x5a03fa0,0x5a046f0):
    overlaps=[w["id"] for w in windows if w.get("target")=="node115" and w["start"]<start+1868 and start<w["end"]]
    rows.append(dict(start=hex(start),end=hex(start+1868),overlaps=overlaps))
print(json.dumps(dict(revision=revision,registry_files=len(seen),windows=len(windows),ranges=rows),indent=2))
assert all(not r["overlaps"] for r in rows)
