#!/usr/bin/env python3
"""Register this packet census windows, then state the stand-in caveat in every label.

python3 register.py   (rewrites only rows whose id starts with this packet prefix)
"""
import collections, importlib.util, json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
spec = importlib.util.spec_from_file_location("census", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
census.register()

prefix = json.loads((HERE / "plan.json").read_text(encoding="utf-8"))["prefix"]
doc = json.loads((HERE / "census.json").read_text(encoding="utf-8"))
count = collections.Counter(w["body_sha256"] for w in doc["windows"])
body = dict((w["start"], w["body_sha256"]) for w in doc["windows"])
index = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
changed = 0
for shard in index["shards"]:
    path = ROOT / shard
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = [r for r in data["windows"] if r["id"].startswith(prefix)]
    for row in rows:
        n = count[body[row["start"]]]
        where = "body matched at " + str(n) + " addresses; " if n > 1 else ""
        row["label"] = row["label"].split(" [")[0] + " [" + where + "layout-equivalent stand-in types, original node type unknown]"
        changed += 1
    if rows:
        path.write_text(json.dumps(data, separators=(",", ":")) + chr(10), encoding="utf-8")
print("labelled", changed)
