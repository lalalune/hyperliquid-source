"""Bincode provenance in node #115: which bincode source paths the binary embeds, and how registered
windows that name bincode are tagged (first-party fork code vs dependency). Static data only."""
import collections, json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
paths = sorted(set(m.group().decode() for m in re.finditer(rb"[\x21-\x7e]*bincode[\x21-\x7e]*?\.rs", data)))
print("bincode .rs paths embedded in the binary:", len(paths))
for p in paths:
    print("  ", p)
reg = json.loads((ROOT / "research/byte-windows.json").read_text())
rows = list(reg["windows"])
for shard in reg["shards"]:
    rows += json.loads((ROOT / shard).read_text())["windows"]
c = collections.Counter()
named = []
for w in rows:
    if w["target"] != "node115":
        continue
    text = (w["label"] + " " + w.get("source_kind", "") + " " + w["source"]["path"]).lower()
    if "bincode" not in text:
        continue
    fork = "fork" in text
    c[(w["component"], str(w.get("dependency")), "fork" if fork else "no-fork-word")] += 1
    if "2.0.1" in text:
        named.append((hex(w["start"]), w["end"] - w["start"], w["component"], w.get("dependency"), w["id"]))
print("registered node115 windows mentioning bincode: component, dependency tag, fork wording -> windows")
for k, v in sorted(c.items()):
    print("  ", k, v)
print("windows naming published bincode 2.0.1:", len(named))
for n in named:
    print("  ", n)
