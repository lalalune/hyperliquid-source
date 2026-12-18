"""Registry owners of the callers of each generic helper in generics.tsv (live registry; output changes as windows land)."""
import collections
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import byte_progress
from graph import Graph
g = Graph(open(ROOT / "artifacts/node/115/hl-node", "rb").read())
comp = {w["start"]: w["component"] + ("/dependency" if w.get("dependency") else "")
        for w in byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"] if w["target"] == "node115"}
users = g.callers_of[0x14c37f0]
print("helper 0x14c37f0 registered as", comp.get(0x14c37f0))
print("callers", len(users), dict(collections.Counter(comp.get(u, "unregistered") for u in users)))
