"""Facts behind the NRounds and BlsRSBytes rows: referenced strings, callers and data users with their live registry owners."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-008-node115-consensus-owned-inventory"))
import byte_progress
from graph import Graph

ROWS = [0x2d4a750, 0x452a1c0, 0x53d64d0, 0x535eac0, 0x23bd7e0, 0x23bda20, 0x3663f60, 0x534c020, 0x534c140]
raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
g = Graph(raw)
live = {w["start"]: w for w in byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]
        if w["target"] == "node115"}


def owner(a):
    w = live.get(a)
    return (w["component"] + ("/" + w["dependency"] if w.get("dependency") else "")) if w else "unregistered"


for s in ROWS:
    users = {u for t, us in g.data_users.items() if g.fde.get(s) and t == s for u in us}
    print(hex(s), "end", hex(g.fde[s]), "callers", sorted((hex(c), owner(c)) for c in g.callers_of.get(s, ())),
          "data users", sorted(hex(u) for u in users))
for a in (0x4a844c0, 0x4bf13e0, 0x59a5700, 0x59aa200, 0x2d3fb10, 0x44c69b0, 0x5928410):
    print(hex(a), owner(a), live[a]["label"][:150] if a in live else "")
