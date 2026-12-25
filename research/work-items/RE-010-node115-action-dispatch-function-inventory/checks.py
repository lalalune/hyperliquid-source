"""Checks of inventory.tsv that do not use its own rules: where the issue 3924 item starts sit, and the A windows whose
RE-001 owners table owner is another component (issue 3924), and the router-entry functions registered under another component."""
import collections, csv, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import registry  # noqa: E402

inv = {int(r["start_va"], 16): r for r in csv.DictReader(open(PACKET / "inventory.tsv"), delimiter="\t")}
reg = registry()
ISSUE = ["0x2484830", "0x59daa80", "0x59daf10", "0x2cf0c40", "0x532f3a0", "0x532ef40", "0x2c33240", "0x5576c90",
         "0x5576840", "0x285c300", "0x50a4f80", "0x50a53b0", "0x283cc50", "0x5869820", "0x5869b50", "0x2a1dd50",
         "0x4fb8990", "0x4fb7b60", "0x2830710", "0x5434da0", "0x54358a0", "0x2ceb570", "0x59da050", "0x59d9db0",
         "0x283c2d0", "0x4fe9d90", "0x4fea170", "0x2c697a0", "0x55f52d0", "0x55f56a0", "0x2bfb830", "0x54e2920",
         "0x54e3030", "0x273f660", "0x534a630", "0x5349ff0", "0x262aa00", "0x523e710", "0x523d6b0", "0x285d440",
         "0x514a080", "0x514ac50", "0x2bed270", "0x54c7b10", "0x54c6f10", "0x2948700", "0x5439d70", "0x5439240",
         "0x2c33880", "0x5577ed0", "0x55774c0", "0x285c7e0", "0x5342e30", "0x5343700", "0x29467e0", "0x23992e0",
         "0x58c1900", "0x58c1ac0", "0x2bdb920", "0x4d90ba0", "0x4d90d40", "0x55b2720", "0x5605ee0", "0x2c71eb0",
         "0x2962aa0", "0x296e2b0", "0x2a2ffe0"]
print("issue 3924 items")
for a in ISSUE:
    va = int(a, 16)
    r = inv.get(va)
    w = reg.get(va)
    print(" ", a, r["set"] + " " + r["rule"] if r else "not in inventory",
          "| registered " + w["component"] + (":" + w["dependency"] if w.get("dependency") else "") if w else "| unregistered")
disputed = collections.Counter(); size = collections.Counter()
for va, r in inv.items():
    if r["set"] == "A" and r["owners_owner"] != "component:action-dispatch":
        k = (r["owners_class"], r["owners_owner"])
        disputed[k] += 1; size[k] += int(r["size"])
print("A windows whose owners.tsv owner is not action-dispatch", sum(disputed.values()), sum(size.values()))
for k, v in disputed.most_common(25):
    print(" ", v, size[k], k)
entry = {va for va, how in __import__("inventory").mapped_seeds() if how == "router-entry"}
other = collections.Counter(); osize = collections.Counter()
for va in entry:
    w = reg.get(va)
    if w is not None and (w["component"] != "action-dispatch" or w.get("dependency")):
        k = w["component"] + (":" + w["dependency"] if w.get("dependency") else "")
        other[k] += 1; osize[k] += w["end"] - w["start"]
print("router-entry functions registered under another owner", sum(other.values()), sum(osize.values()))
for k, v in other.most_common():
    print(" ", v, osize[k], k)
