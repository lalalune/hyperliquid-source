"""Checks of inventory.tsv that do not use its own rules: where the issue 3912 item starts sit, and the A windows whose
RE-001 owners table owner is another component (issue 3912)."""
import collections, csv, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import registry  # noqa: E402

inv = {int(r["start_va"], 16): r for r in csv.DictReader(open(PACKET / "inventory.tsv"), delimiter="\t")}
reg = registry()
ISSUE = ["0x3b58cc0", "0x3b57270", "0x50cd9b0", "0x50cee10", "0x50d0cc0", "0x50d20a0", "0x46d0470", "0x46cde00",
         "0x46d1dd0", "0x2bd34f0", "0x36bf4f0", "0x2bd6140", "0x4d8bd80", "0x36b6980", "0x36baef0", "0x36bd1f0",
         "0x36b8c90", "0x2bd8480", "0x28e7450", "0x46bae40", "0x46c3d40", "0x46bd4e0", "0x50c35b0", "0x50c5a90",
         "0x28926d0", "0x5b58140", "0x5430950", "0x5b5ce60", "0x5b6ee00", "0x3b3a5a0", "0x3b2db30", "0x3b49960",
         "0x579ea40", "0x3b4d880", "0x28cd7a0", "0x538cd30", "0x5397b50", "0x433e7a0", "0x14cfa80", "0x4c0e870",
         "0x309de10", "0x30a0690", "0x30cd250", "0x184b270", "0x2fd1aa0", "0x4822800"]
print("issue 3912 items")
for a in ISSUE:
    va = int(a, 16)
    r = inv.get(va)
    w = reg.get(va)
    print(" ", a, r["set"] + " " + r["rule"] if r else "not in inventory",
          "| registered " + w["component"] + (":" + w["dependency"] if w.get("dependency") else "") if w else "| unregistered")
disputed = collections.Counter(); size = collections.Counter()
for va, r in inv.items():
    if r["set"] == "A" and r["owners_owner"] != "component:action-wire":
        k = (r["owners_class"], r["owners_owner"])
        disputed[k] += 1; size[k] += int(r["size"])
print("A windows whose owners.tsv owner is not action-wire", sum(disputed.values()), sum(size.values()))
for k, v in disputed.most_common(25):
    print(" ", v, size[k], k)
