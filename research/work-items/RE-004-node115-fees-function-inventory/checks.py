"""Checks of inventory.tsv that do not use its own rules: the fees owner inventory, the issue item list and the owners table."""
import collections, csv, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
from inventory import registry  # noqa: E402

inv = {int(r["start_va"], 16): r for r in csv.DictReader(open(PACKET / "inventory.tsv"), delimiter="\t")}
reg = registry()
seeds = json.loads((PACKET.parent / "RE-004-node115-fees-owner-inventory/records.json").read_text())["functions"]
where = collections.Counter()
for r in seeds:
    va = int(r["start"], 16)
    if va in inv:
        k = inv[va]["set"]
    elif va in reg:
        w = reg[va]
        k = "registered:" + w["component"] + (":" + w["dependency"] if w.get("dependency") else "")
    else:
        k = "absent"
    where[(r["class"], k)] += 1
print("owner-inventory rows by class and place now")
for (c, k), n in sorted(where.items()):
    print(" ", c, k, n)
ISSUE = ["0x2beafb0", "0x54c2af0", "0x54c4510", "0x549fe10", "0x2f932a0", "0x3c1dc70",
         "0x3c1ae50", "0x3c15ba0", "0x3c16680", "0x3c193d0", "0x5499f70", "0x549ac10", "0x180e2c0", "0x47e5be0", "0x2f8e920"]
print("issue 3913 items")
for a in ISSUE:
    va = int(a, 16)
    r = inv.get(va)
    w = reg.get(va)
    print(" ", a, r["set"] + " " + r["rule"] if r else "not in inventory",
          "| registered " + w["component"] if w else "| unregistered")
disputed = collections.Counter(); size = collections.Counter()
for va, r in inv.items():
    if r["set"] == "A" and r["owners_owner"] != "component:fees":
        k = (r["owners_class"], r["owners_owner"])
        disputed[k] += 1; size[k] += int(r["size"])
print("A windows whose owners.tsv owner is not fees", sum(disputed.values()), sum(size.values()))
for k, v in disputed.most_common():
    print(" ", v, size[k], k)
