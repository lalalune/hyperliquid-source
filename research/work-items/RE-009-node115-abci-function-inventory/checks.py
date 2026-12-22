"""Checks of inventory.tsv that do not use its own rules: inventory v2 (owners table + registry) and the owners table."""
import collections, csv
from pathlib import Path

PACKET = Path(__file__).resolve().parent
inv = dict((int(r["start_va"], 16), r) for r in csv.DictReader(open(PACKET / "inventory.tsv"), delimiter="\t"))
v2 = list(csv.DictReader(open(PACKET.parent / "RE-009-node115-abci-inventory-v2/inventory.tsv"), delimiter="\t"))
where = collections.Counter(); wsize = collections.Counter()
for r in v2:
    va = int(r["start"], 16)
    k = (r["basis"], r["registered"] if r["registered"] in ("abci", "none") else "elsewhere", inv[va]["set"] if va in inv else "absent")
    where[k] += 1; wsize[k] += int(r["size"])
print("inventory v2 rows", len(v2), "by (basis, registered, set here)")
for k, v in sorted(where.items()):
    print(" ", v, wsize[k], k)
counted = {va for va, r in inv.items() if r["set"] in ("A", "B", "M", "C")}
v2s = {int(r["start"], 16) for r in v2}
extra = [inv[va] for va in sorted(counted - v2s)]
print("counted here but not in inventory v2", len(extra), sum(int(r["size"]) for r in extra), dict(collections.Counter(r["set"] for r in extra)))
disputed = collections.Counter(); size = collections.Counter()
for va, r in inv.items():
    if r["set"] == "A" and r["owners_owner"] != "component:abci":
        k = (r["owners_class"], r["owners_owner"])
        disputed[k] += 1; size[k] += int(r["size"])
print("A windows whose owners.tsv owner is not abci", sum(disputed.values()), sum(size.values()))
for k, v in disputed.most_common(15):
    print(" ", v, size[k], k)
