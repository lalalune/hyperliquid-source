"""Checks of inventory.tsv that do not use its own rules: the mapped inventory and the owners table."""
import collections, csv
from pathlib import Path

PACKET = Path(__file__).resolve().parent
inv = dict((int(r["start_va"], 16), r) for r in csv.DictReader(open(PACKET / "inventory.tsv"), delimiter="\t"))
mapped = list(csv.DictReader(open(PACKET.parent / "RE-008-node115-staking-mapped-inventory/inventory.tsv"), delimiter="\t"))
for col in ("in_closure", "in_cgu_region"):
    rows = [r for r in mapped if r[col] == "1"]
    where = collections.Counter(inv[int(r["start_va"], 16)]["set"] if int(r["start_va"], 16) in inv else "absent" for r in rows)
    print("mapped inventory", col, len(rows), dict(sorted(where.items())))
    for r in rows:
        va = int(r["start_va"], 16)
        if va not in inv:
            print("  absent", r["start_va"], r["size"], r["label"][:100])
disputed = collections.Counter(); size = collections.Counter()
for va, r in inv.items():
    if r["set"] == "A" and r["owners_owner"] != "component:staking":
        k = (r["owners_class"], r["owners_owner"])
        disputed[k] += 1; size[k] += int(r["size"])
print("A windows whose owners.tsv owner is not staking", sum(disputed.values()), sum(size.values()))
for k, v in disputed.most_common():
    print(" ", v, size[k], k)
