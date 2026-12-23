"""Checks of inventory.tsv that do not use its own rules: the evm mapped inventory and the owners table."""
import collections, csv
from pathlib import Path

PACKET = Path(__file__).resolve().parent
inv = dict((int(r["start_va"], 16), r) for r in csv.DictReader(open(PACKET / "inventory.tsv"), delimiter="\t"))
mapped = list(csv.DictReader(open(PACKET.parent / "RE-011-node115-evm-mapped-inventory/inventory.tsv"), delimiter="\t"))
owned = [r for r in mapped if r["ownership_status"] == "evm_owned"]
where = collections.Counter(inv[int(r["start"], 16)]["set"] if int(r["start"], 16) in inv else "absent" for r in owned)
print("mapped inventory evm_owned rows", len(owned), dict(sorted(where.items())))
absent = [r for r in owned if int(r["start"], 16) not in inv]
print("absent evm_owned rows by sources", dict(collections.Counter(r["sources"] for r in absent).most_common()))
disputed = collections.Counter(); size = collections.Counter()
for va, r in inv.items():
    if r["set"] == "A" and r["owners_owner"] != "component:evm":
        k = (r["owners_class"], r["owners_owner"].split(":")[0])
        disputed[k] += 1; size[k] += int(r["size"])
print("A windows whose owners.tsv owner is not evm", sum(disputed.values()), sum(size.values()))
for k, v in disputed.most_common():
    print(" ", v, size[k], k)
