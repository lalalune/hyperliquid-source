"""Checks of inventory.tsv that do not use its own rules: the 48-function Location closure, the reachability
inventory of RE-011-i3922-evm-rpc-owned-inventory and the owners table."""
import collections, csv, json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
inv = {int(r["start_va"], 16): r for r in csv.DictReader(open(PACKET / "inventory.tsv"), delimiter="\t")}
rec = json.loads((PACKET.parent / "RE-011-node115-evm-rpc-closure/records.json").read_text())
fdes = rec["referencing_fdes"]
where = collections.Counter(inv[int(f["start"], 16)]["set"] if int(f["start"], 16) in inv else "absent" for f in fdes)
print("closure FDEs", len(fdes), dict(sorted(where.items())))
for f in fdes:
    va = int(f["start"], 16)
    if va not in inv or inv[va]["set"] not in ("A", "B"):
        print("  closure FDE outside A/B", f["start"], f["size"], inv.get(va, {}).get("set", "absent"), inv.get(va, {}).get("note", ""))
reach = {int(r["start"], 16): r for r in csv.DictReader(open(PACKET.parent / "RE-011-i3922-evm-rpc-owned-inventory/inventory.tsv"), delimiter="\t")}
cross = collections.Counter((r["class"], inv[va]["set"] if va in inv else "not listed") for va, r in reach.items())
print("reachability classes against this inventory")
for k, v in sorted(cross.items()):
    print(" ", v, k)
outside = [va for va, r in inv.items() if r["set"] in ("A", "B", "C") and va not in reach]
print("counted rows not reached only through evm_rpc roots", len(outside), sum(int(inv[va]["size"]) for va in outside))
disputed = collections.Counter(); size = collections.Counter()
for va, r in inv.items():
    if r["set"] == "A" and r["owners_class"] == "proved" and r["owners_owner"] != "component:evm-rpc":
        k = (r["owners_owner"].split(":")[0] + ":" + r["owners_owner"].split(":")[-1], r["owners_rule"])
        disputed[k] += 1; size[k] += int(r["size"])
print("A windows whose owners.tsv proved owner is not evm-rpc", sum(disputed.values()), sum(size.values()))
for k, v in disputed.most_common():
    print(" ", v, size[k], k)
