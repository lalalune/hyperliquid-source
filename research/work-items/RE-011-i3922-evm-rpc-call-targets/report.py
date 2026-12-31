"""Print the summary sections of offline.log from summary.json and the inventory (no decoding).
Usage: python3 report.py"""
import csv, json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
S = json.loads((PACKET / "summary.json").read_text())
INV = {int(r["start_va"], 16): r["set"] for r in csv.DictReader(
    open(PACKET.parent / "RE-011-i3922-evm-rpc-function-inventory" / "inventory.tsv"), delimiter="\t")}

print("$ python3: summary.json registered_by_component")
for k, v in S["registered_by_component"].items():
    print("  %-36s %5d %8d" % (k, v["targets"], v["bytes"]))
print("$ python3: summary.json unregistered (target, size, how, RE-001 owners row)")
for va, size, how, owner in S["unregistered"]:
    print("  %-10s %6d %-5s %s" % (va, size, how, owner))
print("$ python3: summary.json by_compare_state")
print("  " + json.dumps(S["by_compare_state"], sort_keys=True))
print("$ python3: registered targets that are not equal outside relocations")
for va, size, cls, comp, state in S["not_raw_equal"]:
    if cls == "registered" and state not in ("raw-equal", "relocation-only"):
        print("  %s %d %s %s %s" % (va, size, cls, comp, state))
print("$ python3: summary.json by_class")
print("  " + json.dumps(S["by_class"], sort_keys=True))
print("$ python3: unregistered targets by inventory set (library/open = rows the inventory reached but does not count)")
tot = {}
for va, size, how, owner in S["unregistered"]:
    st = INV.get(int(va, 16), "not-in-inventory")
    tot.setdefault(st, [0, 0]); tot[st][0] += 1; tot[st][1] += size
    if size >= 290:
        print("  %-10s %6d %s" % (va, size, st))
print("  totals " + json.dumps(dict(sorted(tot.items())), sort_keys=True))
