"""summary.py: totals of inventory.tsv that README.md quotes (replaces the awk one-liners of the first run)."""
import csv, collections, sys
P = "research/work-items/RE-004-node115-assets-identity-inventory/inventory.tsv"
rows = list(csv.DictReader(open(P), delimiter="\t"))
def tot(cls):
    r = [x for x in rows if x["class"] in cls]
    o = [x for x in r if x["state"] == "open"]
    return len(r), sum(int(x["size"]) for x in r), len(o), sum(int(x["size"]) for x in o)
print("$ summary: proved + lead-proved-assets-callers (rows, bytes, open rows, open bytes)")
print(*tot({"proved", "lead-proved-assets-callers"}))
print("$ summary: plus lead-assets-lead-callers (rows, bytes, open rows, open bytes)")
print(*tot({"proved", "lead-proved-assets-callers", "lead-assets-lead-callers"}))
print("$ summary: lead-other-callers (rows, bytes)")
print(*tot({"lead-other-callers"})[:2])
print("$ summary: registered proved rows by registered_as")
for k, v in sorted(collections.Counter(x["registered_as"] for x in rows if x["class"] == "proved" and x["state"] == "registered").items()):
    print(f"{v:7d} {k}")
print("$ summary: open rows of the strong set (start end size class)")
for x in rows:
    if x["class"] in ("proved", "lead-proved-assets-callers") and x["state"] == "open":
        print(x["start"], x["end"], x["size"], x["class"], sep="\t")
first_party = {"assets", "-"}
print("$ summary: assets-called leads registered to another first-party component without dependency tag (row)")
for x in rows:
    if x["class"] in ("lead-proved-assets-callers", "lead-assets-lead-callers") and x["state"] == "registered" \
            and "/" not in x["registered_as"] and x["registered_as"] not in first_party:
        print(*x.values(), sep="\t")
print("$ summary: issue 3908 views")
for x in rows:
    if x["start"] in ("366d200", "4479c90", "447adf0", "3c10000"):
        print(*x.values(), sep="\t")
