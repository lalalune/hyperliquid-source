"""Build the abci function inventory from the owner table, the registry and the earlier mapped inventory.

Rows are .eh_frame function starts. A row enters the inventory when
  - owners.tsv.gz names component:abci (class proved or lead), or
  - a registered node115 window with component abci and no dependency tag starts there.
Rows of the earlier neighbour-rule inventory that meet neither condition are listed in dropped.tsv with the
owner the owner table gives them.
"""
import argparse
import csv
import glob
import gzip
import json
import sys
from collections import Counter
from pathlib import Path

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
OLD = ROOT / "research/work-items/RE-009-node115-abci-mapped-inventory/inventory.tsv"
HEADER = ["start", "end", "size", "basis", "owner_class", "owner_rule", "registered", "in_old_inventory"]
DROP_HEADER = ["start", "end", "size", "owner", "owner_class", "owner_rule", "registered_component", "dependency"]


def owners(path=OWNERS):
    out = {}
    with gzip.open(path, "rt") as f:
        for line in f:
            r = line.rstrip("\n").split("\t")
            if r[0] != "start_va":
                out[int(r[0], 16)] = r
    return out


def registry(root=ROOT):
    out = {}
    for p in sorted(glob.glob(str(root / "research/byte-windows/*.json"))):
        d = json.load(open(p), object_pairs_hook=_strict_object_pairs_265_0004)
        for w in d.get("windows", []) if isinstance(d, dict) else d:
            if w.get("target") == "node115":
                out.setdefault(w["start"], []).append(w)
    return out


def old_inventory(path=OLD):
    with open(path) as f:
        return {int(r["start_va"], 16) for r in csv.DictReader(f, delimiter="\t")}


def build(own, reg, old):
    rows, dropped = [], []
    for va in sorted(set(own) | {v for v, ws in reg.items() if v in own}):
        o = own[va]
        ws = reg.get(va, [])
        fp_abci = [w for w in ws if w.get("component") == "abci" and not w.get("dependency")]
        owner_abci = o[5] == "component:abci"
        if not (owner_abci or fp_abci):
            if va in old:
                comp = ",".join(sorted({w.get("component", "") for w in ws}))
                dep = ",".join(sorted({w.get("dependency") or "" for w in ws}))
                dropped.append([o[0], o[1], o[2], o[5] or "unknown", o[4], o[6], comp, dep])
            continue
        basis = "owner+registry" if owner_abci and fp_abci else ("owner" if owner_abci else "registry")
        if ws and not fp_abci:
            reg_state = "other:" + ",".join(sorted({w.get("component", "") + ("/" + w["dependency"] if w.get("dependency") else "") for w in ws}))
        else:
            reg_state = "abci" if fp_abci else "none"
        rows.append([o[0], o[1], o[2], basis, o[4], o[6], reg_state, "1" if va in old else "0"])
    return rows, dropped


def summary(rows, dropped):
    def tally(sel):
        sel = list(sel)
        return {"functions": len(sel), "bytes": sum(int(r[2]) for r in sel)}
    out = {
        "inventory": tally(rows),
        "compared_abci": tally(r for r in rows if r[6] == "abci"),
        "registered_elsewhere": tally(r for r in rows if r[6].startswith("other:")),
        "uncompared": tally(r for r in rows if r[6] == "none"),
        "by_basis": {k: tally(r for r in rows if r[3] == k) for k in ("owner+registry", "owner", "registry")},
        "owner_class": {k: tally(r for r in rows if r[4] == k) for k in sorted({r[4] for r in rows})},
        "uncompared_owner_class": {k: tally(r for r in rows if r[6] == "none" and r[4] == k) for k in sorted({r[4] for r in rows})},
        "old_inventory_kept": tally(r for r in rows if r[7] == "1"),
        "old_inventory_dropped": tally(dropped),
        "dropped_by_owner": dict(Counter(r[3].split(":")[0] if r[3] != "unknown" else "unknown" for r in dropped).most_common()),
    }
    return out


def write_tsv(path, header, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def read_tsv(path):
    with open(path) as f:
        return [r for r in csv.reader(f, delimiter="\t")][1:]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="write inventory.tsv, dropped.tsv and summary.json")
    args = ap.parse_args(argv)
    rows, dropped = build(owners(), registry(), old_inventory())
    s = summary(rows, dropped)
    if args.write:
        write_tsv(HERE / "inventory.tsv", HEADER, rows)
        write_tsv(HERE / "dropped.tsv", DROP_HEADER, dropped)
        (HERE / "summary.json").write_text(json.dumps(s, indent=1, sort_keys=True) + "\n")
    print(json.dumps(s, indent=1, sort_keys=True))
    if not args.write:
        same = read_tsv(HERE / "inventory.tsv") == rows and read_tsv(HERE / "dropped.tsv") == dropped
        print("matches committed tables:", same)
        return 0 if same else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
