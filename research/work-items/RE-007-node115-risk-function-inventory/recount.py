"""recount.py: count the inventory rows that registered node115 windows now cover.

Reads inventory.tsv (this packet), research/byte-windows.json and research/byte-windows/*.json.
A function counts as covered when a registered node115 window starts at its start_va.
Prints one line per inventory status. With --write it also rewrites recount.tsv (one row per uncovered confirmed or
lead function); recount.tsv is pinned in MANIFEST.sha256, so rebind the digest after --write.
Run from the repository root: python3 research/work-items/RE-007-node115-risk-function-inventory/recount.py
"""
import collections, csv, glob, json, os, sys

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))


def num(v):
    return v if isinstance(v, int) else int(v, 16)


def windows():
    idx = json.load(open(os.path.join(ROOT, "research/byte-windows.json")), object_pairs_hook=_strict_object_pairs_265_0004)
    out = list(idx.get("windows", []))
    for f in sorted(glob.glob(os.path.join(ROOT, "research/byte-windows/*.json"))):
        out += json.load(open(f), object_pairs_hook=_strict_object_pairs_265_0004).get("windows", [])
    return [w for w in out if w.get("target", "node115") == "node115"]


def main():
    by_start = {}
    for w in windows():
        by_start.setdefault(num(w["start"]), []).append(w)
    rows = list(csv.DictReader(open(os.path.join(HERE, "inventory.tsv")), delimiter="\t"))
    inv = {}
    for r in rows:
        inv[int(r["start_va"], 16)] = r
    stat = collections.defaultdict(lambda: collections.Counter())
    open_rows = []
    for a, r in sorted(inv.items()):
        size = int(r["end_va"], 16) - a
        s = r["status"]
        ws = by_start.get(a, [])
        comps = sorted({w.get("component", "?") for w in ws})
        stat[s]["functions"] += 1
        stat[s]["bytes"] += size
        if not ws:
            stat[s]["open"] += 1
            stat[s]["open_bytes"] += size
            if s.startswith("confirmed") or s.startswith("lead"):
                open_rows.append((r["start_va"], r["end_va"], size, s, r["evidence"]))
        elif comps == ["risk"]:
            stat[s]["risk"] += 1
            stat[s]["risk_bytes"] += size
        else:
            stat[s]["other"] += 1
            stat[s]["other_bytes"] += size
            stat[s]["other:" + ",".join(comps)] += 1
    risk_new = [w for a, ws in by_start.items() for w in ws if w.get("component") == "risk" and a not in inv]
    print("status\tfunctions\tbytes\tcovered_risk\tcovered_other\topen\topen_bytes")
    order = ["confirmed-type", "confirmed-location", "confirmed-registered", "lead-called-only-by-risk",
             "lead-risk-among-callers", "no-risk-evidence", "other-registered", "other-proved"]
    for s in order + sorted(set(stat) - set(order)):
        c = stat[s]
        print("\t".join([s] + [str(c[k]) for k in ("functions", "bytes", "risk", "other", "open", "open_bytes")]))
    for s in order:
        others = {k[6:]: v for k, v in stat[s].items() if k.startswith("other:")}
        if others and (s.startswith("confirmed") or s.startswith("lead")):
            print(f"  {s} covered under other components: " + ", ".join(f"{k} {v}" for k, v in sorted(others.items())))
    rb = sum(num(w["end"]) - num(w["start"]) for w in risk_new)
    print(f"risk windows registered at starts outside the inventory: {len(risk_new)} ({rb} B)")
    allrisk = [w for ws in by_start.values() for w in ws if w.get("component") == "risk"]
    ab = sum(num(w["end"]) - num(w["start"]) for w in allrisk)
    print(f"risk windows in the registry: {len(allrisk)} ({ab} B)")
    if "--write" not in sys.argv[1:]:
        print(f"open confirmed and lead functions: {len(open_rows)} ({sum(r[2] for r in open_rows)} B); pass --write to rewrite recount.tsv")
        return 0
    with open(os.path.join(HERE, "recount.tsv"), "w") as f:
        f.write("start_va\tend_va\tbytes\tstatus\tevidence\n")
        for row in open_rows:
            f.write("\t".join(str(x) for x in row) + "\n")
    print(f"open confirmed and lead functions written to recount.tsv: {len(open_rows)} ({sum(r[2] for r in open_rows)} B)")


if __name__ == "__main__":
    sys.exit(main())
