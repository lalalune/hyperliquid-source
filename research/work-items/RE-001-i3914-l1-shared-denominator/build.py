"""l1-shared function inventory: the live registry joined with the RE-001 owner table.

Usage (repo root): python3 research/work-items/RE-001-i3914-l1-shared-denominator/build.py [--write]
Without --write it rebuilds and compares with the committed inventory.tsv and summary.json.
"""
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
COMP = "l1-shared"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402


def load_owners():
    with gzip.open(OWNERS, "rt") as fh:
        head = fh.readline().rstrip("\n").split("\t")
        for line in fh:
            row = dict(zip(head, line.rstrip("\n").split("\t")))
            yield int(row["start_va"], 16), row


def build():
    reg = bp.load_registry(ROOT)
    live = {}
    for w in reg["windows"]:
        if w.get("target") == "node115" and w.get("comparison_mode", "offset-aligned") == "offset-aligned":
            live.setdefault(w["start"], []).append(w)
    owners = dict(load_owners())
    starts = set()
    for va, row in owners.items():
        if row["owner"] == "component:" + COMP:
            starts.add(va)
    for va, ws in live.items():
        if any(w["component"] == COMP for w in ws):
            starts.add(va)
    rows = []
    for va in sorted(starts):
        o = owners.get(va)
        ws = live.get(va, [])
        mine = [w for w in ws if w["component"] == COMP]
        w = mine[0] if mine else (ws[0] if ws else None)
        size = int(o["size"]) if o else w["end"] - w["start"]
        owner = o["owner"] if o else "absent"
        dep = (w or {}).get("dependency", "")
        if w is not None and w["end"] - w["start"] != size:
            state = "extent-mismatch"
        elif owner != "component:" + COMP:
            state = "registered-here-owned-elsewhere"
        elif dep:
            state = "registered-with-dependency-tag"
        elif w is not None and w["component"] != COMP:
            state = "owned-here-registered-elsewhere"
        elif o["class"] == "proved":
            state = "proved-compared" if w else "proved-uncompared"
        else:
            state = "lead-compared" if w else "lead-uncompared"
        rows.append({
            "start": "%#x" % va, "size": size, "state": state,
            "owner_class": o["class"] if o else "", "owner": owner, "rule": o["rule"] if o else "",
            "window": w["id"] if w else "", "registered_component": w["component"] if w else "",
            "dependency": dep,
        })
    summary = {}
    for r in rows:
        s = summary.setdefault(r["state"], {"functions": 0, "bytes": 0})
        s["functions"] += 1
        s["bytes"] += r["size"]
    first_party = [r for r in rows if r["state"] in ("proved-compared", "proved-uncompared", "lead-compared", "lead-uncompared", "owned-here-registered-elsewhere")]
    proved = [r for r in first_party if r["owner_class"] == "proved"]
    out = {
        "component": COMP,
        "owners_table": "research/work-items/RE-001-node115-function-owners/owners.tsv.gz",
        "owners_table_sha256": bp.digest(OWNERS.read_bytes()),
        "states": dict(sorted(summary.items())),
        "first_party_lower_bound": {"functions": len(proved), "bytes": sum(r["size"] for r in proved)},
        "first_party_upper_bound": {"functions": len(first_party), "bytes": sum(r["size"] for r in first_party)},
        "open_leads": {"functions": len(first_party) - len(proved), "bytes": sum(r["size"] for r in first_party) - sum(r["size"] for r in proved)},
    }
    cols = list(rows[0])
    tsv = "\t".join(cols) + "\n" + "".join("\t".join(str(r[c]) for c in cols) + "\n" for r in rows)
    return tsv, json.dumps(out, indent=2) + "\n"


def main():
    tsv, summ = build()
    if "--write" in sys.argv:
        (PACKET / "inventory.tsv").write_text(tsv)
        (PACKET / "summary.json").write_text(summ)
    else:
        assert (PACKET / "inventory.tsv").read_text() == tsv, "inventory.tsv differs from a rebuild"
        assert (PACKET / "summary.json").read_text() == summ, "summary.json differs from a rebuild"
    print(summ, end="")


if __name__ == "__main__":
    main()
