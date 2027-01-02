"""Owned function inventory of the foundation module for node #115.

Inputs (all in the repository): the RE-001 owner table (owners.tsv.gz), the base-only panic Location list of
RE-001-node115-fde-component-ownership, the RE-001 mapped inventory, and the byte-window registry.

    inventory.py --write     classify against the live registry and write the snapshot files
    inventory.py --check     recompute from registry.tsv (the registry snapshot) and compare with the files
    inventory.py --live      report rows whose registration changed since the snapshot (never fails)
    inventory.py --self-test check plus negative controls
    callers.py --write       refresh callers.tsv (direct callers, decoded from the image) before --write
"""
import collections
import csv
import gzip
import io
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OWNERS = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
LOCATIONS = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/location-functions.tsv"
CALLERS = HERE / "callers.tsv"
MAPPED = ROOT / "research/work-items/RE-001-node115-foundation-mapped-inventory/inventory.tsv"
COMPONENT = "component:foundation"
NOT_COUNTED = ("registered_elsewhere", "owner-elsewhere", "lead-elsewhere", "unknown")
COLUMNS = ["start_va", "end_va", "size", "class", "rule", "evidence", "registered_id", "sources"]


def is_counted(cls):
    return cls not in NOT_COUNTED


def read_tsv(path):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream, delimiter="\t", quoting=csv.QUOTE_NONE))


def live_registry():
    sys.path.insert(0, str(ROOT / "tools"))
    from byte_progress import load_registry
    out = {}
    for w in load_registry(ROOT)["windows"]:
        if w["target"] == "node115":
            owner = "dependency:" + w["dependency"] if "dependency" in w else w["component"]
            out[w["start"]] = (w["id"], owner)
    return out


def universe(owners):
    """Functions that any foundation source names: owner table, base-only Locations, mapped inventory."""
    sources = collections.defaultdict(set)
    for r in owners.values():
        if r["owner"] == COMPONENT:
            sources[int(r["start_va"], 16)].add("owner-table")
    base_only = set()
    for r in read_tsv(LOCATIONS):
        if r["components"] == "foundation":
            start = int(r["start_va"], 16)
            base_only.add(start)
            sources[start].add("base-location")
    for r in read_tsv(MAPPED):
        sources[int(r["start_va"], 16)].add("mapped-inventory")
    return sources, base_only


def read_callers():
    return {int(r["start_va"], 16): [int(c, 16) for c in r["callers"].split()] for r in read_tsv(CALLERS)}


def caller_owner(start, callers, registry):
    """The one first-party component that every direct caller is registered to, if it is not foundation."""
    cs = callers.get(start, [])
    owners = {registry[c][1] if c in registry else "" for c in cs}
    if cs and len(owners) == 1:
        (x,) = owners
        if x and x != "foundation" and not x.startswith("dependency:"):
            return x, len(cs)
    return None


def classify(owners, sources, base_only, registry, callers):
    rows = []
    for start in sorted(sources):
        o = owners[start]
        reg_id, reg_owner = registry.get(start, ("", ""))
        if reg_id and reg_owner == "foundation":
            cls = "registered"
        elif reg_id:
            cls = "registered_elsewhere"
        elif o["class"] == "proved" and o["owner"] == COMPONENT:
            cls = "proved-" + o["rule"]
        elif o["class"] == "proved":
            cls = "owner-elsewhere"
        elif start in base_only:
            cls = "base-location"
        elif o["class"] == "lead" and o["owner"] == COMPONENT and caller_owner(start, callers, registry):
            cls = "lead-elsewhere"
            x, n = caller_owner(start, callers, registry)
            owner_note = "all %d direct callers registered %s" % (n, x)
        elif o["class"] == "lead" and o["owner"] == COMPONENT:
            cls = "lead-" + o["rule"]
        elif o["class"] == "lead":
            cls = "lead-elsewhere"
        else:
            cls = "unknown"
        if not cls == "lead-elsewhere" or o["owner"] != COMPONENT:
            owner_note = o["owner"] if o["owner"] != COMPONENT else ""
        evidence = "; ".join(x for x in (owner_note, o["evidence"], reg_owner if cls == "registered_elsewhere" else "") if x)
        rows.append({"start_va": o["start_va"], "end_va": o["end_va"], "size": o["size"], "class": cls,
                     "rule": o["class"] + "/" + o["rule"], "evidence": evidence.replace("\t", " "),
                     "registered_id": reg_id, "sources": ",".join(sorted(sources[start]))})
    return rows


def render(rows):
    buf = io.StringIO()
    writer = csv.DictWriter(buf, COLUMNS, delimiter="\t", lineterminator="\n", quoting=csv.QUOTE_NONE)
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def summary(rows):
    counts = collections.Counter(r["class"] for r in rows)
    sizes = collections.Counter()
    for r in rows:
        sizes[r["class"]] += int(r["size"])
    counted = [r for r in rows if is_counted(r["class"])]
    return {"functions": len(rows), "bytes": sum(int(r["size"]) for r in rows),
            "counted_functions": len(counted), "counted_bytes": sum(int(r["size"]) for r in counted),
            "classes": {k: [counts[k], sizes[k]] for k in sorted(counts)},
            "replaces_scope_of": ["RE-001-node115-foundation-mapped-inventory"]}


def build(registry):
    owners = {int(r["start_va"], 16): r for r in read_tsv(OWNERS)}
    sources, base_only = universe(owners)
    callers = read_callers()
    rows = classify(owners, sources, base_only, registry, callers)
    counted = [r for r in rows if is_counted(r["class"])]
    others = [r for r in rows if not is_counted(r["class"])]
    keep = {int(r["start_va"], 16) for r in rows if r["registered_id"]}
    keep |= {c for r in rows if r["rule"].startswith("lead/") for c in callers.get(int(r["start_va"], 16), [])}
    snap = sorted((s, registry[s][0]) for s in keep if s in registry)
    snapshot = "start_va\tregistered_id\towner\n" + "".join(
        f"0x{s:x}\t{i}\t{registry[s][1]}\n" for s, i in snap)
    return {"inventory.tsv": render(counted), "candidates.tsv": render(others), "registry.tsv": snapshot,
            "records.json": json.dumps(summary(rows), indent=1) + "\n"}


def snapshot_registry():
    return {int(r["start_va"], 16): (r["registered_id"], r["owner"]) for r in read_tsv(HERE / "registry.tsv")}


def check(files):
    bad = [name for name, text in files.items() if (HERE / name).read_text(encoding="utf-8") != text]
    if bad:
        raise SystemExit("mismatch: " + ", ".join(bad))
    print("check ok:", json.dumps({k: v for k, v in json.loads(files["records.json"]).items() if k != "classes"}))


def main(argv):
    mode = argv[1] if len(argv) > 1 else "--check"
    if mode == "--write":
        files = build(live_registry())
        for name, text in files.items():
            (HERE / name).write_text(text, encoding="utf-8")
        print(json.dumps(json.loads(files["records.json"]), indent=1))
    elif mode in ("--check", "--self-test"):
        snap = snapshot_registry()
        files = build(snap)
        check(files)
        if mode == "--self-test":
            first = next(iter(sorted(snap)))
            moved = dict(snap)
            moved[first] = (snap[first][0], "exchange")
            if not (build(moved)["inventory.tsv"] != files["inventory.tsv"]):
                raise AssertionError("moved window not noticed")
            dropped = dict(snap)
            del dropped[first]
            if not (build(dropped)["registry.tsv"] != files["registry.tsv"]):
                raise AssertionError("dropped window not noticed")
            row = next(r for r in read_tsv(HERE / "candidates.tsv") if "direct callers registered" in r["evidence"])
            s = int(row["start_va"], 16)
            back = dict(snap)
            for c in read_callers()[s]:
                back[c] = (snap[c][0], "foundation")
            if not (row["start_va"] in build(back)["inventory.tsv"]):
                raise AssertionError("caller rule not noticed")
            print("self-test ok: 3 negative controls fail as expected")
    elif mode == "--live":
        snap, live = snapshot_registry(), live_registry()
        rows = read_tsv(HERE / "inventory.tsv") + read_tsv(HERE / "candidates.tsv")
        changed = [r["start_va"] for r in rows if snap.get(int(r["start_va"], 16)) != live.get(int(r["start_va"], 16))]
        print(f"{len(changed)} of {len(rows)} rows changed registration since the snapshot", " ".join(changed[:20]))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
