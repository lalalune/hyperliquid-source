#!/usr/bin/env python3
"""Place compiled data objects of node #115 that functions of assets read. Static; nothing is executed.

compiled.json holds unmodified compiler output of the builds in steps.tsv: the complete body and relocations of each matched function ("owners") and the
complete input section, mergeable entry or string entry of each object they name. The replay is that of RE-008-node115-staking-data-objects/place.py.
  place.py --write      replay compiled.json and store records.json, placed.bin and shard.json (objects that other shards hold are left out)
  place.py --check      the same, compare with the stored files and with the registered shard, then corruption controls
New code, MIT.
"""
import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-node115-staking-data-objects"))
import place as S  # noqa: E402

NAME = "RE-004-node115-assets-data-objects"
PACKET = "research/work-items/" + NAME
SHARD = "research/data-windows/five-assets-1225-data.json"
MINE = "node115-assets-data-"


def windows():
    """Ranges of every data window that is not of this packet."""
    reg = S.bp.load_registry(S.ROOT, S.INDEX)
    return sorted((w["address"], w["address"] + w["size"]) for w in reg["data_windows"] if w["target"] == "node115" and not w["id"].startswith(MINE))


def rows(records, payload):
    owners = json.loads((HERE / "owners.json").read_text()) if (HERE / "owners.json").is_file() else {}
    out = S.shard_rows(records, payload, PACKET + "/records.json")
    for w in out:
        own = owners.get(hex(w["address"]), {"component": "assets"})
        w["id"] = MINE + "%x" % w["address"]
        w["component"] = own["component"]
        w.pop("dependency", None)
        if own.get("dependency"):
            w["dependency"] = own["dependency"]
        w["source"]["path"] = PACKET + "/placed.bin"
    return out


def refused(change, doc, node):
    """One changed copy of compiled.json must not replay."""
    bad = copy.deepcopy(doc)
    change(bad)
    try:
        for va, o in bad["owners"].items():
            S.check_owner(node, int(va), o)
        for x in bad["objects"]:
            S.place(node, bad["owners"], x, bad["objects"])
    except ValueError:
        return True
    return False


def flip(text):
    return "%02x" % (int(text[:2], 16) ^ 1) + text[2:]


def controls(doc, node):
    o = next(iter(doc["owners"].values()))
    x = next(x for x in doc["objects"] if x["users"] and not x["links"] and not x["cells"])
    t = next(x for x in doc["objects"] if x["cells"])
    p = next(x for x in doc["objects"] if x["links"])
    first = lambda d, y: next(z for z in d["objects"] if z["start"] == y["start"])  # noqa: E731
    tests = [("one bit of a matched function", lambda d: d["owners"][next(iter(d["owners"]))].update(raw=flip(o["raw"]))),
             ("one bit of a literal", lambda d: first(d, x).update(raw=flip(x["raw"]))),
             ("a literal one byte later", lambda d: first(d, x).update(start=x["start"] + 1)),
             ("one jump table label", lambda d: first(d, t)["cells"][0].__setitem__(1, t["cells"][0][1] + 1)),
             ("one pointer target", lambda d: first(d, p)["links"][0].__setitem__(2, p["links"][0][2] + 8))]
    for what, change in tests:
        S.require(refused(change, doc, node), "control not refused: " + what)
        print("control refused:", what)


def main():
    S.HERE = HERE
    if sys.argv[1:] not in (["--check"], ["--write"]):
        raise SystemExit(__doc__)
    write = sys.argv[1] == "--write"
    node, doc, out = S.replay()
    if write:
        taken, keep, last = windows(), set(), 0
        for x, _, _ in out:
            a, b = x["start"], x["start"] + x["size"]
            if a >= last and not any(lo < b and a < hi for lo, hi in taken):
                keep.add(a)
                last = b
    else:
        keep = {r["va"] for r in json.loads((HERE / "records.json").read_text())["records"]}
    records, payload = S.build(node, doc, out, keep)
    text = json.dumps(dict(target_sha256=S.SHA256, records=records, pointer_tables=S.pointer_tables(out)), indent=1, sort_keys=True) + "\n"
    shard = json.dumps(dict(schema_version=1, windows=[], data_windows=rows(records, payload)), indent=1, sort_keys=True) + "\n"
    if write:
        (HERE / "records.json").write_text(text)
        (HERE / "placed.bin").write_bytes(payload)
        (S.ROOT / SHARD).write_text(shard)
    S.require((HERE / "records.json").read_text() == text and (HERE / "placed.bin").read_bytes() == payload, "stored records differ")
    S.require((S.ROOT / SHARD).read_text() == shard, "stored shard differs")
    print("target", S.SHA256)
    frames = json.loads((HERE / "unwind.json").read_text())
    S.check_unwind(frames)
    print("unwind records:", ", ".join(f"{r['start']:#x} {r['result']}" for r in frames))
    print(f"{len(doc['owners'])} matched functions, {sum(o['size'] for o in doc['owners'].values())} bytes, all equal outside relocation fields")
    print(f"{len(out)} compiled objects placed and equal, {len(records)} registered here, {len(payload)} bytes")
    print(f"{len(S.pointer_tables(out))} pointer tables checked against .rela.dyn, not registered (no comparable byte)")
    kinds = {}
    for r in records:
        c = kinds.setdefault(r["kind"], [0, 0, 0])
        c[0] += 1
        c[1] += r["size"]
        c[2] += len(r["relocations"])
    for k, c in sorted(kinds.items()):
        print(f"  {k}: {c[0]} objects, {c[1]} bytes, {c[2]} RELATIVE slots")
    want = [int(t, 16) for t in json.loads((HERE / "wanted.json").read_text())]
    left = [hex(t) for t in want if not any(x["start"] <= t < x["start"] + x["size"] for x, _, _ in out)]
    print(f"{len(want)} wanted addresses, {len(want) - len(left)} covered; not covered:", " ".join(left) or "none")
    controls(doc, node)


if __name__ == "__main__":
    main()
