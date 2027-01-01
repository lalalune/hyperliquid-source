"""Reconstruct node #115 core and alloc references from reserved compiler matches."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = "85c66545713dc0c661723fcea741b3019fa27a585923747f80d8f6cb389a5998"
PEER = HERE.parent / "RE-002-node115-sysroot-peer-relocations/rebuild.py"
ALGORITHM = "6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d"
if sha256(PEER.read_bytes()).hexdigest() != ALGORITHM:
    raise ValueError("peer reconstruction changed")
peer = runpy.run_path(str(PEER))
NODE, require, digest, pinned, lines = (peer[k] for k in ("NODE", "require", "digest", "pinned", "lines"))
INPUTS = [
    ("RE-001-node115-wave20-unattributed-a-census", "windows.json", "records"),
    ("RE-001-node115-wave20-unattributed-b-census", "windows.json", "records"),
    ("RE-002-node115-collections-monomorph-census", "census.json", "windows"),
    ("RE-002-node115-btree-layout-census", "census.json", "records"),
    ("RE-002-node115-sysroot-generics-census", "census.json", "records"),
]


def inputs(registry, pins, frames):
    groups, rows, raw, sources = defaultdict(list), {}, {}, {}
    for directory, filename, key in INPUTS:
        folder = (HERE.parent / directory).relative_to(ROOT)
        path, binary = str(folder / filename), str(folder / "bodies.bin")
        sources.update({name: pins[name] for name in (path, binary)})
        data = json.loads(pinned(ROOT / path, pins[path]))
        blob = pinned(ROOT / binary, pins[binary])
        require((data.get("target_sha256") or data["target"]["sha256"]) == NODE, "wrong target")
        for i, r in enumerate(data[key]):
            a = r["start"]
            w = registry.get(a)
            if not w or w["source"]["path"] != binary or not w["relocations"]:
                continue
            if w.get("dependency") not in ("rust-alloc", "rust-core"):
                continue
            n = r["end"] - a
            off = r.get("source_offset", r.get("source_body_offset"))
            src = blob[off:off+n]
            require(w["component"] == "foundation" and w["source_kind"] == "sysroot-crate rebuild"
                    and w["end"] == frames[a]["end"] == r["end"] and a not in rows
                    and w["target_body_sha256"] == r.get("target_body_sha256", w["target_body_sha256"])
                    and w["source"]["offset"] == off and w["source"]["encoding"] == "binary"
                    and len(src) == n and digest(src) == w["source"]["body_sha256"] == r["source_body_sha256"]
                    and w["relocations"] == dict(path=path, pointer=[key, i, "relocations"]),
                    f"original evidence at {a:#x}")
            fields, shape, end = [], [], 0
            for f in r["relocations"]:
                k, pos = f.get("kind", f.get("type")), f["offset"]
                require(k in (2, 4, 9) and f["width"] == 4 and pos >= end and src[pos:pos+4] == bytes(4),
                        "unexpected compiler field")
                end = pos + 4
                fields.append(dict(offset=pos, width=4, kind=k, addend=f["addend"]))
                shape.append((pos, k, f["addend"]))
            if not shape:
                require(digest(src) == w["target_body_sha256"], "missing relocations")
                continue
            groups[src, tuple(shape)].append(a)
            raw[a] = src
            rows[a] = dict(end=r["end"], target_body_sha256=w["target_body_sha256"], relocations=fields)
    require(len(rows) == 2721, "input count")
    starts = sorted(rows)
    require(all(rows[a]["end"] <= b for a, b in zip(starts, starts[1:])), "overlap")
    return groups, rows, raw, sources


def near_calls(plans, rows, peers, witnesses, frames):
    """Carry over a local call distance only between matching unwind layouts."""
    local = []
    for a, b in sorted(peers.items()):
        ds = list(plans[a])
        for i, (f, x) in enumerate(zip(rows[a]["relocations"], witnesses[b], strict=True)):
            y = a + x - b
            if (f["kind"] == 4 and 0 < abs(x-b) < 4096 and x in frames and y in frames
                    and frames[x]["end"] - x == frames[y]["end"] - y):
                local.append([a, b, f["offset"], ds[i], x, y, frames[x]["end"] - x])
                ds[i] = y
        plans[a] = tuple(ds)
    return local


def rebuild(base):
    doc = json.loads(pinned(base, BASE))
    registry = {w["start"]: w for w in doc["windows"] if w["target"] == "node115"}
    node = pinned(ROOT / "artifacts/node/115/hl-node", NODE)
    secs = peer["sections"](node)
    frames = {f["start"]: f for f in peer["fde_extents"](node)[1] if f["section"] == ".text"}
    groups, rows, raw, sources = inputs(registry, doc["evidence_sha256"], frames)
    peers = peer["partition"](groups, set(rows))

    def captured(a):
        body = peer["read_va"](node, secs, a, rows[a]["end"]-a, True)
        require(digest(body) == rows[a]["target_body_sha256"], "target body")
        return body

    witnesses = {a: peer["decode_witness"](a, captured(a), raw[a], rows[a]["relocations"])
                 for a in sorted(rows.keys() - peers.keys())}
    plans, translations = peer["proposals"](groups, peers, rows, witnesses)
    local = near_calls(plans, rows, peers, witnesses, frames)
    require(plans.keys() == peers.keys(), "plan incomplete")
    print(len(groups), "templates,", len(witnesses), "outside functions,", len(set(peers.values())),
          "direct peers,", len(translations), "region keys,", len(local), "local calls")
    print(len(plans), "plans frozen before comparison")
    stats, counts, records, previous, placed, rejected = peer["compare"](
        rows, raw, peers, witnesses, plans, captured, registry, frames)
    totals = defaultdict(Counter)
    for r in records:
        w = registry[r["start"]]
        t = totals[w["source"]["path"].split("/")[-2]]
        t["attempted"] += 1
        t["registered"] += r["prior_index"] is not None
        t["full"] += not r["relocations"]
        t["full_bytes"] += 0 if r["relocations"] else r["end"] - r["start"]
        t["gain"] += r["raw_equal_bytes"] - r["before_raw_equal_bytes"]
    for part in (stats, counts, totals):
        print(json.dumps(part, sort_keys=True))
    witness_rows = [[a, frames[a]["fde"], rows[a]["target_body_sha256"], refs]
                    for a, refs in witnesses.items()]
    # Only new placements are census claims. Preserve all unchanged trials separately.
    unchanged = [r for r in records if r["prior_index"] is None]
    registered = [r for r in records if r["prior_index"] is not None]
    report = dict(target_sha256=NODE, input_registry_sha256=BASE, sources=sources, algorithm_sha256=ALGORITHM,
                  placed_sha256=digest(placed), rejected_sha256=digest(rejected), region_cuts=peer["CUTS"],
                  stats=stats, counts=counts, totals=totals, local_calls=local)
    header = json.dumps(report, indent=2, sort_keys=True)[:-2].encode()
    return {"placed.bin": placed, "rejected.bin": rejected,
            "previous.json": b"[\n" + lines(previous) + b"\n]\n",
            "comparison.json": header + b',\n  "witnesses": [\n' + lines(witness_rows)
            + b'\n  ],\n  "translations": [\n' + lines(translations)
            + b'\n  ],\n  "records": [\n' + lines(registered)
            + b'\n  ],\n  "unchanged": [\n' + lines(unchanged) + b'\n  ]\n}\n'}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in rebuild(args.registry).items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "replay differs at " + name)
        print(digest(data), name)
