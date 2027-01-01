#!/usr/bin/env python3
"""RE-002 (#3929): Reconstruct node #115 vendored-crate references across eight
zforks/vendor/rmp-serde RE-002 censuses from reserved peer compiler matches.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PEER = HERE.parent / "RE-002-node115-sysroot-peer-relocations/rebuild.py"
ALGORITHM = "6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d"
if sha256(PEER.read_bytes()).hexdigest() != ALGORITHM:
    raise ValueError("peer reconstruction algorithm changed")
peer = runpy.run_path(str(PEER))
NODE, require, digest, pinned, lines = (
    peer[k] for k in ("NODE", "require", "digest", "pinned", "lines")
)

INPUTS = [
    ("RE-002-node115-ser-encode-wave14-census", "census.json", "windows"),
    ("RE-002-node115-rmp-serde-opaque-containers-census", "census.json", "windows"),
    ("RE-002-node115-rust-tls-runtime-census", "census.json", "records"),
    ("RE-002-node115-thinlto-wave4-census", "census.json", "records"),
    ("RE-002-node115-thinlto-wave3-census", "census.json", "records"),
    ("RE-002-node115-wave13-monomorph-census", "census.json", "windows"),
]

PACKET_REL = "research/work-items/RE-002-i3929-vendor-wave3-peer-relocations"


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
            if not w or w["source"]["path"] != binary or not w.get("relocations"):
                continue
            # Strictly vendored-crates only (non-overlapping with sysroot work).
            if w.get("dependency") != "vendored-crates":
                continue
            n = r["end"] - a
            off = r.get("source_offset", r.get("source_body_offset"))
            src = blob[off:off + n]
            require(
                w["end"] == frames[a]["end"] == r["end"]
                and a not in rows
                and w["target_body_sha256"] == r.get("target_body_sha256", w["target_body_sha256"])
                and w["source"]["offset"] == off
                and w["source"]["encoding"] == "binary"
                and len(src) == n
                and digest(src) == w["source"]["body_sha256"] == r["source_body_sha256"]
                and w["relocations"] == dict(path=path, pointer=[key, i, "relocations"]),
                f"original evidence at {a:#x}",
            )
            fields, shape, end, ok = [], [], 0, True
            for f in r["relocations"]:
                k, pos = f.get("kind", f.get("type")), f["offset"]
                if k not in (2, 4, 9) or f.get("width", 4) != 4 or pos < end or src[pos:pos + 4] != bytes(4):
                    ok = False
                    break
                end = pos + 4
                fields.append(dict(offset=pos, width=4, kind=k, addend=f["addend"]))
                shape.append((pos, k, f["addend"]))
            if not ok or not shape:
                continue
            groups[src, tuple(shape)].append(a)
            raw[a] = src
            rows[a] = dict(end=r["end"], target_body_sha256=w["target_body_sha256"], relocations=fields)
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
            if (
                f["kind"] == 4
                and 0 < abs(x - b) < 4096
                and x in frames
                and y in frames
                and frames[x]["end"] - x == frames[y]["end"] - y
            ):
                local.append([a, b, f["offset"], ds[i], x, y, frames[x]["end"] - x])
                ds[i] = y
        plans[a] = tuple(ds)
    return local


def build_delta(registered, previous, placed_sha, comparison_sha):
    windows = []
    for idx, r in enumerate(registered):
        prior = previous[r["prior_index"]]
        entry = {
            "id": prior["id"],
            "label": prior["label"],
            "component": prior["component"],
            "dependency": prior["dependency"],
            "target": prior["target"],
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": r["source_offset"],
                "length": r["end"] - r["start"],
                "body_sha256": r["source_body_sha256"],
            },
            "source_kind": "peer-relocation vendored-crate placement",
            "boundary_basis": (
                "Complete source section and node #115 FDE; placed fields predicted from "
                "held-out peer templates and unwind-matched local calls prior to comparison."
            ),
            "evidence": f"{PACKET_REL}/comparison.json",
            "relocations": (
                {
                    "path": f"{PACKET_REL}/comparison.json",
                    "pointer": ["records", idx, "relocations"],
                }
                if r["relocations"]
                else None
            ),
            "prior_candidate": prior,
        }
        windows.append(entry)
    return {
        "schema_version": 1,
        "issue": 3929,
        "packet": PACKET_REL,
        "target_sha256": NODE,
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": comparison_sha,
            f"{PACKET_REL}/placed.bin": placed_sha,
        },
        "windows": windows,
    }


def rebuild(base):
    base_raw = base.read_bytes()
    doc = _load_sharded_registry(ROOT, base)
    registry = {w["start"]: w for w in doc["windows"] if w["target"] == "node115"}
    node = pinned(ROOT / "artifacts/node/115/hl-node", NODE)
    secs = peer["sections"](node)
    frames = {f["start"]: f for f in peer["fde_extents"](node)[1] if f["section"] == ".text"}
    groups, rows, raw, sources = inputs(registry, doc["evidence_sha256"], frames)
    peers = peer["partition"](groups, set(rows))

    def captured(a):
        body = peer["read_va"](node, secs, a, rows[a]["end"] - a, True)
        require(digest(body) == rows[a]["target_body_sha256"], "target body")
        return body

    witnesses = {
        a: peer["decode_witness"](a, captured(a), raw[a], rows[a]["relocations"])
        for a in sorted(rows.keys() - peers.keys())
    }
    plans, translations = peer["proposals"](groups, peers, rows, witnesses)
    local = near_calls(plans, rows, peers, witnesses, frames)
    require(plans.keys() == peers.keys(), "plan incomplete")
    print(
        len(groups), "templates,",
        len(witnesses), "outside functions,",
        len(set(peers.values())), "direct peers,",
        len(translations), "region keys,",
        len(local), "local calls",
    )
    print(len(plans), "plans frozen before comparison")
    stats, counts, records, previous, placed, rejected = peer["compare"](
        rows, raw, peers, witnesses, plans, captured, registry, frames
    )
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

    witness_rows = [
        [a, frames[a]["fde"], rows[a]["target_body_sha256"], refs]
        for a, refs in witnesses.items()
    ]
    unchanged = [r for r in records if r["prior_index"] is None]
    registered = []
    for r in records:
        if r["prior_index"] is not None:
            r_copy = dict(r)
            r_copy["sha256"] = r["source_body_sha256"]
            registered.append(r_copy)

    report = dict(
        target_sha256=NODE,
        input_registry_sha256=digest(base_raw),
        sources=sources,
        algorithm_sha256=ALGORITHM,
        placed_sha256=digest(placed),
        rejected_sha256=digest(rejected),
        region_cuts=peer["CUTS"],
        stats=stats,
        counts=counts,
        totals={k: dict(v) for k, v in sorted(totals.items())},
        local_calls=local,
    )
    header = json.dumps(report, indent=2, sort_keys=True)[:-2].encode()
    comparison_bytes = (
        header
        + b',\n  "witnesses": [\n'
        + lines(witness_rows)
        + b'\n  ],\n  "translations": [\n'
        + lines(translations)
        + b'\n  ],\n  "records": [\n'
        + lines(registered)
        + b'\n  ],\n  "unchanged": [\n'
        + lines(unchanged)
        + b"\n  ]\n}\n"
    )
    delta = build_delta(registered, previous, digest(placed), digest(comparison_bytes))
    return {
        "placed.bin": placed,
        "rejected.bin": rejected,
        "comparison.json": comparison_bytes,
    }, delta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, default=ROOT / "research/byte-windows.json")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--delta", type=Path)
    args = parser.parse_args()
    outputs, delta = rebuild(args.registry)
    for name, data in outputs.items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "replay differs at " + name)
        print(digest(data), name)
    if args.delta:
        args.delta.parent.mkdir(parents=True, exist_ok=True)
        args.delta.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n")
        print("Wrote delta:", args.delta, f"({len(delta['windows'])} windows)")


if __name__ == "__main__":
    main()
