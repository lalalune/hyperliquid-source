#!/usr/bin/env python3
"""RE-002 (#3929): Reconstruct node #115 Rust sysroot (core/alloc/std) references
across 15 unlinked binary/hex sysroot censuses and packets from disjoint held-out peers.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy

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

TARGET_DEPS = frozenset({"rust-core", "rust-alloc", "rust-std", "compiler-builtins"})

# Eligible unlinked sysroot censuses/packets (strictly disjoint from i3929-audit's
# 5 vendored censuses in #37 and from wave20-consolidation's frozen promoted counts):
ELIGIBLE_INPUTS = [
    ("RE-002-node115-wave13-monomorph-census", "census.json", "windows", "bodies.bin", "binary"),
    ("RE-002-node115-rust-vendor-wave8-census", "census.json", "records", "bodies.bin", "binary"),
    ("RE-002-node115-rust-vendor-wave7-census", "census.json", "records", "bodies.bin", "binary"),
    ("RE-002-node115-rust-tls-runtime-census", "census.json", "records", "bodies.bin", "binary"),
    ("RE-002-node115-thinlto-wave4-census", "census.json", "records", "bodies.bin", "binary"),
    ("RE-002-node115-rust-vendor-wave5-census", "census.json", "records", "bodies.bin", "binary"),
    ("RE-002-node115-rust-vendor-wave6-census", "census.json", "records", "bodies.bin", "binary"),
    ("RE-001-node115-foundation-map-search", "records.json", "records", "rebuilt.hex", "hex"),
    ("RE-001-node115-foundation-map-promotion", "records.json", "records", "rebuilt.hex", "hex"),
    ("RE-001-node115-foundation-map-helpers", "records.json", "records", "rebuilt.hex", "hex"),
    ("RE-001-node115-foundation-map-demotion", "records.json", "records", "rebuilt.hex", "hex"),
    ("RE-001-node115-foundation-map-wide", "records.json", "records", "rebuilt.hex", "hex"),
    ("RE-001-node115-foundation-bucket-run", "records.json", "records", "rebuilt.hex", "hex"),
    ("RE-001-node115-foundation-map-lookup", "records.json", "records", "rebuilt.hex", "hex"),
    ("RE-001-node115-foundation-map-bulk", "records.json", "records", "rebuilt.hex", "hex"),
]

# Read-only outside witness censuses (never scored, never modified in byte-windows.json):
WITNESS_ONLY_INPUTS = [
    ("RE-002-node115-wave20-sysroot-mono-census", "windows.json", "records", "bodies.bin", "binary"),
    ("RE-001-node115-wave20-unattributed-b-census", "windows.json", "records", "bodies.bin", "binary"),
    ("RE-001-node115-wave20-unattributed-a-census", "windows.json", "records", "bodies.bin", "binary"),
    ("RE-002-node115-collections-monomorph-census", "census.json", "windows", "bodies.bin", "binary"),
]

MAP_REFS_REL = "research/work-items/RE-001-node115-map-function-references/comparison.json"
PACKET_REL = "research/work-items/RE-002-i3929-sysroot-peer-relocations"


def load_protected_map_refs(pins):
    raw = pinned(ROOT / MAP_REFS_REL, pins[MAP_REFS_REL])
    doc = json.loads(raw)
    require(doc["target_sha256"] == NODE, "wrong map-refs target")
    return ({r["start"] for r in doc["records"]} | {a for _, a, _ in doc["anchors"]}), pins[MAP_REFS_REL]


def inputs(registry, pins, frames):
    protected, map_refs_sha = load_protected_map_refs(pins)
    groups, rows, raw, sources = defaultdict(list), {}, {}, {MAP_REFS_REL: map_refs_sha}
    eligible = set()
    all_specs = [(d, f, k, b, e, True) for d, f, k, b, e in ELIGIBLE_INPUTS] + [
        (d, f, k, b, e, False) for d, f, k, b, e in WITNESS_ONLY_INPUTS
    ]
    for directory, filename, key, blob_name, enc, allow_eligible in all_specs:
        folder = (HERE.parent / directory).relative_to(ROOT)
        path, binary = str(folder / filename), str(folder / blob_name)
        sources.update({name: pins[name] for name in (path, binary)})
        data = json.loads(pinned(ROOT / path, pins[path]))
        blob_raw = pinned(ROOT / binary, pins[binary])
        blob = bytes.fromhex(blob_raw.decode("ascii")) if enc == "hex" else blob_raw
        target_sha = (
            data.get("target_sha256")
            or (data.get("target") or {}).get("sha256")
            or (data.get("target_binary") or {}).get("sha256")
        )
        if target_sha is not None:
            require(target_sha == NODE, f"wrong target in {path}")
        for i, r in enumerate(data[key]):
            a = r["start"]
            w = registry.get(a)
            if not w or w["target"] != "node115" or w.get("dependency") not in TARGET_DEPS:
                continue
            if w["end"] != frames.get(a, {}).get("end") or w["end"] != r["end"]:
                continue
            n = r["end"] - a
            off = r.get("source_offset", r.get("source_body_offset", 0))
            src = blob[off:off + n]
            if len(src) != n:
                continue
            fields, shape, end, ok = [], [], 0, True
            for f in r["relocations"]:
                k, pos = f.get("kind", f.get("type")), f["offset"]
                if k not in (2, 4, 9) or f.get("width", 4) != 4 or pos < end or src[pos:pos + 4] != bytes(4):
                    ok = False
                    break
                end = pos + 4
                fields.append(dict(offset=pos, width=4, kind=k, addend=f["addend"]))
                shape.append((pos, k, f["addend"]))
            if not ok or not shape or a in rows:
                continue
            is_unlinked_active = (
                allow_eligible
                and a not in protected
                and w["source"]["path"] == binary
                and w["source"].get("encoding", "binary") == enc
                and w["source"].get("offset", 0) == off
                and w["relocations"] == dict(path=path, pointer=[key, i, "relocations"])
            )
            if is_unlinked_active:
                require(
                    digest(src) == w["source"]["body_sha256"] == r["source_body_sha256"]
                    and w["target_body_sha256"] == r.get("target_body_sha256", w["target_body_sha256"]),
                    f"original evidence mismatch at {a:#x}",
                )
                eligible.add(a)
            groups[src, tuple(shape)].append(a)
            raw[a] = src
            rows[a] = dict(end=r["end"], target_body_sha256=w["target_body_sha256"], relocations=fields)
    starts = sorted(rows)
    require(all(rows[a]["end"] <= b for a, b in zip(starts, starts[1:])), "overlap")
    return groups, rows, raw, sources, eligible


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
            "source_kind": "peer-relocation Rust sysroot placement",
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
    doc = json.loads(base_raw)
    registry = {w["start"]: w for w in doc["windows"] if w["target"] == "node115"}
    node = pinned(ROOT / "artifacts/node/115/hl-node", NODE)
    secs = peer["sections"](node)
    frames = {f["start"]: f for f in peer["fde_extents"](node)[1] if f["section"] == ".text"}
    groups, rows, raw, sources, eligible = inputs(registry, doc["evidence_sha256"], frames)
    peers = peer["partition"](groups, eligible)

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
        len(eligible), "eligible,",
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
    by_dep = defaultdict(Counter)
    for r in records:
        w = registry[r["start"]]
        for bucket in (totals[w["source"]["path"].split("/")[-2]], by_dep[w["dependency"]]):
            bucket["attempted"] += 1
            bucket["registered"] += r["prior_index"] is not None
            bucket["full"] += not r["relocations"]
            bucket["full_bytes"] += 0 if r["relocations"] else r["end"] - r["start"]
            bucket["gain"] += r["raw_equal_bytes"] - r["before_raw_equal_bytes"]
    for part in (stats, counts, by_dep, totals):
        print(json.dumps(part, sort_keys=True))

    # Keep only the region translation keys queried by peer plans (recording all
    # distinct destinations, total pair counts, and up to 8 lowest-address example
    # witness pairs per destination), plus all witnesses referenced by peers or examples.
    queried_keys = set()
    for a, b in peers.items():
        rb, ra = peer["region"](b), peer["region"](a)
        for f, x in zip(rows[a]["relocations"], witnesses[b], strict=True):
            queried_keys.add((rb, ra, f["kind"], x))
    used_translations = []
    used_witnesses = set(peers.values())
    for k, values in translations:
        if tuple(k) not in queried_keys:
            continue
        compact_values = []
        for dest_va, examples in values:
            sample = examples[:8]
            for left, right, _ in sample:
                used_witnesses.add(left)
                used_witnesses.add(right)
            compact_values.append([dest_va, len(examples), sample])
        used_translations.append([k, compact_values])
    witness_rows = [
        [a, frames[a]["fde"], rows[a]["target_body_sha256"], witnesses[a]]
        for a in sorted(used_witnesses)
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
        total_region_keys=len(translations),
        queried_region_keys=len(used_translations),
        stats=stats,
        counts=counts,
        by_dependency={k: dict(v) for k, v in sorted(by_dep.items())},
        totals={k: dict(v) for k, v in sorted(totals.items())},
        local_calls=local,
    )
    header = json.dumps(report, indent=2, sort_keys=True)[:-2].encode()
    comparison_bytes = (
        header
        + b',\n  "witnesses": [\n'
        + lines(witness_rows)
        + b'\n  ],\n  "translations": [\n'
        + lines(used_translations)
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
    artifacts, delta = rebuild(args.registry)
    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for name, data in artifacts.items():
            (args.output_dir / name).write_bytes(data)
    if args.delta:
        args.delta.parent.mkdir(parents=True, exist_ok=True)
        args.delta.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n")
    if not args.output_dir:
        for name, data in artifacts.items():
            require((HERE / name).read_bytes() == data, f"drift in {name}")
        print("Verified committed artifacts match deterministic rebuild.")


if __name__ == "__main__":
    main()
