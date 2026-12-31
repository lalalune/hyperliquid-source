#!/usr/bin/env python3
"""RE-002 (#3929): Reconstruct node #115 Rust sysroot (core/alloc/std) references
across four remaining unplaced sysroot-bearing censuses from disjoint held-out
peer compiler matches.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
sys.path.append(str(ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import restore  # noqa: E402  (windows moved to other owners since this packet was built)
PEER = HERE.parent / "RE-002-node115-sysroot-peer-relocations/rebuild.py"
ALGORITHM = "6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d"
if sha256(PEER.read_bytes()).hexdigest() != ALGORITHM:
    raise ValueError("peer reconstruction algorithm changed")
peer = runpy.run_path(str(PEER))
NODE, require, digest, pinned, lines = (
    peer[k] for k in ("NODE", "require", "digest", "pinned", "lines")
)

TARGET_DEPS = frozenset({"rust-core", "rust-alloc", "rust-std", "compiler-builtins"})

# Four unplaced sysroot-bearing censuses (strictly excluding starts already
# attempted by RE-002-i3929-vendor-peer-relocations -> 0 overlap with all 29
# existing relocation packets).
ELIGIBLE_INPUTS = [
    ("RE-002-node115-wave20-sysroot-mono-census", "windows.json", "records"),
    ("RE-002-node115-revm-alloy-wave18-census", "census.json", "windows"),
    ("RE-002-node115-btree-once-wave2-census", "census.json", "windows"),
    ("RE-008-node115-consensus-writer-depth", "records.json", "records"),
]

# Read-only outside sysroot censuses supplying held-out peer witnesses
# (never scored, never eligible for placement, never modified).
WITNESS_ONLY_INPUTS = [
    ("RE-002-node115-collections-monomorph-census", "census.json", "windows"),
    ("RE-001-node115-wave20-unattributed-a-census", "windows.json", "records"),
    ("RE-001-node115-wave20-unattributed-b-census", "windows.json", "records"),
    ("RE-002-node115-sysroot-residual-census", "census.json", "records"),
    ("RE-002-node115-btree-layout-census", "census.json", "records"),
    ("RE-002-node115-sysroot-generics-census", "census.json", "records"),
    ("RE-002-node115-wave13-monomorph-census", "census.json", "windows"),
    ("RE-002-node115-rust-vendor-wave5-census", "census.json", "records"),
    ("RE-002-node115-rust-vendor-wave6-census", "census.json", "records"),
    ("RE-002-node115-rust-vendor-wave7-census", "census.json", "records"),
    ("RE-002-node115-rust-vendor-wave8-census", "census.json", "records"),
    ("RE-002-node115-rust-tls-runtime-census", "census.json", "records"),
    ("RE-002-node115-thinlto-wave4-census", "census.json", "records"),
]

VENDOR_PEER_REL = "research/work-items/RE-002-i3929-vendor-peer-relocations/comparison.json"
VENDOR_PEER_SHA256 = "92a0a62f73a7d37223c2b43ebefc835de1ad0582d0196328566a76d518793fae"
PACKET_REL = "research/work-items/RE-002-i3929-wave20-sysroot-peer-relocations"


def load_excluded_vendor_peer_starts():
    raw = pinned(ROOT / VENDOR_PEER_REL, VENDOR_PEER_SHA256)
    doc = json.loads(raw)
    require(doc["target_sha256"] == NODE, "wrong vendor-peer target")
    excluded = set()
    for section in ("records", "unchanged"):
        for r in doc.get(section, []):
            if isinstance(r, dict) and isinstance(r.get("start"), int):
                excluded.add(r["start"])
    return excluded


def unwrap_prior(w, binary):
    """Return the pre-promotion candidate dict matching `binary`, if present."""
    cur = w
    while isinstance(cur, dict):
        if cur.get("source", {}).get("path") == binary:
            return cur
        if cur.get("source", {}).get("path") == f"{PACKET_REL}/placed.bin":
            cur = cur.get("prior_candidate")
            continue
        break
    return None


def inputs(registry, pins, frames):
    excluded = load_excluded_vendor_peer_starts()
    groups, rows, raw = defaultdict(list), {}, {}
    sources = {VENDOR_PEER_REL: VENDOR_PEER_SHA256}
    eligible = set()
    prior_sources = {}
    all_specs = [(d, f, k, True) for d, f, k in ELIGIBLE_INPUTS] + [
        (d, f, k, False) for d, f, k in WITNESS_ONLY_INPUTS
    ]
    for directory, filename, key, allow_eligible in all_specs:
        folder = (HERE.parent / directory).relative_to(ROOT)
        path, binary = str(folder / filename), str(folder / "bodies.bin")
        sources.update({name: pins[name] for name in (path, binary)})
        data = json.loads(pinned(ROOT / path, pins[path]))
        blob = pinned(ROOT / binary, pins[binary])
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
            rels = r.get("relocations")
            if not isinstance(rels, list):
                continue
            n = r["end"] - a
            off = r.get("source_offset", r.get("source_body_offset", 0))
            src = blob[off:off + n]
            if len(src) != n:
                continue
            fields, shape, end, ok = [], [], 0, True
            for f in rels:
                if not isinstance(f, dict):
                    ok = False
                    break
                k, pos = f.get("kind", f.get("type")), f["offset"]
                if k not in (2, 4, 9) or f.get("width", 4) != 4 or pos < end or src[pos:pos + 4] != bytes(4):
                    ok = False
                    break
                end = pos + 4
                fields.append(dict(offset=pos, width=4, kind=k, addend=f["addend"]))
                shape.append((pos, k, f["addend"]))
            if not ok or not shape or a in rows:
                continue
            orig = unwrap_prior(w, binary) if allow_eligible else None
            is_unlinked_active = (
                allow_eligible
                and a not in excluded
                and orig is not None
                and orig["source"].get("encoding", "binary") == "binary"
                and orig["source"].get("offset", 0) == off
                and orig["relocations"] == dict(path=path, pointer=[key, i, "relocations"])
            )
            if is_unlinked_active:
                require(
                    digest(src) == orig["source"]["body_sha256"] == r["source_body_sha256"]
                    and w["target_body_sha256"] == r.get("target_body_sha256", w["target_body_sha256"]),
                    f"original evidence mismatch at {a:#x}",
                )
                eligible.add(a)
                prior_sources[a] = orig
            groups[src, tuple(shape)].append(a)
            raw[a] = src
            rows[a] = dict(end=r["end"], target_body_sha256=w["target_body_sha256"], relocations=fields)
    starts = sorted(rows)
    require(all(rows[a]["end"] <= b for a, b in zip(starts, starts[1:])), "overlap")
    return groups, rows, raw, sources, eligible, prior_sources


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


def build_delta(registered, previous, placed_sha, comparison_sha, live=None):
    windows = []
    for idx, r in enumerate(registered):
        prior = previous[r["prior_index"]]
        # Keep each window's live owner; prediction used the owners replayed above.
        owner = (live or {}).get(r["start"], prior)
        entry = {
            "id": prior["id"],
            "label": owner["label"],
            "component": owner["component"],
            "dependency": owner["dependency"],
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
        }
        windows.append(entry)
    return {
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": placed_sha,
            f"{PACKET_REL}/comparison.json": comparison_sha,
        },
        "windows": windows,
    }


LIBRARY_CORRECTIONS = ROOT / "research/work-items/RE-002-node115-library-owner-corrections/corrections.json"
CORE_CORRECTIONS = ROOT / "research/work-items/RE-002-node115-core-owner-corrections-1/owners.json"


def restore_library_owners(windows):
    """Undo the dependency (and label) retags of two later owner-correction packets.

    RE-002-node115-core-owner-corrections-1 (commit f9f3ad6ca8) moved the serde trait impls 0x1df18c0,
    0x3f84cb0 and 0x5c4f000 from rust-core to vendored-crates; the first two are witnesses here.

    RE-002-node115-library-owner-corrections (commit 25ff9c3218) moved windows such as the `bytes` impls 0x1427730.. from
    rust-alloc to vendored-crates after this packet was built, without a moved-windows.tsv row.
    Only rows that changed the dependency alone are replayed, and only while the window still
    carries the corrected dependency on the same extent; bytes, sources and relocations are untouched.
    """
    rows = {r["id"]: r for r in json.loads(LIBRARY_CORRECTIONS.read_text(encoding="utf-8")) if "component" not in r}
    for r in json.loads(CORE_CORRECTIONS.read_text(encoding="utf-8"))["corrections"]:
        rows[r["id"]] = {"old_dependency": r["from"], "dependency": r["to"],
                         "start": int(r["start"], 16), "end": int(r["end"], 16)}
    out = []
    for w in windows:
        r = rows.get(w["id"])
        if (
            r
            and r["old_dependency"] != r["dependency"]
            and w.get("dependency") == r["dependency"]
            and (w["start"], w["end"]) == (int(r["start"]), int(r["end"]))
        ):
            w = {**w, "dependency": r["old_dependency"]}
            if r.get("old_label"):
                w["label"] = r["old_label"]
        out.append(w)
    return out


def rebuild(registry_file):
    rel_reg = str(registry_file.resolve().relative_to(ROOT.resolve()))
    doc = load_registry(ROOT, rel_reg)
    # Later owner moves are replayed with the owners this packet was built with.
    registry = {
        w["start"]: w for w in restore_library_owners(restore(doc["windows"])) if w["target"] == "node115"
    }
    # Replay the original witness partition even after the independent
    # deps-wave-serde placements supersede some of its compiler inputs.
    archive = "research/work-items/RE-002-node115-deps-wave-serde/previous.json"
    if archive in doc["evidence_sha256"]:
        sha = "be4e016186df1596093a3c2385c4c9cdc8ded7b835d598e90cdf147f8fe5a896"
        require(doc["evidence_sha256"][archive] == sha, "Serde input archive")
        for i, original in enumerate(json.loads(pinned(ROOT / archive, sha))):
            current = registry[original["start"]]
            # Later link packets (e.g. RE-002-node115-json-option-visitors-link) wrap the deps-wave-serde
            # placement and keep it whole under prior_candidate; follow those layers to the archive pointer.
            layer = current
            while isinstance(layer.get("prior_candidate"), dict) and "path" not in layer["prior_candidate"]:
                layer = layer["prior_candidate"]
            require(layer.get("prior_candidate") == dict(path=archive, pointer=[i])
                    and all(current[k] == original[k] for k in (
                        "id", "end", "target", "component", "dependency", "target_body_sha256")),
                    "Serde placement provenance")
            registry[original["start"]] = original
    node = pinned(ROOT / "artifacts/node/115/hl-node", NODE)
    secs = peer["sections"](node)
    frames = {f["start"]: f for f in peer["fde_extents"](node)[1] if f["section"] == ".text"}
    groups, rows, raw, sources, eligible, prior_sources = inputs(registry, doc["evidence_sha256"], frames)
    peers = peer["partition"](groups, eligible)
    # Build unwrapped registry view so compare()/totals stay identical pre- and post-promotion.
    effective_registry = {}
    for a, w in registry.items():
        if a in prior_sources and prior_sources[a] is not w:
            merged = dict(w)
            merged["source"] = prior_sources[a]["source"]
            merged["relocations"] = prior_sources[a]["relocations"]
            if "evidence" in prior_sources[a]:
                merged["evidence"] = prior_sources[a]["evidence"]
            effective_registry[a] = merged
        else:
            effective_registry[a] = w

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
        rows, raw, peers, witnesses, plans, captured, effective_registry, frames
    )
    totals = defaultdict(Counter)
    for r in records:
        w = effective_registry[r["start"]]
        t = totals[w["source"]["path"].split("/")[-2]]
        t["attempted"] += 1
        t["registered"] += r["prior_index"] is not None
        t["full"] += not r["relocations"]
        t["full_bytes"] += 0 if r["relocations"] else r["end"] - r["start"]
        t["gain"] += r["raw_equal_bytes"] - r["before_raw_equal_bytes"]
    for part in (stats, counts, totals):
        print(json.dumps(part, sort_keys=True))

    # Record direct peer witnesses explicitly and pin full witness pool &
    # translations cryptographically to keep comparison.json compact.
    all_witness_rows = [
        [a, frames[a]["fde"], rows[a]["target_body_sha256"], refs]
        for a, refs in witnesses.items()
    ]
    direct_peer_set = set(peers.values())
    direct_witness_rows = [row for row in all_witness_rows if row[0] in direct_peer_set]

    unchanged = [r for r in records if r["prior_index"] is None]
    registered = []
    for r in records:
        if r["prior_index"] is not None:
            r_copy = dict(r)
            r_copy["sha256"] = r["source_body_sha256"]
            registered.append(r_copy)

    report = dict(
        target_sha256=NODE,
        sources=sources,
        algorithm_sha256=ALGORITHM,
        placed_sha256=digest(placed),
        rejected_sha256=digest(rejected),
        witness_pool_count=len(all_witness_rows),
        witness_pool_sha256=digest(lines(all_witness_rows)),
        translations_count=len(translations),
        translations_sha256=digest(lines(translations)),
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
        + lines(direct_witness_rows)
        + b'\n  ],\n  "records": [\n'
        + lines(registered)
        + b'\n  ],\n  "unchanged": [\n'
        + lines(unchanged)
        + b"\n  ]\n}\n"
    )
    live = {w["start"]: w for w in doc["windows"] if w["target"] == "node115"}
    delta = build_delta(registered, previous, digest(placed), digest(comparison_bytes), live)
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
        n_win = len(delta["windows"])
        print("Wrote delta:", args.delta, f"({n_win} windows)")


if __name__ == "__main__":
    main()
