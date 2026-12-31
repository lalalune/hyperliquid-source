#!/usr/bin/env python3
"""RE-002 (#3929): Reconstruct node #115 vendored-crate references across eleven
untouched Wave-20 serde_json/rmp-serde/serde_core/consensus RE-002/RE-005/RE-008
censuses from disjoint held-out peer compiler matches.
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

# Strictly unattempted vendored-crates censuses (0 overlap with all 28 existing
# relocation packets on origin/main).
INPUTS = [
    ("RE-005-node115-wave20-serde-json-b-census", "windows.json", "windows"),
    ("RE-005-node115-wave20-rmp-serde-a-census", "windows.json", "records"),
    ("RE-005-node115-wave20-serde-core-census", "windows.json", "records"),
    ("RE-002-i3929-serde-content-visitor-census", "census.json", "records"),
    ("RE-005-node115-wave20-serde-json-a-census", "windows.json", "records"),
    ("RE-005-node115-wave20-rmp-serde-b-census", "windows.json", "records"),
    ("RE-005-node115-wave20-rmp-serde-c-census", "windows.json", "records"),
    ("RE-002-node115-rmp-serde-any-num-census", "census.json", "windows"),
    ("RE-008-node115-consensus-referenced-helpers", "records.json", "records"),
    ("RE-008-node115-consensus-tagged-fields", "records.json", "records"),
    ("RE-008-node115-consensus-array-fields", "records.json", "records"),
]

PACKET_REL = "research/work-items/RE-002-i3929-wave20-serde-peer-relocations"


def resolve_pointer(doc, pointer):
    cur = doc
    for step in pointer:
        cur = cur[step]
    return cur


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
    groups, rows, raw, sources = defaultdict(list), {}, {}, {}
    eligible = set()
    prior_sources = {}
    for directory, filename, key in INPUTS:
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
            if not w or w["target"] != "node115" or w.get("dependency") != "vendored-crates":
                continue
            if w["end"] != frames.get(a, {}).get("end") or w["end"] != r["end"]:
                continue
            rels = r.get("relocations")
            expected_ptr = dict(path=path, pointer=[key, i, "relocations"])
            if (
                isinstance(rels, dict)
                and rels.get("path") == path
                and isinstance(rels.get("pointer"), list)
            ):
                expected_ptr = rels
                rels = resolve_pointer(data, rels["pointer"])
            if not isinstance(rels, list):
                continue
            n = r["end"] - a
            if isinstance(r.get("source"), dict):
                off = r["source"].get("offset", 0)
                row_body_sha = r["source"].get("body_sha256")
            else:
                off = r.get("source_offset", r.get("source_body_offset", 0))
                row_body_sha = r.get("source_body_sha256")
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
            orig = unwrap_prior(w, binary)
            is_unlinked_active = (
                orig is not None
                and orig["source"].get("encoding", "binary") == "binary"
                and orig["source"].get("offset", 0) == off
                and orig["relocations"] == expected_ptr
            )
            if is_unlinked_active:
                require(
                    digest(src) == orig["source"]["body_sha256"]
                    and (row_body_sha is None or row_body_sha == orig["source"]["body_sha256"])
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


LIBRARY_CORRECTIONS = ROOT / "research/work-items/RE-002-node115-library-owner-corrections/corrections.json"


def restore_library_owners(windows):
    """Undo the dependency (and label) retags of RE-002-node115-library-owner-corrections.

    That packet (commit 25ff9c3218) moved windows such as the `serde_core` std-type visitors from
    rust-core/rust-alloc/rust-std to vendored-crates after this packet was built, without a moved-windows.tsv row.
    Only rows that changed the dependency alone are replayed, and only while the window still
    carries the corrected dependency on the same extent; bytes, sources and relocations are untouched.
    """
    rows = {r["id"]: r for r in json.loads(LIBRARY_CORRECTIONS.read_text(encoding="utf-8")) if "component" not in r}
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


def build_delta(registered, previous, placed_sha, comparison_sha, live=None):
    windows = []
    for idx, r in enumerate(registered):
        prior = previous[r["prior_index"]]
        # Keep each window's live owner; prediction used the owners replayed in rebuild().
        owner = (live or {}).get(r["start"], prior)
        entry = {
            "id": prior["id"],
            "label": owner["label"],
            "component": owner["component"],
            "dependency": owner.get("dependency"),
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
        }
        windows.append(entry)
    return {
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": placed_sha,
            f"{PACKET_REL}/comparison.json": comparison_sha,
        },
        "windows": windows,
    }


def rebuild(registry_file):
    rel_reg = str(registry_file.resolve().relative_to(ROOT.resolve()))
    doc = load_registry(ROOT, rel_reg)
    # Later owner moves and library-owner retags are replayed with the owners this packet was built with.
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

    translations_digest = digest(lines(translations))
    report = dict(
        target_sha256=NODE,
        sources=sources,
        algorithm_sha256=ALGORITHM,
        placed_sha256=digest(placed),
        rejected_sha256=digest(rejected),
        translations_count=len(translations),
        translations_sha256=translations_digest,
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
