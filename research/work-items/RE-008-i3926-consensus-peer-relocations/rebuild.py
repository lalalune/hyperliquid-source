#!/usr/bin/env python3
"""RE-008 (#3926): Place node #115 first-party `consensus` relocation fields
from strictly disjoint `consensus` peer witnesses using the pinned peer
relocation algorithm (RE-002-node115-sysroot-peer-relocations/rebuild.py).

Strictly disjoint from Batches 1 and 2 (`RE-008-i3926-*`): only considers the
pre-existing binary-encoded first-party `consensus` census/rebuild packets.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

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
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

PEER_SCRIPT = HERE.parent / "RE-002-node115-sysroot-peer-relocations/rebuild.py"
ALGORITHM_SHA256 = "6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d"
if sha256(PEER_SCRIPT.read_bytes()).hexdigest() != ALGORITHM_SHA256:
    raise ValueError("Pinned peer reconstruction algorithm changed")
peer = runpy.run_path(str(PEER_SCRIPT))

NODE_SHA256 = peer["NODE"]
require = peer["require"]
digest = peer["digest"]
pinned = peer["pinned"]

PACKET_REL = "research/work-items/RE-008-i3926-consensus-peer-relocations"

# All 15 pre-existing binary-encoded first-party census/rebuild packets containing consensus windows.
CENSUS_DIRS = {
    "research/work-items/RE-001-node115-first-party-byte-census",
    "research/work-items/RE-001-node115-first-party-debug-wave1-census",
    "research/work-items/RE-001-node115-first-party-serde-wave2-census",
    "research/work-items/RE-001-node115-first-party-serde-wave3-census",
    "research/work-items/RE-001-node115-first-party-serialize-census",
    "research/work-items/RE-001-node115-first-party-serialize-wave2-census",
    "research/work-items/RE-001-node115-first-party-serialize-wave3-census",
    "research/work-items/RE-001-node115-first-party-serialize-wave4-census",
    "research/work-items/RE-001-node115-first-party-serialize-wave5-census",
    "research/work-items/RE-001-node115-first-party-wave4-consolidation",
    "research/work-items/RE-001-node115-first-party-wave6-consolidation",
    "research/work-items/RE-001-node115-first-party-wave8-consolidation",
    "research/work-items/RE-001-node115-first-party-wave9-consolidation",
    "research/work-items/RE-001-node115-first-party-ws-thinlto-wave1-census",
    "research/work-items/RE-008-node115-consensus-writer-depth",
}


def load_fde_index() -> dict[int, dict]:
    fde_tsv = ROOT / "work/index/node-115-fde.tsv"
    if fde_tsv.is_file():
        frames = {}
        with fde_tsv.open("r", encoding="utf-8") as handle:
            cols = handle.readline().strip().split("\t")
            si, ei, sec_i = cols.index("start_va"), cols.index("end_va"), cols.index("section")
            for line in handle:
                parts = line.strip().split("\t")
                if parts[sec_i] == ".text":
                    s, e = int(parts[si], 16), int(parts[ei], 16)
                    frames[s] = {"start": s, "end": e}
        return frames
    from fde_extents import fde_extents

    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    return {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}


def unwrap_original(w: dict) -> dict:
    """Return the original census window entry (unwrapping prior_candidate if already upgraded)."""
    cur = dict(w)
    # Later links can wrap the census even when this particular placement
    # was never registered. Stop at the original input to the peer partition.
    while isinstance(cur.get("prior_candidate"), dict) and str(Path(cur.get("evidence", "")).parent) not in CENSUS_DIRS:
        pc = cur["prior_candidate"]
        if "path" in pc and "pointer" in pc and "source" not in pc:
            break
        cur = {**{k: v for k, v in cur.items() if k != "prior_candidate"}, **pc}
    return cur


def collect_inputs(registry_doc: dict, frames: dict):
    l1_shared_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet
    pins = registry_doc["evidence_sha256"]
    groups = defaultdict(list)
    rows = {}
    raw = {}
    registry_by_start = {}
    sources = {}
    ev_cache = {}
    bin_cache = {}

    for raw_w in registry_doc["windows"]:
        if raw_w.get("target") != "node115":
            continue
        w, = l1_shared_before([unwrap_original(raw_w)])
        if w.get("component") != "consensus" or w.get("dependency"):
            continue
        if w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        ev_dir = "/".join(str(w.get("evidence", "")).split("/")[:3])
        if ev_dir not in CENSUS_DIRS:
            continue
        if not w.get("relocations") or w["source"].get("encoding") != "binary":
            continue

        a, b = w["start"], w["end"]
        require(a in frames and frames[a]["end"] == b, f"FDE extent mismatch at {a:#x}")
        require(a not in rows, f"Duplicate start {a:#x}")

        bin_rel = w["source"]["path"]
        ev_rel = w["evidence"]
        if bin_rel not in bin_cache:
            bin_cache[bin_rel] = pinned(ROOT / bin_rel, pins[bin_rel])
            sources[bin_rel] = pins[bin_rel]
        if ev_rel not in sources:
            pinned(ROOT / ev_rel, pins[ev_rel])
            sources[ev_rel] = pins[ev_rel]

        off = w["source"]["offset"]
        n = b - a
        src = bin_cache[bin_rel][off : off + n]
        require(
            len(src) == n and digest(src) == w["source"]["body_sha256"],
            f"Source body hash mismatch at {a:#x}",
        )

        rel_spec = w["relocations"]
        if isinstance(rel_spec, dict):
            rp = rel_spec["path"]
            if rp not in ev_cache:
                ev_bytes = pinned(ROOT / rp, pins[rp])
                ev_cache[rp] = json.loads(ev_bytes)
                sources[rp] = pins[rp]
            rel_list = ev_cache[rp]
            for k in rel_spec["pointer"]:
                rel_list = rel_list[k]
        else:
            rel_list = rel_spec

        fields, shape, end_pos, ok = [], [], 0, True
        for f in rel_list:
            k, pos = f.get("kind", f.get("type")), f["offset"]
            if (
                k not in (2, 4, 9)
                or f.get("width", 4) != 4
                or pos < end_pos
                or src[pos : pos + 4] != bytes(4)
            ):
                ok = False
                break
            end_pos = pos + 4
            fields.append({"offset": pos, "width": 4, "kind": k, "addend": f["addend"]})
            shape.append((pos, k, f["addend"]))
        if not ok or not shape:
            continue

        groups[(src, tuple(shape))].append(a)
        raw[a] = src
        rows[a] = {
            "end": b,
            "target_body_sha256": w["target_body_sha256"],
            "relocations": fields,
        }
        registry_by_start[a] = w

    starts = sorted(rows)
    require(all(rows[a]["end"] <= b for a, b in zip(starts, starts[1:])), "Overlapping inputs")
    return groups, rows, raw, registry_by_start, sources


def near_calls(plans, rows, peers, witness, frames):
    """Carry over a local call distance only between matching FDE lengths."""
    local = []
    for a, b in sorted(peers.items()):
        ds = list(plans[a])
        for i, (f, x) in enumerate(zip(rows[a]["relocations"], witness[b], strict=True)):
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


def run_reconstruction(registry_path: Path):
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == NODE_SHA256, "Target node #115 SHA-256 mismatch")
    sec = {s["name"]: s for s in sections(node)}
    tshift = sec[".text"]["offset"] - sec[".text"]["address"]
    frames = load_fde_index()
    registry_doc = _load_sharded_registry(ROOT, registry_path)

    groups, rows, raw, reg_by_start, sources = collect_inputs(registry_doc, frames)
    eligible = set(rows)
    peers = peer["partition"](groups, eligible)
    require(not (set(peers.keys()) & set(peers.values())), "Witness/peer overlap")

    witness = {}
    for b in sorted(set(peers.values())):
        tb = node[b + tshift : rows[b]["end"] + tshift]
        require(digest(tb) == rows[b]["target_body_sha256"], f"Witness digest mismatch {b:#x}")
        witness[b] = peer["decode_witness"](b, tb, raw[b], rows[b]["relocations"])

    plans, _transfer_table = peer["proposals"](groups, peers, rows, witness)
    local_adjustments = near_calls(plans, rows, peers, witness, frames)

    placed_blob = bytearray()
    rejected_blob = bytearray()
    records = []
    previous = []
    stats = Counter()
    by_census = Counter()

    for a, dests in sorted(plans.items()):
        w = reg_by_start[a]
        fields = rows[a]["relocations"]
        src = raw[a]
        end = rows[a]["end"]
        target = node[a + tshift : end + tshift]
        require(digest(target) == rows[a]["target_body_sha256"], f"Target hash mismatch {a:#x}")

        trial = peer["place"](src, a, fields, dests)
        accepted_dests = []
        placed_fields = []
        residual_relocs = []
        rejected_fields = []
        for f, dest in zip(fields, dests, strict=True):
            pos = f["offset"]
            if trial[pos : pos + 4] == target[pos : pos + 4]:
                shifted = struct.pack("<i", dest + 8 + f["addend"] - (a + pos))
                require(shifted != target[pos : pos + 4], f"+8 shift unexpectedly matched at {a:#x}+{pos}")
                accepted_dests.append(dest)
                placed_fields.append({**f, "destination": dest})
            else:
                accepted_dests.append(None)
                residual_relocs.append(f)
                rejected_fields.append({**f, "proposed": dest})

        if not placed_fields:
            stats["unplaced_windows"] += 1
            rejected_blob.extend(trial)
            continue

        out = peer["place"](src, a, fields, accepted_dests)
        cmp_res = byte_progress.compare(out, target, residual_relocs)
        require(cmp_res["relocation_qualified"], f"Placed bytes not relocation-qualified at {a:#x}")
        if not residual_relocs:
            require(out == target and cmp_res["raw_equal"], f"Expected raw-equal at {a:#x}")
            stats["newly_raw_equal_windows"] += 1

        rev = bytearray(out)
        for pf in placed_fields:
            rev[pf["offset"] : pf["offset"] + 4] = bytes(4)
        require(bytes(rev) == src, f"Reversibility failed at {a:#x}")

        res_mask = {j for r in residual_relocs for j in range(r["offset"], r["offset"] + 4)}
        flip_idx = next(i for i in range(len(out)) if i not in res_mask)
        mut = bytearray(out)
        mut[flip_idx] ^= 1
        require(
            not byte_progress.compare(bytes(mut), target, residual_relocs)["relocation_qualified"],
            f"1-bit flip control failed at {a:#x}",
        )

        raw_before = sum(x == y for x, y in zip(src, target, strict=True))
        raw_after = cmp_res["raw_equal_bytes"]
        stats["upgraded_windows"] += 1
        stats["placed_relocations"] += len(placed_fields)
        stats["residual_relocations"] += len(residual_relocs)
        stats["rejected_relocations"] += len(rejected_fields)
        stats["total_bytes"] += len(out)
        stats["raw_equal_before"] += raw_before
        stats["raw_equal_after"] += raw_after
        stats["raw_equal_gain"] += raw_after - raw_before
        by_census["/".join(w["evidence"].split("/")[:3])] += 1

        src_off = len(placed_blob)
        placed_blob.extend(out)
        prior_idx = len(previous)
        previous.append(w)

        rej_off = None
        if rejected_fields:
            rej_off = len(rejected_blob)
            rejected_blob.extend(trial)

        records.append(
            {
                "id": w["id"],
                "start": a,
                "end": end,
                "start_va": hex(a),
                "end_va": hex(end),
                "length": end - a,
                "witness_va": hex(peers[a]),
                "source_offset": src_off,
                "prior_index": prior_idx,
                "unlinked_sha256": digest(src),
                "source_body_sha256": digest(out),
                "placed_sha256": digest(out),
                "target_body_sha256": rows[a]["target_body_sha256"],
                "raw_equal": cmp_res["raw_equal"],
                "raw_equal_before": raw_before,
                "raw_equal_after": raw_after,
                "placed_fields": placed_fields,
                "relocations": residual_relocs,
                "rejected_fields": rejected_fields,
                "rejected_trial_offset": rej_off,
            }
        )

    comparison = {
        "work_item": "RE-008-i3926-consensus-peer-relocations",
        "issue": 3926,
        "component": "consensus",
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": NODE_SHA256,
        "peer_algorithm_sha256": ALGORITHM_SHA256,
        "inputs": sources,
        "eligible_windows": len(eligible),
        "witness_count": len(witness),
        "peer_count": len(peers),
        "local_call_adjustments": len(local_adjustments),
        "placed_sha256": digest(bytes(placed_blob)),
        "placed_bytes": len(placed_blob),
        "rejected_sha256": digest(bytes(rejected_blob)),
        "rejected_bytes": len(rejected_blob),
        "summary": dict(stats),
        "by_census": dict(by_census),
        "records": records,
    }
    return bytes(placed_blob), bytes(rejected_blob), comparison, previous


def build_delta(records: list[dict], previous: list[dict], placed_sha: str, comp_sha: str) -> dict:
    placed_rel = f"{PACKET_REL}/placed.bin"
    comp_rel = f"{PACKET_REL}/comparison.json"
    windows = []
    for idx, r in enumerate(records):
        prior = previous[r["prior_index"]]
        entry = {
            "id": prior["id"],
            "label": prior["label"],
            "component": prior["component"],
            "target": prior["target"],
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": r["target_body_sha256"],
            "source": {
                "path": placed_rel,
                "encoding": "binary",
                "offset": r["source_offset"],
                "body_sha256": r["placed_sha256"],
            },
            "source_kind": prior["source_kind"],
            "boundary_basis": prior["boundary_basis"],
            "evidence": comp_rel,
            "relocations": (
                None
                if r["raw_equal"]
                else {"path": comp_rel, "pointer": ["records", idx, "relocations"]}
            ),
            "prior_candidate": prior,
        }
        windows.append(entry)
    return {
        "schema_version": 1,
        "work_item": "RE-008-i3926-consensus-peer-relocations",
        "issue": 3926,
        "mode": "upsert_by_id",
        "evidence_sha256": {
            placed_rel: placed_sha,
            comp_rel: comp_sha,
        },
        "windows": windows,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--staged-check", action="store_true")
    parser.add_argument("--registry", type=Path, default=ROOT / "research/byte-windows.json")
    parser.add_argument(
        "--delta-out",
        type=Path,
        default=ROOT / "work/i3926/delta-batch3-consensus-peer-relocations.json",
    )
    args = parser.parse_args()

    placed_bytes, rejected_bytes, comparison, previous = run_reconstruction(args.registry)

    if args.generate:
        (HERE / "placed.bin").write_bytes(placed_bytes)
        (HERE / "rejected.bin").write_bytes(rejected_bytes)
        comp_text = json.dumps(comparison, indent=2, sort_keys=True) + "\n"
        (HERE / "comparison.json").write_text(comp_text, encoding="utf-8")
        delta = build_delta(
            comparison["records"],
            previous,
            digest(placed_bytes),
            digest(comp_text.encode("utf-8")),
        )
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Generated placed.bin, rejected.bin, comparison.json, and {args.delta_out}")

    if args.staged_check:
        reg = _load_sharded_registry(ROOT, args.registry)
        delta = json.loads(args.delta_out.read_bytes())
        reg["evidence_sha256"].update(delta["evidence_sha256"])
        by_id = {w["id"]: i for i, w in enumerate(reg["windows"])}
        for w in delta["windows"]:
            if w["id"] in by_id:
                reg["windows"][by_id[w["id"]]] = w
            else:
                reg["windows"].append(w)
        components = json.loads((ROOT / "research/components.json").read_bytes())["components"]
        staged_dir = ROOT / "work/i3926"
        staged_dir.mkdir(parents=True, exist_ok=True)
        staged = staged_dir / "_staged_b3_byte_windows.json"
        try:
            staged.write_text(json.dumps(reg, sort_keys=True), encoding="utf-8")
            cov = byte_progress.load_coverage(ROOT, staged.relative_to(ROOT).as_posix(), components)
        finally:
            if staged.exists():
                staged.unlink()
        cons = cov["components"]["consensus"]
        print("STAGED CONSENSUS COVERAGE:", json.dumps(cons, sort_keys=True))

    if args.self_test or not args.generate:
        saved_placed = (HERE / "placed.bin").read_bytes()
        saved_rejected = (HERE / "rejected.bin").read_bytes()
        saved_comp = json.loads((HERE / "comparison.json").read_bytes())
        require(saved_placed == placed_bytes, "Rebuilt placed.bin differs from committed artifact")
        require(saved_rejected == rejected_bytes, "Rebuilt rejected.bin differs from committed artifact")
        require(saved_comp == comparison, "Rebuilt comparison.json differs from committed artifact")
        sm = comparison["summary"]
        print(
            f"PASS: {sm['upgraded_windows']} consensus windows upgraded "
            f"({sm['newly_raw_equal_windows']} newly 100% raw-equal, "
            f"{sm['placed_relocations']} relocations placed, "
            f"+{sm['raw_equal_gain']} raw-equal B -> "
            f"{sm['raw_equal_after']}/{sm['total_bytes']} B; "
            f"{sm['placed_relocations']}/{sm['placed_relocations']} +8B shifts rejected, "
            f"{sm['upgraded_windows']}/{sm['upgraded_windows']} 1-bit flips & reversibility verified)."
        )


if __name__ == "__main__":
    main()
