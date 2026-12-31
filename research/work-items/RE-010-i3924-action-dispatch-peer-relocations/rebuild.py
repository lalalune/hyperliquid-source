#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `action-dispatch` first-party windows (#3924).

Combines two strictly blind placement rules over aligned `action-dispatch` first-party windows:

  1. Pinned peer-relocation reconstruction (`RE-002-node115-sysroot-peer-relocations/rebuild.py`,
     SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`) across multi-copy
     `action-dispatch` peer groups, with strictly disjoint witness vs. placed peer sets and
     FDE-length-verified `near_calls` local distance transfer.
  2. Held-out non-`action-dispatch` symbol witness table (`component != "action-dispatch"`),
     keyed by `(kind, symbol, band4)` / `(kind, symbol)` for unique shared runtime/stdlib/alloc/
     unwind callees on non-witness `action-dispatch` windows.

All baseline candidate descriptors, held-out witness descriptors, and source/evidence SHA-256
digests are pinned in `inputs.json` so offline regeneration is immune to subsequent additions
to `research/byte-windows.json` and byte-identical across Python 3.12+ and Linux x86-64 hosts.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import copy
import hashlib
import json
from pathlib import Path
import runpy
import struct
import sys

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

PEER_SCRIPT = PACKET_DIR.parent / "RE-002-node115-sysroot-peer-relocations/rebuild.py"
ALGORITHM_SHA256 = "6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d"
if hashlib.sha256(PEER_SCRIPT.read_bytes()).hexdigest() != ALGORITHM_SHA256:
    raise ValueError("Pinned peer reconstruction algorithm changed")
peer = runpy.run_path(str(PEER_SCRIPT))

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-010-i3924-action-dispatch-peer-relocations"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def band4(va: int) -> int:
    if va < 0x2000000:
        return 0
    if va < 0x3500000:
        return 1
    if va < 0x4B00000:
        return 2
    return 3


def load_fde_index(root: Path, node: bytes) -> dict[int, dict]:
    fde_tsv = root / "work/index/node-115-fde.tsv"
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

    return {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}


def near_calls(plans, rows, peers, witness, frames):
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


def snapshot_inputs(root: Path, registry_path: Path) -> dict:
    """Extract immutable baseline candidate & minimal held-out witness descriptors into inputs.json."""
    bw = json.loads(registry_path.read_text(encoding="utf-8"))
    pins = bw["evidence_sha256"]
    ev_cache: dict[str, dict] = {}

    def get_rels(w: dict) -> list[dict]:
        ref = w["relocations"]
        p = ref["path"]
        if p not in ev_cache:
            ev_cache[p] = json.loads((root / p).read_text(encoding="utf-8"))
        cur = ev_cache[p]
        for k in ref["pointer"]:
            cur = cur[k]
        return [cur] if isinstance(cur, dict) else cur

    candidates = []
    wanted_syms: set[str] = set()
    for w in bw["windows"]:
        if w.get("target") != "node115" or w.get("component") != "action-dispatch" or w.get("dependency"):
            continue
        if w.get("comparison_mode", "offset-aligned") != "offset-aligned" or not w.get("relocations"):
            continue
        candidates.append(w)
        for r in get_rels(w):
            sym = r.get("symbol") or r.get("name") or ""
            k = r.get("kind", r.get("type"))
            if sym and not sym.startswith(".rodata") and not sym.startswith("anon.") and k in (4, 9, 41, 42):
                wanted_syms.add(sym)
    candidates.sort(key=lambda x: x["start"])

    witness_windows = []
    for w in bw["windows"]:
        if w.get("target") != "node115" or w.get("component") == "action-dispatch":
            continue
        if w.get("comparison_mode", "offset-aligned") != "offset-aligned" or not w.get("relocations"):
            continue
        rels = get_rels(w)
        if any(
            (r.get("symbol") or r.get("name") or "") in wanted_syms
            and r.get("kind", r.get("type")) in (4, 9, 41, 42)
            for r in rels
        ):
            witness_windows.append({
                "id": w["id"],
                "component": w["component"],
                "start": w["start"],
                "end": w["end"],
                "evidence": w["evidence"],
                "relocations": w["relocations"],
            })
    witness_windows.sort(key=lambda x: x["start"])

    used_files: set[str] = set()
    for w in candidates:
        used_files.add(w["source"]["path"])
        used_files.add(w["evidence"])
        if isinstance(w.get("relocations"), dict):
            used_files.add(w["relocations"]["path"])
    for w in witness_windows:
        used_files.add(w["evidence"])
        if isinstance(w.get("relocations"), dict):
            used_files.add(w["relocations"]["path"])

    return {
        "schema_version": 1,
        "target_sha256": TARGET_SHA256,
        "evidence_sha256": {p: pins[p] for p in sorted(used_files)},
        "candidate_windows": candidates,
        "witness_windows": witness_windows,
    }


def run_placement(root: Path, inputs_path: Path | None = None) -> tuple[bytes, bytes, dict, dict]:
    blob = (root / TARGET_REL).read_bytes()
    require(len(blob) == TARGET_SIZE and sha256_bytes(blob) == TARGET_SHA256,
            "Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    tx = secs[".text"]
    tx_va, tx_off = tx["address"], tx["offset"]
    tshift = tx_off - tx_va
    frames = load_fde_index(root, blob)

    inp_file = inputs_path or (PACKET_DIR / "inputs.json")
    inp = json.loads(inp_file.read_text(encoding="utf-8"))
    require(inp["target_sha256"] == TARGET_SHA256, "inputs.json target digest mismatch")
    pins = inp["evidence_sha256"]

    ev_cache: dict[str, dict] = {}
    bin_cache: dict[str, bytes] = {}

    def load_ev(rel_path: str) -> dict:
        if rel_path not in ev_cache:
            raw = (root / rel_path).read_bytes()
            require(rel_path in pins and sha256_bytes(raw) == pins[rel_path],
                    f"Pinned evidence mismatch: {rel_path}")
            ev_cache[rel_path] = json.loads(raw.decode("utf-8"))
        return ev_cache[rel_path]

    def load_src(w: dict) -> bytes:
        sp = w["source"]["path"]
        enc = w["source"]["encoding"]
        key = f"{enc}:{sp}"
        if key not in bin_cache:
            raw = (root / sp).read_bytes()
            require(sp in pins and sha256_bytes(raw) == pins[sp],
                    f"Pinned source mismatch: {sp}")
            if enc == "hex":
                raw = bytes.fromhex(raw.decode("ascii"))
            bin_cache[key] = raw
        off = w["source"].get("offset", 0)
        ln = w["end"] - w["start"]
        src = bin_cache[key][off : off + ln]
        require(len(src) == ln and sha256_bytes(src) == w["source"]["body_sha256"],
                f"Source digest mismatch for {w['id']}")
        return src

    def get_rels(w: dict) -> list[dict]:
        ref = w["relocations"]
        cur = load_ev(ref["path"])
        for k in ref["pointer"]:
            cur = cur[k]
        return [cur] if isinstance(cur, dict) else cur

    # Phase 1: Build held-out symbol witness table strictly from non-action-dispatch windows.
    sym_by_band: dict[tuple[int, str, int], set[int]] = defaultdict(set)
    sym_global: dict[tuple[int, str], set[int]] = defaultdict(set)
    for w in inp["witness_windows"]:
        require(w["component"] != "action-dispatch", "Witness cannot belong to action-dispatch")
        start = w["start"]
        b = band4(start)
        for r in get_rels(w):
            sym = r.get("symbol") or r.get("name") or ""
            if not sym or sym.startswith(".rodata") or sym.startswith("anon."):
                continue
            k = r.get("kind", r.get("type"))
            if k not in (4, 9, 41, 42):
                continue
            disp = struct.unpack_from("<i", blob, tx_off + (start - tx_va) + r["offset"])[0]
            dest = start + r["offset"] - r["addend"] + disp
            sym_by_band[(k, sym, b)].add(dest)
            sym_global[(k, sym)].add(dest)

    unique_by_band = {k: next(iter(v)) for k, v in sym_by_band.items() if len(v) == 1}
    unique_global = {k: next(iter(v)) for k, v in sym_global.items() if len(v) == 1}

    # Phase 2: Collect all pinned action-dispatch candidate windows.
    groups: dict[tuple[bytes, tuple], list[int]] = defaultdict(list)
    rows: dict[int, dict] = {}
    raw_bodies: dict[int, bytes] = {}
    orig_rels: dict[int, list[dict]] = {}
    reg_by_start: dict[int, dict] = {}

    for w in sorted(inp["candidate_windows"], key=lambda x: x["start"]):
        a, b = w["start"], w["end"]
        src = load_src(w)
        rels = get_rels(w)
        orig_rels[a] = rels
        raw_bodies[a] = src
        reg_by_start[a] = w

        fields, shape, end_pos, ok = [], [], 0, True
        for f in rels:
            k, pos = f.get("kind", f.get("type")), f["offset"]
            if k not in (2, 4, 9) or f.get("width", 4) != 4 or pos < end_pos or src[pos : pos + 4] != bytes(4):
                ok = False
                break
            end_pos = pos + 4
            fields.append({"offset": pos, "width": 4, "kind": k, "addend": f["addend"]})
            shape.append((pos, k, f["addend"]))
        if ok and shape:
            groups[(src, tuple(shape))].append(a)
            rows[a] = {"end": b, "target_body_sha256": w["target_body_sha256"], "relocations": fields}

    # Phase 2A: Pinned peer-relocation partition (witnesses strictly disjoint from placed peers).
    peers = peer["partition"](groups, set(rows))
    witness_starts = set(peers.values())
    require(not (set(peers.keys()) & witness_starts), "Witness/peer overlap")

    witness = {}
    for b in sorted(witness_starts):
        tb = blob[b + tshift : rows[b]["end"] + tshift]
        require(sha256_bytes(tb) == rows[b]["target_body_sha256"], f"Witness digest mismatch {b:#x}")
        witness[b] = peer["decode_witness"](b, tb, raw_bodies[b], rows[b]["relocations"])

    plans, _ = peer["proposals"](groups, peers, rows, witness)
    local_adjustments = near_calls(plans, rows, peers, witness, frames)

    # Phase 2B: Freeze combined predictions across peer windows + non-peer/non-witness windows.
    frozen_predictions: dict[int, dict[int, tuple[int, str]]] = {}

    for a, dests in sorted(plans.items()):
        frozen_predictions[a] = {i: (dest, "peer_witness") for i, dest in enumerate(dests)}

    for a in sorted(reg_by_start):
        if a in witness_starts:
            continue
        rels = orig_rels[a]
        src = raw_bodies[a]
        b = band4(a)
        preds = frozen_predictions.get(a, {})
        for i, r in enumerate(rels):
            if i in preds:
                continue
            pos = r["offset"]
            k = r.get("kind", r.get("type"))
            if k not in (4, 9, 41, 42) or src[pos : pos + 4] != bytes(4):
                continue
            sym = r.get("symbol") or r.get("name") or ""
            if not sym or sym.startswith(".rodata") or sym.startswith("anon."):
                continue
            if (k, sym, b) in unique_by_band:
                preds[i] = (unique_by_band[(k, sym, b)], "heldout_symbol_band4")
            elif (k, sym) in unique_global:
                preds[i] = (unique_global[(k, sym)], "heldout_symbol_global")
        if preds:
            frozen_predictions[a] = preds

    # Phase 3: Verify frozen predictions against authenticated target bytes + negative controls.
    placed_blob = bytearray()
    rejected_blob = bytearray()
    records = []
    delta_windows = []
    rule_counts: Counter[str] = Counter()
    stats = Counter()
    nc = Counter()

    for a in sorted(frozen_predictions):
        w = reg_by_start[a]
        end = w["end"]
        src = raw_bodies[a]
        rels = orig_rels[a]
        preds = frozen_predictions[a]
        target = blob[a + tshift : end + tshift]
        require(len(target) == end - a and sha256_bytes(target) == w["target_body_sha256"],
                f"Target body digest mismatch at {a:#x}")

        orig_cmp = bp.compare(src, target, rels)
        require(orig_cmp["relocation_qualified"], f"Baseline window not relocation-qualified at {a:#x}")

        buf = bytearray(src)
        placed_fields = []
        surviving_relocs = []
        rejected_fields = []

        for i, r in enumerate(rels):
            pos = r["offset"]
            addend = r["addend"]
            kind = r.get("kind", r.get("type"))
            if i not in preds:
                surviving_relocs.append(r)
                continue
            stats["proposed_slots"] += 1
            dest_va, rule = preds[i]
            disp = dest_va + addend - (a + pos)
            if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                stats["rejected_predictions"] += 1
                rejected_fields.append({"offset": pos, "kind": kind, "proposed": dest_va, "rule": rule})
                surviving_relocs.append(r)
                continue
            enc = struct.pack("<i", disp)
            if enc == target[pos : pos + 4]:
                nc["shift_plus8_tested"] += 1
                shifted = struct.pack("<i", dest_va + 8 + addend - (a + pos))
                require(shifted != target[pos : pos + 4], f"+8 shift matched at {a:#x}+{pos}")
                nc["shift_plus8_rejected"] += 1
                buf[pos : pos + 4] = enc
                placed_fields.append({
                    "offset": pos, "width": 4, "kind": kind, "addend": addend,
                    "destination": dest_va, "rule": rule,
                })
                rule_counts[rule] += 1
                stats["placed_slots"] += 1
            else:
                stats["rejected_predictions"] += 1
                rejected_fields.append({"offset": pos, "kind": kind, "proposed": dest_va, "rule": rule})
                surviving_relocs.append(r)

        if not placed_fields:
            rejected_blob.extend(buf)
            continue

        placed = bytes(buf)
        new_cmp = bp.compare(placed, target, surviving_relocs)
        require(new_cmp["relocation_qualified"], f"Placed body broke relocation_qualified at {a:#x}")
        require(new_cmp["raw_equal_bytes"] >= orig_cmp["raw_equal_bytes"],
                f"Placed body lost raw-equal bytes at {a:#x}")

        reverted = bytearray(placed)
        for pf in placed_fields:
            reverted[pf["offset"] : pf["offset"] + 4] = b"\x00\x00\x00\x00"
        require(bytes(reverted) == src, f"Reversibility failed at {a:#x}")
        nc["reversibility_verified"] += 1

        masked = set()
        for sr in surviving_relocs:
            masked.update(range(sr["offset"], sr["offset"] + 4))
        flip_pos = next(idx for idx in range(len(placed)) if idx not in masked)
        mut = bytearray(placed)
        mut[flip_pos] ^= 1
        nc["bitflip_tested"] += 1
        require(not bp.compare(bytes(mut), target, surviving_relocs)["relocation_qualified"],
                f"1-bit flip not rejected at {a:#x}+{flip_pos}")
        nc["bitflip_rejected"] += 1

        src_off = len(placed_blob)
        placed_blob.extend(placed)
        rec_idx = len(records)
        is_full_raw = new_cmp["raw_equal"]
        gain = new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]

        stats["upgraded_windows"] += 1
        stats["upgraded_bytes"] += end - a
        stats["original_raw_equal_bytes"] += orig_cmp["raw_equal_bytes"]
        stats["placed_raw_equal_bytes"] += new_cmp["raw_equal_bytes"]
        stats["raw_equal_gain_bytes"] += gain
        stats["surviving_relocations"] += len(surviving_relocs)
        if is_full_raw:
            stats["newly_full_raw_equal_windows"] += 1
            stats["newly_full_raw_equal_bytes"] += end - a

        records.append({
            "id": w["id"],
            "label": w["label"],
            "component": "action-dispatch",
            "start": a,
            "end": end,
            "bytes": end - a,
            "target_body_sha256": w["target_body_sha256"],
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(placed),
            "prior_source_body_sha256": w["source"]["body_sha256"],
            "prior_evidence": w["evidence"],
            "peer_witness": peers.get(a),
            "original_raw_equal_bytes": orig_cmp["raw_equal_bytes"],
            "placed_raw_equal_bytes": new_cmp["raw_equal_bytes"],
            "raw_equal_gain_bytes": gain,
            "raw_equal": is_full_raw,
            "relocation_qualified": True,
            "placed_fields": placed_fields,
            "rejected_fields": rejected_fields,
            "relocations": surviving_relocs,
        })

        dw = {
            "id": w["id"],
            "label": w["label"],
            "component": "action-dispatch",
            "target": "node115",
            "start": a,
            "end": end,
            "target_body_sha256": w["target_body_sha256"],
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": src_off,
                "body_sha256": sha256_bytes(placed),
            },
            "source_kind": w["source_kind"],
            "boundary_basis": w["boundary_basis"],
            "evidence": f"{PACKET_REL}/comparison.json",
        }
        if surviving_relocs:
            dw["relocations"] = {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "relocations"],
            }
        delta_windows.append(dw)

    comparison = {
        "schema_version": 1,
        "issue": 3924,
        "component": "action-dispatch",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "peer_algorithm_sha256": ALGORITHM_SHA256,
        "summary": {
            "baseline_action_dispatch_reloc_windows": len(reg_by_start),
            "peer_witness_windows": len(witness_starts),
            "peer_candidate_windows": len(peers),
            "local_near_call_adjustments": len(local_adjustments),
            "upgraded_windows": stats["upgraded_windows"],
            "upgraded_bytes": stats["upgraded_bytes"],
            "newly_full_raw_equal_windows": stats["newly_full_raw_equal_windows"],
            "newly_full_raw_equal_bytes": stats["newly_full_raw_equal_bytes"],
            "proposed_slots": stats["proposed_slots"],
            "placed_slots": stats["placed_slots"],
            "rejected_predictions": stats["rejected_predictions"],
            "surviving_relocations": stats["surviving_relocations"],
            "original_raw_equal_bytes": stats["original_raw_equal_bytes"],
            "placed_raw_equal_bytes": stats["placed_raw_equal_bytes"],
            "raw_equal_gain_bytes": stats["raw_equal_gain_bytes"],
            "rule_counts": dict(sorted(rule_counts.items())),
        },
        "negative_controls": dict(sorted(nc.items())),
        "records": records,
    }
    delta = {"windows": delta_windows}
    return bytes(placed_blob), bytes(rejected_blob), comparison, delta


def stage_check(root: Path, delta: dict) -> dict:
    bw = bp.load_registry(root)
    components = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    bw_copy = copy.deepcopy(bw)
    bw_copy.pop("shards", None)
    bw_copy["windows"] = [w for w in bw_copy["windows"] if w.get("component") == "action-dispatch"]
    by_id = {w["id"]: i for i, w in enumerate(bw_copy["windows"])}
    by_span = {(w["start"], w["end"]): i for i, w in enumerate(bw_copy["windows"])}
    for w in delta["windows"]:
        if w["id"] in by_id:
            bw_copy["windows"][by_id[w["id"]]] = w
        elif (w["start"], w["end"]) in by_span:
            bw_copy["windows"][by_span[(w["start"], w["end"])]] = w
        else:
            bw_copy["windows"].append(w)
    needed_ev = set(delta["evidence_sha256"])
    for w in bw_copy["windows"]:
        if isinstance(w.get("evidence"), str):
            needed_ev.add(w["evidence"])
        if isinstance(w.get("source"), dict) and isinstance(w["source"].get("path"), str):
            needed_ev.add(w["source"]["path"])
        if isinstance(w.get("relocations"), dict) and isinstance(w["relocations"].get("path"), str):
            needed_ev.add(w["relocations"]["path"])
    bw_copy["evidence_sha256"] = {
        k: v for k, v in bw_copy["evidence_sha256"].items() if k in needed_ev
    }
    bw_copy["evidence_sha256"].update(delta["evidence_sha256"])
    tmp = root / "work/i3924/_staged_bw_ad_reloc.json"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(json.dumps(bw_copy, sort_keys=True), encoding="utf-8")
    try:
        return bp.load_coverage(root, str(tmp.relative_to(root)), components)
    finally:
        if tmp.exists():
            tmp.unlink()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshot-inputs", action="store_true")
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--stage-check", action="store_true")
    args = ap.parse_args()

    if args.snapshot_inputs:
        inp = snapshot_inputs(REPO_ROOT, REPO_ROOT / "research/byte-windows.json")
        (PACKET_DIR / "inputs.json").write_text(json.dumps(inp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"SNAPSHOTTED inputs.json: {len(inp['candidate_windows'])} candidates, "
              f"{len(inp['witness_windows'])} witnesses, {len(inp['evidence_sha256'])} pinned files")

    placed, rejected, comp, delta = run_placement(REPO_ROOT)
    comp_bytes = (json.dumps(comp, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta["evidence_sha256"] = {
        f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
        f"{PACKET_REL}/placed.bin": sha256_bytes(placed),
    }

    s = comp["summary"]
    nc = comp["negative_controls"]
    summary = (
        f"action-dispatch zero-peeking relocations: "
        f"{s['upgraded_windows']}/{s['baseline_action_dispatch_reloc_windows']} windows upgraded "
        f"({s['upgraded_bytes']} B), {s['newly_full_raw_equal_windows']} newly 100% raw-equal "
        f"({s['newly_full_raw_equal_bytes']} B), {s['placed_slots']}/{s['proposed_slots']} slots placed "
        f"({s['rejected_predictions']} rejected), {s['surviving_relocations']} surviving relocs, "
        f"+{s['raw_equal_gain_bytes']} raw-equal B ({s['original_raw_equal_bytes']} -> {s['placed_raw_equal_bytes']}); "
        f"rules={s['rule_counts']}; controls={nc}"
    )

    if args.generate:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
        print(f"GENERATED: {summary}")
    if args.check:
        for name, exp in [("placed.bin", placed), ("rejected.bin", rejected), ("comparison.json", comp_bytes)]:
            require((PACKET_DIR / name).read_bytes() == exp, f"{name} differs from fresh blind derivation")
        print(f"CHECK PASS: {summary}")
    if args.stage_check:
        cov = stage_check(REPO_ROOT, delta)
        c = cov["components"]["action-dispatch"]
        print(f"STAGE CHECK PASS: action-dispatch windows={c['windows']} raw_equal_windows={c['raw_equal_windows']} "
              f"bytes={c['bytes']} raw_equal_bytes={c['raw_equal_bytes']} relocation_bytes={c['relocation_bytes']}")
    if not (args.snapshot_inputs or args.generate or args.check or args.stage_check):
        print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
