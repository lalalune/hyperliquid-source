#!/usr/bin/env python3
"""Zero-peeking independent relocation placement for uncovered node #115 `action-wire` windows (#3912).

Covers uncovered `action-wire` first-party windows strictly disjoint from
`RE-005-i3912-action-wire-peer-relocations` (193 peer-group windows), using three strictly
blind prediction rules (zero target `.text` reads inside any `action-wire` window before the
prediction vector is frozen):

  1. Whole-description `.rodata` 2-tier exact string matching for all 260 uncovered
     `Visitor::expecting(...)` windows (excluding `tuple ` prefix for `struct ` and
     ` with `/`::` suffixes; tier-2 excluding CamelCase identifier continuations).
  2. Pinned `.data.rel.ro` `FIELDS`/`VARIANTS` slice table (`table_va` in pinned serde census
     `records.json`, authenticated in `.data.rel.ro`) placed into the final PC32 `lea`
     relocation of uncovered serde `visit_*` windows.
  3. Held-out non-`action-wire` witness table (`component != "action-wire"`), keyed by
     `(kind, symbol, band4)` / `(kind, symbol)` for unique shared runtime/alloc/crypto/unwind
     callees.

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
import re
import struct
import sys

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-010-i3912-action-wire-remaining-relocations"
PEER_PACKET_COMP = "research/work-items/RE-005-i3912-action-wire-peer-relocations/comparison.json"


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


def parse_target(root: Path) -> tuple[bytes, dict[str, dict]]:
    blob = (root / TARGET_REL).read_bytes()
    require(len(blob) == TARGET_SIZE and sha256_bytes(blob) == TARGET_SHA256,
            "Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    return blob, secs


def find_rodata_description(ro_bytes: bytes, ro_va: int, desc_bytes: bytes) -> int | None:
    """2-tier blind .rodata exact match for serde Visitor::expecting string literals."""
    hits = []
    pos = 0
    n = len(desc_bytes)
    while True:
        idx = ro_bytes.find(desc_bytes, pos)
        if idx < 0:
            break
        pos = idx + 1
        after = ro_bytes[idx + n : idx + n + 6]
        before = ro_bytes[max(0, idx - 6) : idx]
        if desc_bytes.startswith(b"struct ") and before.endswith(b"tuple "):
            continue
        if after.startswith(b" with ") or after.startswith(b"::"):
            continue
        hits.append(ro_va + idx)
    if len(hits) == 1:
        return hits[0]
    t2 = [
        h for h in hits
        if not (h - ro_va + n < len(ro_bytes) and chr(ro_bytes[h - ro_va + n]).isupper())
    ]
    if len(t2) == 1:
        return t2[0]
    return None


def load_peer_excluded_starts(root: Path) -> set[int]:
    p = root / PEER_PACKET_COMP
    if not p.is_file():
        return set()
    doc = json.loads(p.read_text(encoding="utf-8"))
    out = set()
    for key in ("records", "windows"):
        rows = doc.get(key)
        if isinstance(rows, list):
            for r in rows:
                if isinstance(r, dict) and isinstance(r.get("start"), int):
                    out.add(r["start"])
    return out


def snapshot_inputs(root: Path, registry_path: Path) -> dict:
    """Extract immutable baseline candidate & minimal held-out witness descriptors into inputs.json."""
    bw = json.loads(registry_path.read_text(encoding="utf-8"))
    pins = bw["evidence_sha256"]
    excluded_starts = load_peer_excluded_starts(root)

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
        if w.get("target") != "node115" or w.get("component") != "action-wire" or w.get("dependency"):
            continue
        if w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        if w["start"] in excluded_starts or not w.get("relocations"):
            continue
        candidates.append(w)
        for r in get_rels(w):
            sym = r.get("symbol") or r.get("name") or ""
            k = r.get("kind", r.get("type"))
            if sym and not sym.startswith(".rodata") and not sym.startswith("anon.") and k in (4, 9, 41, 42):
                wanted_syms.add(sym)
    candidates.sort(key=lambda x: x["start"])

    # Collect held-out non-action-wire witness windows mentioning any wanted symbol.
    witness_windows = []
    for w in bw["windows"]:
        if w.get("target") != "node115" or w.get("component") == "action-wire":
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
        "excluded_peer_window_count": len(excluded_starts),
        "evidence_sha256": {p: pins[p] for p in sorted(used_files)},
        "candidate_windows": candidates,
        "witness_windows": witness_windows,
    }


def run_placement(root: Path, inputs_path: Path | None = None) -> tuple[bytes, bytes, dict, dict]:
    blob, secs = parse_target(root)
    ro = secs[".rodata"]
    ro_bytes = blob[ro["offset"] : ro["offset"] + ro["size"]]
    ro_va = ro["address"]
    drel = secs[".data.rel.ro"]
    drel_lo, drel_hi = drel["address"], drel["address"] + drel["size"]
    tx = secs[".text"]
    tx_va, tx_off = tx["address"], tx["offset"]

    inp_file = inputs_path or (PACKET_DIR / "inputs.json")
    inp = json.loads(inp_file.read_text(encoding="utf-8"))
    require(inp["target_sha256"] == TARGET_SHA256, "inputs.json target digest mismatch")
    pins = inp["evidence_sha256"]
    excluded_starts = load_peer_excluded_starts(root)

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

    def get_record_and_rels(w: dict) -> tuple[dict, list[dict]]:
        ref = w["relocations"]
        doc = load_ev(ref["path"])
        parent = doc
        for k in ref["pointer"][:-1]:
            parent = parent[k]
        rels = parent[ref["pointer"][-1]]
        if isinstance(rels, dict):
            rels = [rels]
        return parent, rels

    # Phase 1: Build held-out symbol witness table STRICTLY from non-action-wire windows.
    sym_by_band: dict[tuple[int, str, int], set[int]] = defaultdict(set)
    sym_global: dict[tuple[int, str], set[int]] = defaultdict(set)
    for w in inp["witness_windows"]:
        require(w["component"] != "action-wire", "Witness window cannot belong to action-wire")
        start = w["start"]
        b = band4(start)
        _, rels = get_record_and_rels(w)
        for r in rels:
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

    # Phase 2: Generate ALL blind predictions BEFORE reading any target action-wire .text byte.
    candidates = sorted(inp["candidate_windows"], key=lambda x: x["start"])
    for w in candidates:
        require(w["start"] not in excluded_starts, f"Candidate overlaps peer packet at {w['start']:#x}")

    frozen_predictions: dict[int, dict[int, tuple[int, str]]] = {}
    source_bodies: dict[int, bytes] = {}
    window_rels: dict[int, list[dict]] = {}

    for w in candidates:
        start = w["start"]
        src = load_src(w)
        parent, rels = get_record_and_rels(w)
        source_bodies[start] = src
        window_rels[start] = rels
        preds: dict[int, tuple[int, str]] = {}

        # Rule 1: Visitor::expecting whole-description .rodata match
        if "expecting" in w["label"] and len(rels) == 1 and rels[0].get("kind", rels[0].get("type")) == 2:
            m = re.search(r"expecting ?\((.+)\) \(0x[0-9a-f]+\)$", w["label"])
            if m:
                va = find_rodata_description(ro_bytes, ro_va, m.group(1).encode("utf-8"))
                if va is not None:
                    preds[0] = (va, "rodata_expecting_desc")

        # Rule 2: Pinned .data.rel.ro FIELDS/VARIANTS table_va in final PC32 `lea` of serde visit_*
        tva = parent.get("table_va") if isinstance(parent, dict) else None
        if isinstance(tva, int) and drel_lo <= tva < drel_hi:
            pc32_indices = [i for i, r in enumerate(rels) if r.get("kind", r.get("type")) == 2]
            if pc32_indices:
                last_i = pc32_indices[-1]
                pos = rels[last_i]["offset"]
                if last_i not in preds and pos >= 3 and src[pos - 3 : pos] in (
                    b"\x48\x8d\x0d", b"\x48\x8d\x15", b"\x48\x8d\x05", b"\x4c\x8d\x05",
                ):
                    preds[last_i] = (tva, "pinned_serde_table_va")

        # Rule 3: Held-out non-action-wire unique symbol witness table
        b = band4(start)
        for i, r in enumerate(rels):
            if i in preds:
                continue
            sym = r.get("symbol") or r.get("name") or ""
            k = r.get("kind", r.get("type"))
            if not sym or sym.startswith(".rodata") or sym.startswith("anon.") or k not in (4, 9, 41, 42):
                continue
            if (k, sym, b) in unique_by_band:
                preds[i] = (unique_by_band[(k, sym, b)], "heldout_symbol_band4")
            elif (k, sym) in unique_global:
                preds[i] = (unique_global[(k, sym)], "heldout_symbol_global")

        if preds:
            frozen_predictions[start] = preds

    # Phase 3: Evaluate frozen predictions against authenticated target #115 .text bytes.
    placed_blob = bytearray()
    rejected_blob = bytearray()
    records = []
    delta_windows = []
    rule_counts: Counter[str] = Counter()
    stats = Counter()
    nc = Counter()

    for w in candidates:
        start, end = w["start"], w["end"]
        if start not in frozen_predictions:
            continue
        preds = frozen_predictions[start]
        src = source_bodies[start]
        rels = window_rels[start]
        target = blob[tx_off + (start - tx_va) : tx_off + (end - tx_va)]
        require(len(target) == end - start and sha256_bytes(target) == w["target_body_sha256"],
                f"Target body digest mismatch at {start:#x}")

        orig_cmp = bp.compare(src, target, rels)
        require(orig_cmp["relocation_qualified"], f"Baseline window not relocation-qualified at {start:#x}")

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
            disp = dest_va + addend - (start + pos)
            if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                stats["rejected_predictions"] += 1
                rejected_fields.append({"offset": pos, "kind": kind, "proposed": dest_va, "rule": rule})
                surviving_relocs.append(r)
                continue
            enc = struct.pack("<i", disp)
            if enc == target[pos : pos + 4]:
                nc["shift_plus8_tested"] += 1
                shifted = struct.pack("<i", dest_va + 8 + addend - (start + pos))
                require(shifted != target[pos : pos + 4], f"+8 shift matched at {start:#x}+{pos}")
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
        require(new_cmp["relocation_qualified"], f"Placed body broke relocation_qualified at {start:#x}")
        require(new_cmp["raw_equal_bytes"] >= orig_cmp["raw_equal_bytes"],
                f"Placed body lost raw-equal bytes at {start:#x}")

        reverted = bytearray(placed)
        for pf in placed_fields:
            reverted[pf["offset"] : pf["offset"] + 4] = b"\x00\x00\x00\x00"
        require(bytes(reverted) == src, f"Reversibility failed at {start:#x}")
        nc["reversibility_verified"] += 1

        masked = set()
        for sr in surviving_relocs:
            masked.update(range(sr["offset"], sr["offset"] + 4))
        flip_pos = next(idx for idx in range(len(placed)) if idx not in masked)
        mut = bytearray(placed)
        mut[flip_pos] ^= 1
        nc["bitflip_tested"] += 1
        require(not bp.compare(bytes(mut), target, surviving_relocs)["relocation_qualified"],
                f"1-bit flip not rejected at {start:#x}+{flip_pos}")
        nc["bitflip_rejected"] += 1

        src_off = len(placed_blob)
        placed_blob.extend(placed)
        rec_idx = len(records)
        is_full_raw = new_cmp["raw_equal"]
        gain = new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]

        stats["upgraded_windows"] += 1
        stats["upgraded_bytes"] += end - start
        stats["original_raw_equal_bytes"] += orig_cmp["raw_equal_bytes"]
        stats["placed_raw_equal_bytes"] += new_cmp["raw_equal_bytes"]
        stats["raw_equal_gain_bytes"] += gain
        stats["surviving_relocations"] += len(surviving_relocs)
        if is_full_raw:
            stats["newly_full_raw_equal_windows"] += 1
            stats["newly_full_raw_equal_bytes"] += end - start

        records.append({
            "id": w["id"],
            "label": w["label"],
            "component": "action-wire",
            "start": start,
            "end": end,
            "bytes": end - start,
            "target_body_sha256": w["target_body_sha256"],
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(placed),
            "prior_source_body_sha256": w["source"]["body_sha256"],
            "prior_evidence": w["evidence"],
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
            "component": "action-wire",
            "target": "node115",
            "start": start,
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
        "issue": 3912,
        "component": "action-wire",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "disjoint_from": [PEER_PACKET_COMP],
        "excluded_peer_window_count": inp["excluded_peer_window_count"],
        "summary": {
            "uncovered_action_wire_reloc_windows": len(candidates),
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
    bw_copy["windows"] = [w for w in bw_copy["windows"] if w.get("component") == "action-wire"]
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
        for key in ("evidence",):
            if isinstance(w.get(key), str):
                needed_ev.add(w[key])
        if isinstance(w.get("source"), dict) and isinstance(w["source"].get("path"), str):
            needed_ev.add(w["source"]["path"])
        if isinstance(w.get("relocations"), dict) and isinstance(w["relocations"].get("path"), str):
            needed_ev.add(w["relocations"]["path"])
    bw_copy["evidence_sha256"] = {
        k: v for k, v in bw_copy["evidence_sha256"].items() if k in needed_ev
    }
    bw_copy["evidence_sha256"].update(delta["evidence_sha256"])
    tmp = root / "work/i3912/_staged_bw_remaining.json"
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
        f"action-wire remaining zero-peeking relocations: "
        f"{s['upgraded_windows']}/{s['uncovered_action_wire_reloc_windows']} windows upgraded "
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
        c = cov["components"]["action-wire"]
        print(f"STAGE CHECK PASS: action-wire windows={c['windows']} raw_equal_windows={c['raw_equal_windows']} "
              f"bytes={c['bytes']} raw_equal_bytes={c['raw_equal_bytes']} relocation_bytes={c['relocation_bytes']}")
    if not (args.snapshot_inputs or args.generate or args.check or args.stage_check):
        print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
