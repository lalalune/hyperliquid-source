#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-010-node115-action-dispatch-mapped-inventory.

Unifies all three binary-backed action-dispatch inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-010-node115-action-dispatch-closure (105 skeleton FDEs + 5 .rodata jump tables)
  2. RE-010-node115-action-entry-inventory (565 FDEs across central/timed/recording copies)
  3. All registered node115 action-dispatch byte-windows (Action/ShortActionTag/PerpDeploy
     visitors, DelayedActionTracker/ActionDispatchResult serializers, router helpers & validators)

Verifies every unified FDE boundary directly against artifacts/node/115/hl-node .eh_frame,
verifies jump-table .rodata bytes, enumerates direct E8 call xrefs (internal vs downstream
component vs uncompared), and runs 5 negative corruption controls.
"""
from __future__ import annotations

import argparse
import collections
import copy
import csv
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS_PATH = HERE / "records.json"
INVENTORY_TSV_PATH = HERE / "inventory.tsv"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CLOSURE_RECORDS = ROOT / "research/work-items/RE-010-node115-action-dispatch-closure/records.json"
ENTRY_RECORDS = ROOT / "research/work-items/RE-010-node115-action-entry-inventory/records.json"
ENTRY_TSV = ROOT / "research/work-items/RE-010-node115-action-entry-inventory/entries.tsv"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_admap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_admap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _scan_e8_calls(image, start: int, end: int, fde_starts: set[int]) -> list[int]:
    """Static E8 near-call scan filtered against the verified .eh_frame FDE start table."""
    off = image.offset(start)
    code = image.data[off : off + (end - start)]
    callees: set[int] = set()
    i = 0
    n = len(code) - 5
    while i <= n:
        if code[i] == 0xE8:
            rel = struct.unpack_from("<i", code, i + 1)[0]
            tgt = start + i + 5 + rel
            if tgt in fde_starts:
                callees.add(tgt)
        i += 1
    return sorted(callees)


def _collect_sources():
    closure = json.loads(CLOSURE_RECORDS.read_text())
    closure_fdes: dict[int, dict] = {}
    for grp in (
        "core_dispatch_fdes",
        "router_handler_fdes",
        "shared_admission_helper_fdes",
        "router_caller_fdes",
    ):
        for r in closure[grp]:
            va = int(r["start"], 16)
            idx = r.get("index")
            closure_fdes[va] = {
                "group": grp,
                "name": r.get("name") or f"central_arm_{idx:02d}",
                "role": r.get("role") or f"central router arm {idx} (tag {r.get('tag')})",
            }
    rodata_tables = closure["rodata_constants"]

    entry_rec = json.loads(ENTRY_RECORDS.read_text())
    entry_fdes: dict[int, dict] = {}
    for copy_name, cdata in entry_rec["copies"].items():
        for role, va_hex in (
            (f"{copy_name}_outer_router", cdata["outer_router"]),
            (f"{copy_name}_inner_router", cdata["inner_router"]),
        ):
            va = int(va_hex, 16)
            entry_fdes.setdefault(va, {"copy": copy_name, "roles": []})["roles"].append(role)
        for va_hex in cdata["outer_router_callers"]:
            va = int(va_hex, 16)
            entry_fdes.setdefault(va, {"copy": copy_name, "roles": []})["roles"].append(f"{copy_name}_caller")
        for va_hex in cdata["admission_helpers"]:
            va = int(va_hex, 16)
            entry_fdes.setdefault(va, {"copy": copy_name, "roles": []})["roles"].append(f"{copy_name}_admission_helper")
    for va_hex in entry_rec["admission_helpers_of_all_copies"]:
        va = int(va_hex, 16)
        entry_fdes.setdefault(va, {"copy": "all", "roles": []})["roles"].append("all_copies_admission_helper")

    with ENTRY_TSV.open() as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            cname = row["copy"]
            variant = row["variant"]
            idx = int(row["index"])
            wva = int(row["wrapper_va"], 16)
            entry_fdes.setdefault(wva, {"copy": cname, "roles": []})["roles"].append(
                f"{cname}_wrapper[{idx}:{variant}]"
            )
            if row["handler_va"] != "-":
                hva = int(row["handler_va"], 16)
                entry_fdes.setdefault(hva, {"copy": cname, "roles": []})["roles"].append(
                    f"{cname}_handler[{idx}:{variant}]"
                )

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_ad: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "action-dispatch":
            reg_ad[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    return closure_fdes, rodata_tables, entry_fdes, reg_ad, va_to_comp


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    target_path = ROOT / TARGET_REL
    raw_bytes = target_path.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    image = own.Image(raw_bytes)
    fdes = own.load_fdes(raw_bytes)
    fde_map = dict(fdes)
    fde_starts = set(fde_map)

    closure_fdes, rodata_tables, entry_fdes, reg_ad, va_to_comp = _collect_sources()

    verified_tables = []
    for t in rodata_tables:
        va = int(t["va"], 16)
        want = bytes.fromhex(t["hex"])
        off = image.offset(va)
        got = image.data[off : off + len(want)]
        if got != want:
            raise ValueError(f"rodata jump table mismatch at {t['va']}")
        verified_tables.append({"name": t["name"], "va": t["va"], "bytes": len(want), "hex": t["hex"]})

    union_vas = sorted(set(closure_fdes) | set(entry_fdes) | set(reg_ad))
    union_set = set(union_vas)

    rows_tsv = ["start_va\tend_va\tsize\tin_closure\tin_three_router\tin_registry\tcopy\tcategories\tlabel"]
    entries_summary = []
    category_counts: collections.Counter[str] = collections.Counter()
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    missing_fdes = []

    for va in union_vas:
        if va not in fde_map:
            missing_fdes.append(hex(va))
            continue
        end = fde_map[va]
        size = end - va
        in_c = va in closure_fdes
        in_e = va in entry_fdes
        in_r = va in reg_ad
        if in_r and reg_ad[va]["end"] != end:
            raise ValueError(f"registered window end mismatch at {hex(va)}: {hex(reg_ad[va]['end'])} vs {hex(end)}")

        cats = []
        if in_c:
            cats.append("skeleton:" + closure_fdes[va]["group"])
        if in_e:
            cats.append("three_router")
        if in_r:
            cats.append("registered_window")
        for cat in cats:
            category_counts[cat] += 1

        copy_tag = entry_fdes[va]["copy"] if in_e else ("central" if in_c else "shared_or_codec")
        label = (
            reg_ad[va]["label"]
            if in_r
            else (
                closure_fdes[va]["name"]
                if in_c
                else ",".join(sorted(set(entry_fdes[va]["roles"])))[:120]
            )
        ).replace("\t", " ").replace("\n", " ")

        callees = _scan_e8_calls(image, va, end, fde_starts)
        for callee in callees:
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_c)}\t{int(in_e)}\t{int(in_r)}\t{copy_tag}\t{';'.join(cats)}\t{label}"
        )
        entries_summary.append((va, end, size, in_c, in_e, in_r))

    if missing_fdes:
        raise ValueError(f"unified VAs missing from .eh_frame FDE index: {missing_fdes[:10]}")

    dec11_named_checks = {
        "action_visit_str_0x2ba1af0": 0x2BA1AF0 in union_set or va_to_comp.get(0x2BA1AF0) == "action-wire",
        "central_outer_router_0x2bda7c0": 0x2BDA7C0 in union_set,
        "central_inner_router_0x2bdbaa0": 0x2BDBAA0 in union_set,
        "timed_outer_router_0x54a3a00": 0x54A3A00 in union_set,
        "timed_inner_router_0x55f99b0": 0x55F99B0 in union_set,
        "recording_outer_router_0x54a2f90": 0x54A2F90 in union_set,
        "recording_inner_router_0x55faa80": 0x55FAA80 in union_set,
    }
    if not all(dec11_named_checks.values()):
        raise ValueError(f"Dec 11 named check failed: {dec11_named_checks}")

    tsv_text = "\n".join(rows_tsv) + "\n"
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "action-dispatch",
        "issue": 3924,
        "target_binary": {
            "path": TARGET_REL,
            "size": len(raw_bytes),
            "sha256": TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
        },
        "source_counts": {
            "closure_skeleton_fdes": len(closure_fdes),
            "three_router_entry_fdes": len(entry_fdes),
            "registered_action_dispatch_windows": len(reg_ad),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": sum(e[2] for e in entries_summary),
            "in_all_three": sum(1 for e in entries_summary if e[3] and e[4] and e[5]),
            "only_registered_outside_3router_and_skeleton": sum(
                1 for e in entries_summary if e[5] and not e[3] and not e[4]
            ),
            "only_3router_uncompared": sum(
                1 for e in entries_summary if e[4] and not e[5]
            ),
        },
        "category_counts": dict(sorted(category_counts.items())),
        "rodata_jump_tables": verified_tables,
        "dec11_named_checks": dec11_named_checks,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "note": (
                "Downstream handler callees cross into domain components (staking, bridge, "
                "orderbook, risk, exchange, vaults, dex-registry, foundation, vendored-crates); "
                "total_function_windows for identity stays null until downstream ownership is closed."
            ),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(records: dict, tsv_text: str, fde_map: dict[int, int], image, required_vas: set[int]) -> None:
    if records.get("target_binary", {}).get("sha256") != TARGET_SHA256:
        raise ValueError("target sha256 mismatch")
    if hashlib.sha256(tsv_text.encode()).hexdigest() != records.get("inventory_tsv_sha256"):
        raise ValueError("inventory.tsv sha256 drift")

    lines = tsv_text.splitlines()
    if len(lines) < 2:
        raise ValueError("empty inventory.tsv")
    seen: set[int] = set()
    for row in csv.DictReader(lines, delimiter="\t"):
        va = int(row["start_va"], 16)
        end = int(row["end_va"], 16)
        sz = int(row["size"])
        if va not in fde_map:
            raise ValueError(f"VA {hex(va)} not in #115 .eh_frame")
        if fde_map[va] != end or end - va != sz:
            raise ValueError(f"FDE extent mismatch at {hex(va)}")
        seen.add(va)

    if len(seen) != records["source_counts"]["unified_distinct_fdes"]:
        raise ValueError("unified_distinct_fdes count mismatch")

    missing = required_vas - seen
    if missing:
        raise ValueError(f"required VAs missing from unified inventory: {len(missing)}")

    for t in records["rodata_jump_tables"]:
        va = int(t["va"], 16)
        want = bytes.fromhex(t["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata jump table corrupted at {t['va']}")


def run_negative_controls(records: dict, tsv_text: str, fde_map: dict[int, int], image, required_vas: set[int]) -> list[str]:
    passed = []
    lines = tsv_text.splitlines()

    # Control 1: bad FDE end
    parts = lines[1].split("\t")
    parts[1] = hex(int(parts[1], 16) + 1)
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 1 accepted bad FDE end")
    except ValueError:
        passed.append("corrupted_fde_end")

    # Control 2: unknown VA outside .eh_frame
    parts = lines[1].split("\t")
    parts[0] = "0xdeadbeef"
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 2 accepted unknown VA")
    except ValueError:
        passed.append("unknown_va_outside_eh_frame")

    # Control 3: tampered .rodata jump table
    bad_rec = copy.deepcopy(records)
    h = bad_rec["rodata_jump_tables"][0]["hex"]
    bad_rec["rodata_jump_tables"][0]["hex"] = ("ff" if not h.startswith("ff") else "00") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 3 accepted tampered rodata table")
    except ValueError:
        passed.append("tampered_rodata_jump_table")

    # Control 4: dropped registered action-dispatch window
    reg_lines = [ln for ln in lines[1:] if ln.split("\t")[5] == "1"]
    drop_va = reg_lines[0].split("\t")[0]
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith(drop_va + "\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 4 accepted dropped registered window")
    except ValueError:
        passed.append("dropped_registered_window")

    # Control 5: wrong inventory.tsv sha256
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 5 accepted wrong tsv sha256")
    except ValueError:
        passed.append("inventory_tsv_sha256_mismatch")

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    live_rec, live_tsv = derive()
    if args.write:
        RECORDS_PATH.write_text(json.dumps(live_rec, indent=2, sort_keys=True) + "\n")
        INVENTORY_TSV_PATH.write_text(live_tsv)

    committed_rec = json.loads(RECORDS_PATH.read_text())
    committed_tsv = INVENTORY_TSV_PATH.read_text()

    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    closure_fdes, _, entry_fdes, reg_ad, _ = _collect_sources()
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(closure_fdes) | set(entry_fdes) | (set(reg_ad) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, image, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_skeleton_fdes"] != live_rec["source_counts"]["closure_skeleton_fdes"]:
            raise ValueError("closure_skeleton_fdes count drift")
        if committed_rec["source_counts"]["three_router_entry_fdes"] != live_rec["source_counts"]["three_router_entry_fdes"]:
            raise ValueError("three_router_entry_fdes count drift")
        if committed_rec["rodata_jump_tables"] != live_rec["rodata_jump_tables"]:
            raise ValueError("rodata_jump_tables drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required)
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"skeleton={sc['closure_skeleton_fdes']}, three_router={sc['three_router_entry_fdes']}, "
            f"registered={sc['registered_action_dispatch_windows']}, "
            f"jump_tables={len(committed_rec['rodata_jump_tables'])}, "
            f"controls={len(controls)}/5 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
