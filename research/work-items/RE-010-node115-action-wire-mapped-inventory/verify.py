#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-010-node115-action-wire-mapped-inventory.

Unifies all binary-backed action-wire inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. Legacy RE-010-node115-action-wire-closure: all 15 Location FDEs across all 5 observed
     l1/src/action/*.rs files + 4 genuine action-wire supporting FDEs (0x36c3180, 0x2bce570,
     0x46ef710, 0x169e950), explicitly auditing and excluding the 2 foundation library FDEs
     flagged in Dec 11 review (0x44e5db0 alloc::slice::Concat::concat and 0x1680500
     core::fmt::write) while binding the true #115 signing/serializer/recovery/error-display
     entrypoints (0x36c2050, 0x36aadf0, 0x3713300, 0x36b3f80, 0x4d84400, 0x4d86d80, etc.).
  2. All registered node115 action-wire byte-windows (fp-action-wire.json + inline).
  3. All #115 FDEs cited across all 14 action-wire implementation_paths plus the 3 path
     dependencies noted in the Dec 11 review (src/l1-shared, src/node115-action-msgpack-identifier,
     src/node115-vault-address).
  4. All strictly action-wire-bracketed residual .eh_frame FDEs and static E8 call xrefs.

Verifies every unified FDE directly against artifacts/node/115/hl-node .eh_frame, checks all
13 .data.rel.ro Location records, 5 .rodata literals, 7 .rodata jump tables (970 arms),
6 genuine instruction anchors, and runs 5 negative corruption controls.
"""
from __future__ import annotations

import argparse
import collections
import copy
import csv
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS_PATH = HERE / "records.json"
INVENTORY_TSV_PATH = HERE / "inventory.tsv"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CLOSURE_JSON = ROOT / "research/work-items/RE-010-node115-action-wire-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

EXTRA_PATH_DEPS = (
    "src/l1-shared",
    "src/node115-action-msgpack-identifier",
    "src/node115-vault-address",
)

EXCLUDED_FOUNDATION_FDES: dict[int, str] = {
    0x44E5DB0: "foundation: alloc <[V] as Concat<T>>::concat (excluded from action-wire own FDEs)",
    0x1680500: "foundation: core::fmt::write (excluded from action-wire own FDEs)",
}

CORE_ACTION_WIRE_FDES: dict[int, str] = {
    0x36C2050: "standalone_signer_dispatch_92",
    0x36C3180: "multisig_payload_signer_dispatch_92",
    0x36AADF0: "direct_l1_action_signer",
    0x3713300: "signer_recovery_collector",
    0x2BCE570: "action_serializer_dispatch_1_92",
    0x36B3F80: "action_serializer_dispatch_2_92",
    0x4D84400: "action_serializer_dispatch_3_92",
    0x4D86D80: "action_serializer_dispatch_4_92",
    0x46EF710: "error_display_418_tags",
    0x169E950: "eip712_domain_separator",
    0x36AA9A0: "rmp_signable_connection_id_1",
    0x3C267E0: "rmp_signable_connection_id_2",
    0x421BB70: "rmp_signable_connection_id_3",
    0x283B5B0: "user_outcome_executor_node",
    0x567C830: "user_outcome_executor_replica_1",
    0x567D220: "user_outcome_executor_replica_2",
    0x283C6B0: "vault_transfer_fold_action_result_1",
    0x532F980: "vault_transfer_fold_action_result_2",
    0x532FA40: "vault_transfer_fold_action_result_3",
    0x246CD10: "withdraw3_fold_action_result_1",
    0x59DA3E0: "withdraw3_fold_action_result_2",
    0x59DA4A0: "withdraw3_fold_action_result_3",
    0x28CD7A0: "vote_global_1",
    0x538CD30: "vote_global_2",
    0x5397B50: "vote_global_3",
}

RODATA_JUMP_TABLES = (
    {"name": "standalone_signer_92", "table_va": "0x79a9f0", "entries": 92, "fde_start": "0x36c2050"},
    {"name": "multisig_payload_signer_92", "table_va": "0x79b120", "entries": 92, "fde_start": "0x36c3180"},
    {"name": "action_serializer_1_92", "table_va": "0x60974c", "entries": 92, "fde_start": "0x2bce570"},
    {"name": "action_serializer_2_92", "table_va": "0x79a0cc", "entries": 92, "fde_start": "0x36b3f80"},
    {"name": "action_serializer_3_92", "table_va": "0x914824", "entries": 92, "fde_start": "0x4d84400"},
    {"name": "action_serializer_4_92", "table_va": "0x914994", "entries": 92, "fde_start": "0x4d86d80"},
    {"name": "error_display_418", "table_va": "0x7d8c1c", "entries": 418, "fde_start": "0x46ef710"},
)

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_awmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_awmap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _scan_e8_calls(image, start: int, end: int, fde_starts: set[int]) -> list[int]:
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


def _collect_sources(fde_map: dict[int, int]):
    cl = json.loads(CLOSURE_JSON.read_text())
    closure_fdes: dict[int, dict] = {}
    for r in cl["action_wire_location_fdes"]:
        va = int(r["start"], 16)
        closure_fdes[va] = {
            "group": "location_fde",
            "role": ",".join(r.get("source_files", [])),
        }
    for r in cl["action_wire_business_fdes"]:
        va = int(r["start"], 16)
        if va in EXCLUDED_FOUNDATION_FDES:
            continue
        closure_fdes[va] = {
            "group": "business_fde",
            "role": r.get("name", "business_fde"),
        }

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_aw: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "action-wire":
            reg_aw[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    comps = json.loads(COMPONENTS_JSON.read_text())
    aw_paths = list(next(c["implementation_paths"] for c in comps["components"] if c["id"] == "action-wire"))
    all_paths = aw_paths + [p for p in EXTRA_PATH_DEPS if (ROOT / p).is_dir() and p not in aw_paths]
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in all_paths:
        for f in (ROOT / p_rel).rglob("*.rs"):
            posix = f.as_posix()
            if "/vendor/" in posix or "/target/" in posix:
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in EXCLUDED_FOUNDATION_FDES:
                    continue
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "action-wire"):
                    src_cited[va].add(rel_f)
    for va, role in CORE_ACTION_WIRE_FDES.items():
        if va in fde_map:
            src_cited[va].add(f"core_named:{role}")

    sorted_fdes = sorted(fde_map.keys())
    known_aw = set(closure_fdes) | set(reg_aw) | set(src_cited)
    bracketed: set[int] = set()
    prev_owner: str | None = None
    run: list[int] = []
    for va in sorted_fdes:
        if va in known_aw:
            owner = "action-wire"
        elif va in va_to_comp:
            owner = va_to_comp[va]
        else:
            owner = None
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "action-wire" and owner == "action-wire":
                bracketed.update(run)
            run = []
            prev_owner = owner

    return cl, closure_fdes, reg_aw, src_cited, bracketed, va_to_comp, all_paths


def _verify_jump_table(image, fde_map: dict[int, int], jt: dict) -> dict:
    tva = int(jt["table_va"], 16)
    entries = int(jt["entries"])
    fva = int(jt["fde_start"], 16)
    if fva not in fde_map:
        raise ValueError(f"jump table {jt['name']} FDE {hex(fva)} missing from .eh_frame")
    fend = fde_map[fva]
    off = image.offset(tva)
    tgts = [tva + struct.unpack_from("<i", image.data, off + i * 4)[0] for i in range(entries)]
    in_bounds = sum(1 for t in tgts if fva <= t < fend)
    if in_bounds != entries:
        raise ValueError(f"jump table {jt['name']} @ {jt['table_va']}: {in_bounds}/{entries} targets inside {hex(fva)}..{hex(fend)}")
    return {
        "name": jt["name"],
        "table_va": jt["table_va"],
        "entries": entries,
        "fde_start": hex(fva),
        "fde_end": hex(fend),
        "distinct_targets": len(set(tgts)),
        "table_sha256": hashlib.sha256(image.data[off : off + entries * 4]).hexdigest(),
    }


def derive() -> tuple[dict, str]:
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    own = _load_ownership()
    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map.keys())

    cl, closure_fdes, reg_aw, src_cited, bracketed, va_to_comp, all_paths = _collect_sources(fde_map)

    excluded_audit = []
    for va, note in sorted(EXCLUDED_FOUNDATION_FDES.items()):
        if va not in fde_map:
            raise ValueError(f"excluded FDE {hex(va)} missing from .eh_frame")
        if va_to_comp.get(va) != "foundation":
            raise ValueError(f"excluded FDE {hex(va)} expected foundation, got {va_to_comp.get(va)}")
        excluded_audit.append({
            "va": hex(va),
            "end": hex(fde_map[va]),
            "size": fde_map[va] - va,
            "registered_component": va_to_comp[va],
            "note": note,
        })

    locations_verified = []
    for loc in cl["locations"]:
        lva = int(loc["va"], 16)
        loff = image.offset(lva)
        _, str_len, line, col = struct.unpack_from("<QQII", raw_bytes, loff)
        if str_len != len(loc["file"]) or line != loc["line"] or col != loc["col"]:
            raise ValueError(f"Location mismatch at {loc['va']}: len={str_len} line={line} col={col}")
        locations_verified.append(loc)

    rodata_literals = []
    for lit in cl["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if raw_bytes[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")
        rodata_literals.append({"name": lit["name"], "va": lit["va"], "ascii": lit["ascii"]})

    jump_tables = [_verify_jump_table(image, fde_map, jt) for jt in RODATA_JUMP_TABLES]

    instruction_anchors = []
    for anc in cl["instruction_anchors"]:
        va = int(anc["va"], 16)
        if va in EXCLUDED_FOUNDATION_FDES:
            continue
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if raw_bytes[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")
        instruction_anchors.append({"name": anc["name"], "va": anc["va"], "hex": anc["hex"]})

    union_vas = sorted(set(closure_fdes) | set(reg_aw) | set(src_cited) | bracketed)
    union_set = set(union_vas)
    if union_set & set(EXCLUDED_FOUNDATION_FDES):
        raise ValueError("excluded foundation FDE leaked into action-wire union")

    rows_tsv = ["start_va\tend_va\tsize\tin_closure\tin_registry\tin_src_cited\tin_bracket\tcategories\tlabel"]
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    total_bytes = 0

    for va in union_vas:
        end = fde_map[va]
        size = end - va
        total_bytes += size
        in_c = va in closure_fdes
        in_r = va in reg_aw
        in_s = va in src_cited
        in_b = va in bracketed
        if in_r and reg_aw[va]["end"] != end:
            raise ValueError(f"registered window end mismatch at {hex(va)}")

        cats = []
        if in_c:
            cats.append("closure:" + closure_fdes[va]["group"])
        if in_r:
            cats.append("registered_window")
        if in_s:
            cats.append("src_cited")
        if in_b:
            cats.append("action_wire_bracketed_residual")

        if va in CORE_ACTION_WIRE_FDES:
            label = f"core:{CORE_ACTION_WIRE_FDES[va]}"
        elif in_r:
            label = reg_aw[va]["label"]
        elif in_c:
            label = closure_fdes[va]["role"]
        elif in_s:
            label = "src_cited:" + ",".join(sorted(src_cited[va]))[:100]
        else:
            label = "action_wire_bracketed_uncompared_fde"
        label = label.replace("\t", " ").replace("\n", " ")

        for callee in _scan_e8_calls(image, va, end, fde_starts):
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_c)}\t{int(in_r)}\t{int(in_s)}\t{int(in_b)}\t{';'.join(cats)}\t{label}"
        )

    core_checks = {f"{name}_{hex(va)}": va in union_set for va, name in CORE_ACTION_WIRE_FDES.items()}
    if not all(core_checks.values()):
        raise ValueError(f"core action-wire FDE check failed: {core_checks}")

    tsv_text = "\n".join(rows_tsv) + "\n"
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "action-wire",
        "issue": 3912,
        "target_binary": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size_bytes": len(raw_bytes),
        },
        "claim_status": (
            "observation for .eh_frame FDE extents, .data.rel.ro Locations, .rodata literals/jump tables, "
            "instruction anchors, and static E8 call xrefs; supports mapped gate only "
            "(total_function_windows for identity stays null pending uncompared outbound callee attribution)"
        ),
        "total_function_windows": None,
        "implementation_and_path_dep_crates": all_paths,
        "source_counts": {
            "closure_owned_fdes": len(closure_fdes),
            "closure_excluded_foundation_fdes": len(EXCLUDED_FOUNDATION_FDES),
            "registered_action_wire_windows": len(reg_aw),
            "src_cited_action_wire_fdes": len(src_cited),
            "src_cited_unregistered_fdes": len(set(src_cited) - set(reg_aw)),
            "action_wire_bracketed_residual_fdes": len(bracketed),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": total_bytes,
            "verified_locations": len(locations_verified),
            "verified_rodata_literals": len(rodata_literals),
            "verified_rodata_jump_tables": len(jump_tables),
            "verified_rodata_jump_table_arms": sum(jt["entries"] for jt in jump_tables),
            "verified_instruction_anchors": len(instruction_anchors),
        },
        "call_graph": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_component": dict(sorted(outbound_by_comp.items())),
            "distinct_uncompared_outbound_callees": len(outbound_uncompared),
        },
        "excluded_foundation_fdes": excluded_audit,
        "core_action_wire_checks": core_checks,
        "locations": locations_verified,
        "rodata_literals": rodata_literals,
        "rodata_jump_tables": jump_tables,
        "instruction_anchors": instruction_anchors,
        "inventory_tsv": "inventory.tsv",
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(
    records: dict,
    tsv_text: str,
    fde_map: dict[int, int],
    image,
    required_vas: set[int],
) -> None:
    if records["target_binary"]["sha256"] != TARGET_SHA256:
        raise ValueError("target sha256 mismatch in records")
    if records.get("total_function_windows") is not None:
        raise ValueError("total_function_windows must remain null until full denominator is closed")
    if hashlib.sha256(tsv_text.encode()).hexdigest() != records["inventory_tsv_sha256"]:
        raise ValueError("inventory.tsv sha256 mismatch")

    seen: set[int] = set()
    total_bytes = 0
    reader = csv.DictReader(tsv_text.splitlines(), delimiter="\t")
    for row in reader:
        va = int(row["start_va"], 16)
        end = int(row["end_va"], 16)
        size = int(row["size"])
        if va in EXCLUDED_FOUNDATION_FDES:
            raise ValueError(f"excluded foundation FDE {hex(va)} must not appear in action-wire inventory")
        if va in seen:
            raise ValueError(f"duplicate FDE {hex(va)} in inventory.tsv")
        seen.add(va)
        if va not in fde_map or fde_map[va] != end or (end - va) != size:
            raise ValueError(f"FDE extent mismatch at {hex(va)}: got {hex(end)} ({size} B), expected {hex(fde_map.get(va, 0))}")
        total_bytes += size

    sc = records["source_counts"]
    if len(seen) != sc["unified_distinct_fdes"] or total_bytes != sc["unified_total_bytes"]:
        raise ValueError("unified count or total_bytes mismatch")

    missing_req = required_vas - seen
    if missing_req:
        raise ValueError(f"missing required action-wire FDEs: {[hex(x) for x in sorted(missing_req)[:5]]}")

    for loc in records["locations"]:
        lva = int(loc["va"], 16)
        loff = image.offset(lva)
        _, str_len, line, col = struct.unpack_from("<QQII", image.data, loff)
        if str_len != len(loc["file"]) or line != loc["line"] or col != loc["col"]:
            raise ValueError(f"Location mismatch at {loc['va']}")

    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")

    for jt in records["rodata_jump_tables"]:
        v = _verify_jump_table(image, fde_map, jt)
        if v["table_sha256"] != jt["table_sha256"] or v["distinct_targets"] != jt["distinct_targets"]:
            raise ValueError(f"jump table hash/target mismatch for {jt['name']}")

    for anc in records["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")


def run_negative_controls(records: dict, tsv_text: str, fde_map: dict[int, int], image, required_vas: set[int]) -> list[str]:
    passed: list[str] = []
    lines = tsv_text.splitlines()

    # Control 1: corrupted FDE end VA in inventory.tsv
    parts = lines[1].split("\t")
    parts[1] = hex(int(parts[1], 16) + 1)
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 1 accepted corrupted FDE end VA")
    except ValueError:
        passed.append("corrupted_fde_end")

    # Control 2: tampered rodata jump table digest
    bad_rec = copy.deepcopy(records)
    bad_rec["rodata_jump_tables"][0]["table_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 2 accepted tampered jump table sha256")
    except ValueError:
        passed.append("tampered_jump_table_sha256")

    # Control 3: re-injected excluded foundation FDE (0x44e5db0)
    f_va = 0x44E5DB0
    f_end = fde_map[f_va]
    f_row = f"{hex(f_va)}\t{hex(f_end)}\t{f_end - f_va}\t1\t0\t0\t0\tclosure:business_fde\tfoundation_leak"
    bad_tsv = tsv_text + f_row + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] += 1
    bad_rec["source_counts"]["unified_total_bytes"] += f_end - f_va
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 3 accepted re-injected foundation FDE")
    except ValueError:
        passed.append("reinjected_excluded_foundation_fde")

    # Control 4: dropped core action-wire FDE (0x36c2050 standalone signer dispatch)
    drop_va = 0x36C2050
    drop_size = fde_map[drop_va] - drop_va
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x36c2050\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["source_counts"]["unified_total_bytes"] -= drop_size
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 4 accepted dropped core standalone signer dispatch FDE")
    except ValueError:
        passed.append("dropped_core_standalone_signer_fde")

    # Control 5: wrong inventory.tsv sha256
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 5 accepted wrong inventory.tsv sha256")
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
    _, closure_fdes, reg_aw, _, _, _, _ = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(closure_fdes) | set(CORE_ACTION_WIRE_FDES) | (set(reg_aw) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, image, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_owned_fdes"] != live_rec["source_counts"]["closure_owned_fdes"]:
            raise ValueError("closure_owned_fdes count drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required)
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"closure_owned={sc['closure_owned_fdes']} (excluded_foundation={sc['closure_excluded_foundation_fdes']}), "
            f"registered={sc['registered_action_wire_windows']}, src_cited={sc['src_cited_action_wire_fdes']}, "
            f"bracketed={sc['action_wire_bracketed_residual_fdes']}, "
            f"jump_tables={sc['verified_rodata_jump_tables']} ({sc['verified_rodata_jump_table_arms']} arms), "
            f"controls={len(controls)}/5 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
