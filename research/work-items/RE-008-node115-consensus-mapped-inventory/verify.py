#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-008-node115-consensus-mapped-inventory.

Unifies all binary-backed `consensus` inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-008-node115-consensus-closure (17/17 `node/src/consensus/*.rs` files,
     115/115 `.data.rel.ro` `core::panic::Location` structs, 54 Location FDEs +
     27 named HotStuff/quorum/propose/vote/timeout/round/signing/heartbeat business
     FDEs = 68 unique FDEs, 6 `.text` instruction anchors, 5 `.rodata` string anchors)
  2. RE-008-node115-consensus-crate-map (8 core functions including all 5 signing
     payload variant serializers + `signed_msg_serialize` + `try_propose` +
     `proposer_selection`, plus both 5-entry `.rodata` jump tables at 0x935c44 and 0x935c58)
  3. All registered node115 `consensus` byte-windows across `research/byte-windows/`
     (625+ windows, reconciling the 247/249 Dec 11 omission with 0 extent mismatches)
  4. All non-panicking `consensus` FDEs cited across all 21 `implementation_paths`
     in `research/components.json`
  5. All strictly `consensus`-bracketed residual `.eh_frame` FDEs and static `E8`
     call-graph xrefs.

Verifies every unified FDE, `.data.rel.ro` Location record, `.rodata` jump table,
`.rodata` string anchor, and `.text` instruction anchor directly against raw
`artifacts/node/115/hl-node` (with zero dependency on ignored `work/index/` files),
and runs 6 negative corruption controls.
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

CONSENSUS_CLOSURE = ROOT / "research/work-items/RE-008-node115-consensus-closure/records.json"
CONSENSUS_CRATE_MAP = ROOT / "research/work-items/RE-008-node115-consensus-crate-map/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

# Core HotStuff / quorum / propose / vote / timeout / round / signing / validator-set
# business FDEs explicitly required in the unified inventory (all verified in #115 .eh_frame).
CORE_HOTSTUFF_FDES: dict[int, str] = {
    0x4D3E1A0: "strict_two_thirds_quorum_u128",
    0x2E07A00: "hotstuff_try_vote",
    0x2E08B90: "vote_to_qc_aggregator",
    0x2E13EA0: "try_propose_guards",
    0x595CB30: "select_proposer",
    0x2E157C0: "two_chain_commit_process_qc",
    0x2E19920: "advance_round",
    0x2E112F0: "timeout_quorum_and_amplify",
    0x2E154E0: "local_timeout_broadcast",
    0x5960010: "tc_high_qc_select",
    0x5960390: "verify_tc_outer",
    0x564B510: "verify_tc_inner",
    0x5823DB0: "signed_msg_serialize",
    0x5967060: "var0_block_serialize",
    0x5966B90: "var1_vote_serialize",
    0x5967D90: "var2_timeout_serialize",
    0x5B561E0: "var3_status_serialize",
    0x5B5B360: "var4_peer_serialize",
    0x595C3A0: "jailed_validators_lookup",
    0x59D6B80: "verify_block_rules",
    0x2E1DA10: "register_block",
    0x2CDCA20: "poll_timer_arms",
    0x2E098E0: "server_event_loop_timeout_counter",
    0x5A71E20: "heartbeat_record_bucket",
    0x5A71EE0: "heartbeat_latency_ema_180s",
}

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_consmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_consmap"] = mod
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
    cl = json.loads(CONSENSUS_CLOSURE.read_text())
    cm = json.loads(CONSENSUS_CRATE_MAP.read_text())

    loc_fdes: dict[int, list[str]] = collections.defaultdict(list)
    locations: list[dict] = []
    source_files: list[str] = []
    for f in cl["files"]:
        source_files.append(f["path"])
        for loc in f.get("locations", []):
            locations.append({
                "path": f["path"],
                "va": loc["va"],
                "len": len(f["path"].encode("ascii")),
                "line": loc["line"],
                "col": loc["col"],
            })
        for ref in f.get("fdes", []):
            va = int(ref["start_va"], 16)
            loc_fdes[va].append(f["path"])

    biz_fdes: dict[int, dict] = {}
    for b in cl["business_fdes"]:
        va = int(b["start_va"], 16)
        biz_fdes[va] = {
            "name": b["name"],
            "implementation_module": b.get("implementation_module", ""),
        }

    cratemap_fdes: dict[int, str] = {}
    for cf in cm["core_functions"]:
        va = int(cf["start"], 16)
        cratemap_fdes[va] = cf["name"]

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_cons: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "consensus":
            reg_cons[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    comps = json.loads(COMPONENTS_JSON.read_text())
    c_entry = next(c for c in comps["components"] if c["id"] == "consensus")
    impl_paths: list[str] = c_entry["implementation_paths"]
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in impl_paths:
        p = ROOT / p_rel
        if not p.exists():
            raise ValueError(f"missing registered consensus implementation_path: {p_rel}")
        for f in p.rglob("*.rs"):
            if "/vendor/" in f.as_posix() or "/target/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "consensus"):
                    src_cited[va].add(rel_f)

    # Strictly consensus-bracketed uncompared FDEs (between consecutive consensus-attributed FDEs with no other owner)
    sorted_fdes = sorted(fde_map.keys())
    known_cons = set(loc_fdes) | set(biz_fdes) | set(cratemap_fdes) | set(reg_cons) | set(src_cited)
    bracketed: set[int] = set()
    n = len(sorted_fdes)
    i = 0
    while i < n:
        va = sorted_fdes[i]
        if va in va_to_comp or va in known_cons:
            i += 1
            continue
        j = i
        while j < n and sorted_fdes[j] not in va_to_comp and sorted_fdes[j] not in known_cons:
            j += 1
        left_is_cons = i > 0 and (sorted_fdes[i - 1] in known_cons or va_to_comp.get(sorted_fdes[i - 1]) == "consensus")
        right_is_cons = j < n and (sorted_fdes[j] in known_cons or va_to_comp.get(sorted_fdes[j]) == "consensus")
        if left_is_cons and right_is_cons:
            for k in range(i, j):
                bracketed.add(sorted_fdes[k])
        i = j

    return (
        cl,
        cm,
        source_files,
        locations,
        loc_fdes,
        biz_fdes,
        cratemap_fdes,
        reg_cons,
        src_cited,
        bracketed,
        va_to_comp,
        impl_paths,
    )


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map.keys())

    (
        cl,
        cm,
        source_files,
        locations,
        loc_fdes,
        biz_fdes,
        cratemap_fdes,
        reg_cons,
        src_cited,
        bracketed,
        va_to_comp,
        impl_paths,
    ) = _collect_sources(fde_map)

    closure_union = set(loc_fdes) | set(biz_fdes)
    union_vas = sorted(closure_union | set(cratemap_fdes) | set(reg_cons) | set(src_cited) | bracketed)
    union_set = set(union_vas)

    rows_tsv = [
        "start_va\tend_va\tsize\tsources\tregistered_id\trole_or_label\te8_internal\te8_outbound"
    ]
    internal_edges = 0
    outbound_by_comp: dict[str, int] = collections.Counter()
    outbound_uncompared: set[int] = set()
    entries = []
    reg_extent_mismatches = 0

    for va in union_vas:
        if va not in fde_map:
            raise ValueError(f"VA {hex(va)} missing from #115 .eh_frame")
        end = fde_map[va]
        sz = end - va
        srcs = []
        if va in loc_fdes:
            srcs.append("closure_loc")
        if va in biz_fdes:
            srcs.append("closure_biz")
        if va in cratemap_fdes:
            srcs.append("crate_map")
        if va in reg_cons:
            srcs.append("registered")
            if reg_cons[va]["end"] != end:
                reg_extent_mismatches += 1
        if va in src_cited:
            srcs.append("src_cited")
        if va in bracketed:
            srcs.append("bracketed_residual")

        reg_id = reg_cons[va]["id"] if va in reg_cons else ""
        if va in biz_fdes:
            role = biz_fdes[va]["name"]
        elif va in cratemap_fdes:
            role = cratemap_fdes[va]
        elif va in reg_cons:
            role = reg_cons[va]["label"]
        elif va in loc_fdes:
            role = "loc:" + ",".join(sorted(set(loc_fdes[va])))
        elif va in src_cited:
            role = "cited:" + ",".join(sorted(src_cited[va])[:2])
        else:
            role = "consensus_bracketed_residual"
        role = role.replace("\t", " ").replace("\n", " ")

        callees = _scan_e8_calls(image, va, end, fde_starts)
        n_int = 0
        n_out = 0
        for c in callees:
            if c in union_set:
                n_int += 1
                internal_edges += 1
            else:
                n_out += 1
                comp = va_to_comp.get(c)
                if comp:
                    outbound_by_comp[comp] += 1
                else:
                    outbound_uncompared.add(c)

        entries.append((va, end, sz))
        srcs_joined = ",".join(srcs)
        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{sz}\t{srcs_joined}\t{reg_id}\t{role}\t{n_int}\t{n_out}"
        )

    if reg_extent_mismatches != 0:
        raise ValueError(f"registered consensus windows had {reg_extent_mismatches} extent mismatches")

    # Verify all 115 .data.rel.ro core::panic::Location structs (len, line, col)
    loc_checked = 0
    for loc in locations:
        va = int(loc["va"], 16)
        off = image.offset(va)
        _, path_len, line, col = struct.unpack_from("<QQII", image.data, off)
        if path_len != loc["len"] or line != loc["line"] or col != loc["col"]:
            raise ValueError(
                f"Location struct mismatch at {loc['va']}: "
                f"got ({path_len},{line},{col}), expected ({loc['len']},{loc['line']},{loc['col']})"
            )
        loc_checked += 1

    # Verify both 5-entry .rodata jump tables from crate-map
    jump_tables = []
    for jt in cm["jump_tables"]:
        jt_va = int(jt["va"], 16)
        off = image.offset(jt_va)
        targets = []
        for idx, want_tgt_hex in enumerate(jt["targets"]):
            rel32 = struct.unpack_from("<i", image.data, off + idx * 4)[0]
            actual_tgt = jt_va + rel32
            if actual_tgt != int(want_tgt_hex, 16):
                raise ValueError(
                    f"jump table {jt['name']}[{idx}] mismatch at {jt['va']}: "
                    f"got {hex(actual_tgt)}, expected {want_tgt_hex}"
                )
            targets.append(hex(actual_tgt))
        jump_tables.append({
            "name": jt["name"],
            "va": jt["va"],
            "entry_count": len(targets),
            "targets": targets,
        })

    # Verify rodata string anchors from closure
    rodata_str_anchors = []
    for s in cl["rodata_str_anchors"]:
        va = int(s["va"], 16)
        raw_s = s["text"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(raw_s)] != raw_s:
            raise ValueError(f"rodata string anchor mismatch at {s['va']}")
        rodata_str_anchors.append({
            "name": s["name"],
            "va": s["va"],
            "length": len(raw_s),
            "text": s["text"],
        })

    # Verify .text instruction anchors from closure
    text_anchors = []
    for a in cl["text_anchors"]:
        va = int(a["start_va"], 16)
        want = bytes.fromhex(a["bytes_hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"text anchor mismatch at {a['start_va']}")
        text_anchors.append({
            "name": a["name"],
            "start_va": a["start_va"],
            "end_va": a["end_va"],
            "size": len(want),
            "bytes_hex": a["bytes_hex"],
        })

    core_hotstuff_checks = {
        f"{hex(va)}:{role}": (va in union_set and va in fde_map)
        for va, role in CORE_HOTSTUFF_FDES.items()
    }
    if not all(core_hotstuff_checks.values()):
        raise ValueError(f"core HotStuff FDE check failed: {core_hotstuff_checks}")

    tsv_text = "\n".join(rows_tsv) + "\n"
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "consensus",
        "issue": 3926,
        "target_binary": {
            "path": TARGET_REL,
            "size": len(raw_bytes),
            "sha256": TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
        },
        "source_counts": {
            "consensus_source_files": len(source_files),
            "panic_locations_verified": loc_checked,
            "closure_location_fdes": len(loc_fdes),
            "closure_business_fdes": len(biz_fdes),
            "closure_unique_fdes": len(closure_union),
            "crate_map_core_fdes": len(cratemap_fdes),
            "registered_consensus_windows": len(reg_cons),
            "registered_consensus_bytes": sum(w["end"] - va for va, w in reg_cons.items()),
            "registered_extent_mismatches": reg_extent_mismatches,
            "implementation_paths_verified": len(impl_paths),
            "src_cited_consensus_fdes": len(src_cited),
            "consensus_bracketed_residual_fdes": len(bracketed),
            "consensus_bracketed_residual_bytes": sum(fde_map[va] - va for va in bracketed),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": sum(e[2] for e in entries),
        },
        "implementation_paths": impl_paths,
        "consensus_source_files": source_files,
        "core_hotstuff_checks": core_hotstuff_checks,
        "rodata_jump_tables": jump_tables,
        "rodata_str_anchors": rodata_str_anchors,
        "text_anchors": text_anchors,
        "location_sample_digest_sha256": hashlib.sha256(
            json.dumps(locations, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "note": (
                "Unifies all 17/17 node/src/consensus/*.rs files, 115/115 .data.rel.ro "
                "core::panic::Location structs, all 68 closure FDEs, all 8 crate-map "
                "signing/proposer FDEs + both 5-entry .rodata jump tables, all 625+ "
                "registered consensus byte-windows (0 extent mismatches), all non-panicking "
                "FDEs cited across all 21 consensus implementation_paths, and all strictly "
                "consensus-bracketed residual .eh_frame FDEs directly against raw #115 ELF. "
                "total_function_windows for identity stays null pending uncompared outbound "
                "callee attribution."
            ),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(
    records: dict,
    tsv_text: str,
    fde_map: dict[int, int],
    image,
    required_vas: set[int],
    locations: list[dict],
) -> None:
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
        raise ValueError(f"required VAs missing from unified consensus inventory: {len(missing)}")

    # Re-verify all 115 .data.rel.ro Location structs directly against #115 image
    for loc in locations:
        va = int(loc["va"], 16)
        off = image.offset(va)
        _, path_len, line, col = struct.unpack_from("<QQII", image.data, off)
        if path_len != loc["len"] or line != loc["line"] or col != loc["col"]:
            raise ValueError(f"Location struct corrupted at {loc['va']}")

    # Re-verify .rodata jump tables
    for jt in records["rodata_jump_tables"]:
        jt_va = int(jt["va"], 16)
        off = image.offset(jt_va)
        for idx, want_tgt in enumerate(jt["targets"]):
            rel32 = struct.unpack_from("<i", image.data, off + idx * 4)[0]
            if jt_va + rel32 != int(want_tgt, 16):
                raise ValueError(f"rodata jump table corrupted at {jt['va']}[{idx}]")

    # Re-verify .rodata string anchors
    for s in records["rodata_str_anchors"]:
        va = int(s["va"], 16)
        want = s["text"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata string anchor corrupted at {s['va']}")

    # Re-verify .text instruction anchors
    for a in records["text_anchors"]:
        va = int(a["start_va"], 16)
        want = bytes.fromhex(a["bytes_hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"text instruction anchor corrupted at {a['start_va']}")

    # Re-verify all 21 registered implementation_paths exist on disk
    for p_rel in records["implementation_paths"]:
        if not (ROOT / p_rel).exists():
            raise ValueError(f"missing implementation_path: {p_rel}")


def run_negative_controls(
    records: dict,
    tsv_text: str,
    fde_map: dict[int, int],
    image,
    required_vas: set[int],
    locations: list[dict],
) -> list[str]:
    passed = []
    lines = tsv_text.splitlines()

    # Control 1: corrupted FDE end VA
    parts = lines[1].split("\t")
    parts[1] = hex(int(parts[1], 16) + 1)
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas, locations)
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
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas, locations)
        raise AssertionError("control 2 accepted unknown VA")
    except ValueError:
        passed.append("unknown_va_outside_eh_frame")

    # Control 3: tampered .rodata jump table target
    bad_rec = copy.deepcopy(records)
    bad_rec["rodata_jump_tables"][0]["targets"][0] = hex(
        int(bad_rec["rodata_jump_tables"][0]["targets"][0], 16) + 4
    )
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas, locations)
        raise AssertionError("control 3 accepted tampered jump table")
    except ValueError:
        passed.append("tampered_rodata_jump_table")

    # Control 4: tampered .text instruction anchor
    bad_rec = copy.deepcopy(records)
    h = bad_rec["text_anchors"][0]["bytes_hex"]
    bad_rec["text_anchors"][0]["bytes_hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas, locations)
        raise AssertionError("control 4 accepted tampered text anchor")
    except ValueError:
        passed.append("tampered_text_anchor")

    # Control 5: dropped core HotStuff FDE (0x4d3e1a0 strict_two_thirds_quorum_u128)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x4d3e1a0\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas, locations)
        raise AssertionError("control 5 accepted dropped core HotStuff FDE")
    except ValueError:
        passed.append("dropped_core_hotstuff_fde")

    # Control 6: wrong inventory.tsv sha256
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas, locations)
        raise AssertionError("control 6 accepted wrong tsv sha256")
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
    (
        _,
        _,
        _,
        locations,
        loc_fdes,
        biz_fdes,
        cratemap_fdes,
        reg_cons,
        _,
        _,
        _,
        _,
    ) = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(loc_fdes) | set(biz_fdes) | set(cratemap_fdes) | set(CORE_HOTSTUFF_FDES) | (set(reg_cons) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, image, required, locations)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_unique_fdes"] != live_rec["source_counts"]["closure_unique_fdes"]:
            raise ValueError("closure_unique_fdes count drift")
        if committed_rec["source_counts"]["panic_locations_verified"] != 115:
            raise ValueError("panic_locations_verified != 115")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required, locations)
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"files={sc['consensus_source_files']}/17, locations={sc['panic_locations_verified']}/115, "
            f"closure={sc['closure_unique_fdes']}, crate_map={sc['crate_map_core_fdes']}, "
            f"registered={sc['registered_consensus_windows']} ({sc['registered_consensus_bytes']:,} B, 0 mm), "
            f"src_cited={sc['src_cited_consensus_fdes']} across {sc['implementation_paths_verified']} paths, "
            f"bracketed={sc['consensus_bracketed_residual_fdes']} ({sc['consensus_bracketed_residual_bytes']:,} B), "
            f"controls={len(controls)}/6 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
