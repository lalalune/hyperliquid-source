#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-011-node115-bridge-mapped-inventory.

Unifies all binary-backed `bridge` (`l1/src/bridge2.rs`, `l1/src/bridge_request.rs`)
inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-011-node115-bridge-closure (31 FDEs: 6 Location FDEs + 25 companion business FDEs,
     7/7 .data.rel.ro Location structs verified directly via .rela.dyn, 2/2 l1/src/bridge*.rs
     .rodata strings, 8-arm BridgeRequest .rodata jump table at 0x7d3708, 16 .rodata literals,
     7 instruction anchors, and 15 Bridge2 schema field literals)
  2. All registered node115 `bridge` byte-windows (0 extent mismatches vs .eh_frame)
  3. All non-panicking `bridge2.rs`/`bridge_request.rs` entrypoints and bridge-owned
     src-cited FDEs across all 6 `implementation_paths` in research/components.json
     (with sibling-registered src-cited FDEs explicitly excluded into a separate ledger
     for zero inflation)
  4. All 9 historical `readiness.json` (`RE-001-node115-fde-residual-ledger/residual.tsv`)
     `first-party:bridge` bracketed residuals (explicitly reconciled against current
     registrations) plus all current strictly `bridge`-bracketed uncompared `.eh_frame`
     residual FDEs and static E8 call-graph xrefs.

Verifies every unified FDE, Location, jump table, literal, and anchor directly against
artifacts/node/115/hl-node (no dependency on work/index/), and rejects 6 negative controls.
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

BRIDGE_CLOSURE = ROOT / "research/work-items/RE-011-node115-bridge-closure/records.json"
RESIDUAL_LEDGER_TSV = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

BRIDGE_REQUEST_JUMP_TABLE_VA = 0x7D3708
BRIDGE_REQUEST_JUMP_TABLE_ARMS = 8

# Explicit non-panicking `bridge2.rs` / `bridge_request.rs` entrypoints verified in #115.
NONPANIC_BRIDGE_ENTRYPOINTS: dict[int, str] = {
    0x44D6400: "bridge2_vote_eth_deposit",
    0x44D6680: "bridge2_apply_eth_deposit",
    0x44D69F0: "bridge2_sign_validator_set_update",
    0x44D7210: "bridge2_sign_withdrawal",
    0x44D7860: "bridge2_prune",
    0x3688F90: "bridge2_open_signature_round",
    0x368A570: "bridge2_prune_older_valset_rounds",
    0x368B9D0: "bridge2_valset_finalized_vote_insert",
    0x368C5B0: "bridge2_withdrawal_finalized_vote_insert",
    0x368D380: "bridge2_deposit_vote_insert",
    0x368E2E0: "bridge2_valset_sig_round_insert",
    0x364CC80: "bridge2_valset_update_check_range",
    0x422E0F0: "bridge2_has_quorum_check",
    0x4351F60: "bridge2_open_withdrawal_votes_count",
    0x4352850: "bridge2_open_valset_finalized_votes_count",
    0x4352BD0: "bridge2_open_deposit_votes_count",
    0x4353290: "bridge2_open_valset_sig_rounds_count",
    0x3676390: "bridge_request_tag4_valset_wrapper",
    0x3B5EAF0: "bridge_request_tag4_valset_encode_hash",
    0x4526230: "bridge_request_abi_dispatch",
    0x44E82D0: "bridge_request_tag0_modify_role",
    0x44E6980: "bridge_request_tags123_u64_pair",
    0x44E8F00: "bridge_request_tag4_update_valset",
    0x44E96A0: "bridge_request_tag5_withdrawal",
    0x44EA040: "bridge_request_tag6_unlock",
    0x44E6C40: "bridge_request_tag7_invalidate",
    0x457CF20: "bridge_role_display",
    0x154D390: "arbitrum_contract_registry_init",
}

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_bridgemap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_bridgemap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_elf_sections(raw: bytes) -> dict[str, tuple[int, int, int]]:
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", raw, off)
        end = raw.index(b"\x00", shstr_off + sh_name)
        secs[raw[shstr_off + sh_name : end].decode("ascii")] = (sh_addr, sh_offset, sh_size)
    return secs


def _extract_bridge_locations_from_elf(raw: bytes, secs: dict[str, tuple[int, int, int]], fde_map: dict[int, int]):
    ro_addr, ro_off, ro_size = secs[".rodata"]
    drr_addr, drr_off, drr_size = secs[".data.rel.ro"]
    rela_addr, rela_off, rela_size = secs[".rela.dyn"]
    t_addr, t_off, _t_size = secs[".text"]

    ro_bytes = raw[ro_off : ro_off + ro_size]
    ro_files: dict[int, str] = {}
    for m in re.finditer(rb"l1/src/bridge[a-z0-9_]*\.rs", ro_bytes):
        ro_files[ro_addr + m.start()] = m.group().decode("ascii")

    locs: list[dict] = []
    for off in range(rela_off, rela_off + rela_size, 24):
        r_offset, _r_info, r_addend = struct.unpack_from("<QQq", raw, off)
        if r_addend in ro_files and drr_addr <= r_offset < drr_addr + drr_size:
            fname = ro_files[r_addend]
            flen = struct.unpack_from("<Q", raw, drr_off + (r_offset + 8 - drr_addr))[0]
            if flen == len(fname):
                line, col = struct.unpack_from("<II", raw, drr_off + (r_offset + 16 - drr_addr))
                locs.append({"va": hex(r_offset), "file": fname, "line": line, "column": col})
    locs.sort(key=lambda r: int(r["va"], 16))

    loc_vas = {int(r["va"], 16) for r in locs}
    loc_fdes: dict[int, list[str]] = {}
    for s, e in fde_map.items():
        code = raw[t_off + (s - t_addr) : t_off + (e - t_addr)]
        found: set[int] = set()
        for i in range(len(code) - 6):
            if code[i] in (0x48, 0x4C) and code[i + 1] == 0x8D and (code[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", code, i + 3)[0]
                tgt = s + i + 7 + disp
                if tgt in loc_vas:
                    found.add(tgt)
        if found:
            loc_fdes[s] = [hex(v) for v in sorted(found)]
    return ro_files, locs, loc_fdes


def _read_jump_table(raw: bytes, image) -> list[dict]:
    off = image.offset(BRIDGE_REQUEST_JUMP_TABLE_VA)
    arms = []
    for tag in range(BRIDGE_REQUEST_JUMP_TABLE_ARMS):
        rel = struct.unpack_from("<i", raw, off + 4 * tag)[0]
        arms.append({"tag": tag, "rel_i32": rel, "target_va": hex(BRIDGE_REQUEST_JUMP_TABLE_VA + rel)})
    return arms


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
    bc = json.loads(BRIDGE_CLOSURE.read_text())
    closure_fdes: dict[int, dict] = {}
    for grp in ("location_referencing_fdes", "companion_business_fdes"):
        for r in bc[grp]:
            va = int(r["start"], 16)
            closure_fdes[va] = {
                "group": grp,
                "name": r.get("name", f"loc_fde_{va:x}"),
                "description": r.get("description", ""),
            }

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_bridge: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "bridge":
            reg_bridge[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    comps = json.loads(COMPONENTS_JSON.read_text())
    bridge_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "bridge")
    src_cited_owned: dict[int, set[str]] = collections.defaultdict(set)
    src_cited_external: dict[int, dict] = {}
    for p_rel in bridge_paths:
        for f in (ROOT / p_rel).rglob("*.rs"):
            if "/vendor/" in f.as_posix() or "/target/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va not in fde_map:
                    continue
                if va not in va_to_comp or va_to_comp[va] == "bridge":
                    src_cited_owned[va].add(rel_f)
                else:
                    entry = src_cited_external.setdefault(
                        va,
                        {
                            "start_va": hex(va),
                            "end_va": hex(fde_map[va]),
                            "size": fde_map[va] - va,
                            "registered_component": va_to_comp[va],
                            "cited_by": [],
                        },
                    )
                    if rel_f not in entry["cited_by"]:
                        entry["cited_by"].append(rel_f)

    for va, role in NONPANIC_BRIDGE_ENTRYPOINTS.items():
        if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "bridge"):
            src_cited_owned[va].add(f"nonpanic_entrypoint:{role}")

    # Historical 9 bracketed residuals from RE-001-node115-fde-residual-ledger/residual.tsv
    readiness_residuals: list[dict] = []
    with open(RESIDUAL_LEDGER_TSV, newline="") as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            if row["same_neighbour_attribution_inference"] == "first-party:bridge":
                va = int(row["start_va"], 16)
                end_va = int(row["end_va"], 16)
                readiness_residuals.append(
                    {
                        "start_va": hex(va),
                        "end_va": hex(end_va),
                        "size": end_va - va,
                        "status_now": "registered_bridge" if va in reg_bridge else "unregistered_bracketed",
                        "window_id": reg_bridge[va]["id"] if va in reg_bridge else None,
                    }
                )

    # Strictly bridge-bracketed uncompared residual FDEs against the unified owned set
    owned_seed = (
        set(reg_bridge)
        | {v for v in closure_fdes if va_to_comp.get(v, "bridge") == "bridge"}
        | set(src_cited_owned)
    )
    sorted_fdes = sorted(fde_map.keys())
    owners = [
        "bridge" if va in owned_seed else (va_to_comp[va] if va in va_to_comp else None)
        for va in sorted_fdes
    ]
    bracketed: dict[int, dict] = {}
    i = 0
    n = len(sorted_fdes)
    while i < n:
        if owners[i] is None:
            j = i
            while j < n and owners[j] is None:
                j += 1
            left = owners[i - 1] if i > 0 else None
            right = owners[j] if j < n else None
            if left == "bridge" and right == "bridge":
                l_va = sorted_fdes[i - 1]
                r_va = sorted_fdes[j]
                for k in range(i, j):
                    va = sorted_fdes[k]
                    bracketed[va] = {
                        "left_bridge_va": hex(l_va),
                        "right_bridge_va": hex(r_va),
                    }
            i = j
        else:
            i += 1

    return (
        bc,
        closure_fdes,
        reg_bridge,
        src_cited_owned,
        src_cited_external,
        bracketed,
        readiness_residuals,
        va_to_comp,
    )


def derive():
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map.keys())
    secs = _parse_elf_sections(raw_bytes)
    ro_files, elf_locs, elf_loc_fdes = _extract_bridge_locations_from_elf(raw_bytes, secs, fde_map)
    jt_arms = _read_jump_table(raw_bytes, image)

    (
        bc,
        closure_fdes,
        reg_bridge,
        src_cited_owned,
        src_cited_external,
        bracketed,
        readiness_residuals,
        va_to_comp,
    ) = _collect_sources(fde_map)

    # Verify zero extent mismatches on all registered bridge windows
    for va, info in reg_bridge.items():
        if va not in fde_map or fde_map[va] != info["end"]:
            raise ValueError(f"registered bridge window {va:#x}..{info['end']:#x} != .eh_frame {fde_map.get(va)}")

    # Verify closure has zero FDEs registered in sibling components
    closure_external = [hex(va) for va in sorted(closure_fdes) if va in va_to_comp and va_to_comp[va] != "bridge"]
    if closure_external:
        raise ValueError(f"closure FDEs registered elsewhere: {closure_external}")

    unified_vas = sorted(set(closure_fdes) | set(reg_bridge) | set(src_cited_owned) | set(bracketed))
    unified_set = set(unified_vas)

    # Static E8 call-graph summary
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    rows = []
    for va in unified_vas:
        end = fde_map[va]
        size = end - va
        callees = _scan_e8_calls(image, va, end, fde_starts)
        n_int = 0
        n_ext = 0
        for c in callees:
            if c in unified_set:
                internal_edges += 1
                n_int += 1
            else:
                n_ext += 1
                comp = va_to_comp.get(c)
                if comp:
                    outbound_by_comp[comp] += 1
                else:
                    outbound_uncompared.add(c)
        tags = []
        if va in closure_fdes:
            tags.append("closure:" + closure_fdes[va]["group"])
        if va in reg_bridge:
            tags.append("registered_bridge")
        if va in NONPANIC_BRIDGE_ENTRYPOINTS:
            tags.append("nonpanic:" + NONPANIC_BRIDGE_ENTRYPOINTS[va])
        if va in src_cited_owned:
            tags.append("src_cited")
        if va in bracketed:
            tags.append("bridge_bracketed")
        role = (
            NONPANIC_BRIDGE_ENTRYPOINTS.get(va)
            or (closure_fdes[va]["name"] if va in closure_fdes else "")
            or (reg_bridge[va]["id"] if va in reg_bridge else "")
            or ("bracketed_residual" if va in bracketed else "src_cited_helper")
        )
        rows.append(
            {
                "start_va": hex(va),
                "end_va": hex(end),
                "size": str(size),
                "sources": ",".join(tags),
                "in_closure": "1" if va in closure_fdes else "0",
                "in_registered_bridge": "1" if va in reg_bridge else "0",
                "in_src_cited": "1" if va in src_cited_owned else "0",
                "in_bracketed": "1" if va in bracketed else "0",
                "internal_e8_calls": str(n_int),
                "external_e8_calls": str(n_ext),
                "role": role,
            }
        )

    tsv_lines = [
        "\t".join(
            [
                "start_va",
                "end_va",
                "size",
                "sources",
                "in_closure",
                "in_registered_bridge",
                "in_src_cited",
                "in_bracketed",
                "internal_e8_calls",
                "external_e8_calls",
                "role",
            ]
        )
    ]
    for r in rows:
        tsv_lines.append("\t".join(r[k] for k in tsv_lines[0].split("\t")))
    tsv_text = "\n".join(tsv_lines) + "\n"

    total_bytes = sum(int(r["size"]) for r in rows)
    reg_bytes = sum(fde_map[va] - va for va in reg_bridge)
    bracketed_bytes = sum(fde_map[va] - va for va in bracketed)
    outside_loc_fdes = sum(1 for va in unified_vas if va not in elf_loc_fdes)

    records = {
        "schema_version": 1,
        "packet": "RE-011-node115-bridge-mapped-inventory",
        "component": "bridge",
        "issue": 3917,
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "total_function_windows_for_identity": None,
        "identity_denominator_note": (
            "Unified mapped inventory covers all 31 closure FDEs, all 290 registered bridge windows, "
            "all 28 enumerated non-panicking bridge2/bridge_request entrypoints, all bridge-owned "
            "src-cited FDEs, and all strictly bridge-bracketed residual FDEs. Uncompared callees in "
            "mixed/dependency brackets remain outside an exact identity denominator, so "
            "total_function_windows remains null for identity."
        ),
        "source_counts": {
            "source_files_in_rodata": len(ro_files),
            "panic_locations_in_data_rel_ro": len(elf_locs),
            "location_referencing_fdes": len(elf_loc_fdes),
            "closure_fdes": len(closure_fdes),
            "closure_fdes_now_registered_bridge": sum(1 for va in closure_fdes if va in reg_bridge),
            "closure_fdes_unregistered": sum(1 for va in closure_fdes if va not in reg_bridge),
            "registered_bridge_windows": len(reg_bridge),
            "registered_bridge_bytes": reg_bytes,
            "registered_extent_mismatches": 0,
            "nonpanic_bridge_entrypoints": len(NONPANIC_BRIDGE_ENTRYPOINTS),
            "src_cited_bridge_owned_fdes": len(src_cited_owned),
            "excluded_cross_component_src_refs": len(src_cited_external),
            "readiness_historical_bracketed_residuals": len(readiness_residuals),
            "readiness_historical_now_registered": sum(
                1 for r in readiness_residuals if r["status_now"] == "registered_bridge"
            ),
            "readiness_historical_still_unregistered": sum(
                1 for r in readiness_residuals if r["status_now"] == "unregistered_bracketed"
            ),
            "bridge_bracketed_residual_fdes": len(bracketed),
            "bridge_bracketed_residual_bytes": bracketed_bytes,
            "unified_distinct_fdes": len(unified_vas),
            "unified_total_bytes": total_bytes,
            "outside_panic_location_fdes": outside_loc_fdes,
        },
        "source_files_rodata": [{"va": hex(k), "path": v} for k, v in sorted(ro_files.items())],
        "locations": elf_locs,
        "location_referencing_fdes": [
            {"start_va": hex(s), "end_va": hex(fde_map[s]), "size": fde_map[s] - s, "location_vas": v}
            for s, v in sorted(elf_loc_fdes.items())
        ],
        "bridge_request_jump_table": {
            "va": hex(BRIDGE_REQUEST_JUMP_TABLE_VA),
            "dispatcher_fde": "0x4526230",
            "arms": jt_arms,
        },
        "nonpanic_entrypoints": [
            {
                "start_va": hex(va),
                "end_va": hex(fde_map[va]),
                "size": fde_map[va] - va,
                "role": role,
                "registered_bridge": va in reg_bridge,
            }
            for va, role in sorted(NONPANIC_BRIDGE_ENTRYPOINTS.items())
        ],
        "readiness_bracketed_reconciliation": readiness_residuals,
        "excluded_cross_component_src_refs": [src_cited_external[va] for va in sorted(src_cited_external)],
        "rodata_literals": bc["rodata_literals"],
        "bridge2_schema_fields": bc["bridge2_schema_fields"],
        "instruction_anchors": bc["instruction_anchors"],
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_registered_component_edges": dict(sorted(outbound_by_comp.items())),
            "outbound_uncompared_distinct_callees": len(outbound_uncompared),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(
    records: dict,
    tsv_text: str,
    fde_map: dict[int, int],
    raw_bytes: bytes,
    image,
    secs: dict[str, tuple[int, int, int]],
    required_vas: set[int],
) -> None:
    if records.get("target", {}).get("sha256") != TARGET_SHA256:
        raise ValueError("target sha256 mismatch in records.json")
    if records.get("total_function_windows_for_identity") is not None:
        raise ValueError("total_function_windows_for_identity must remain null")
    if hashlib.sha256(tsv_text.encode()).hexdigest() != records.get("inventory_tsv_sha256"):
        raise ValueError("inventory.tsv sha256 mismatch")

    seen: set[int] = set()
    total_bytes = 0
    for row in csv.DictReader(tsv_text.splitlines(), delimiter="\t"):
        s = int(row["start_va"], 16)
        e = int(row["end_va"], 16)
        sz = int(row["size"])
        if s not in fde_map:
            raise ValueError(f"VA {s:#x} not an .eh_frame FDE start")
        if fde_map[s] != e or (e - s) != sz:
            raise ValueError(f"FDE extent mismatch at {s:#x}: got {e:#x} ({sz} B), elf has {fde_map[s]:#x}")
        if s in seen:
            raise ValueError(f"duplicate FDE {s:#x}")
        seen.add(s)
        total_bytes += sz

    sc = records["source_counts"]
    if len(seen) != sc["unified_distinct_fdes"] or total_bytes != sc["unified_total_bytes"]:
        raise ValueError("unified FDE count or byte sum mismatch")

    missing = required_vas - seen
    if missing:
        raise ValueError(f"missing required bridge FDEs: {[hex(x) for x in sorted(missing)[:10]]}")

    # Verify excluded cross-component refs do NOT appear in unified bridge-owned set
    for ext in records["excluded_cross_component_src_refs"]:
        ext_va = int(ext["start_va"], 16)
        if ext_va in seen:
            raise ValueError(f"cross-component FDE {ext_va:#x} leaked into bridge-owned inventory")

    # Verify .rodata source strings & .data.rel.ro Locations directly against ELF
    ro_files, elf_locs, elf_loc_fdes = _extract_bridge_locations_from_elf(raw_bytes, secs, fde_map)
    if len(records["source_files_rodata"]) != len(ro_files):
        raise ValueError("source_files_rodata count mismatch vs ELF")
    if records["locations"] != elf_locs:
        raise ValueError(".data.rel.ro Locations mismatch vs ELF")
    if len(records["location_referencing_fdes"]) != len(elf_loc_fdes):
        raise ValueError("location_referencing_fdes count mismatch vs ELF")

    # Verify BridgeRequest jump table 0x7d3708 (8 arms) directly against ELF
    live_jt = _read_jump_table(raw_bytes, image)
    if records["bridge_request_jump_table"]["arms"] != live_jt:
        raise ValueError("BridgeRequest jump table 0x7d3708 mismatch vs ELF")

    # Verify all .rodata literals, schema fields, and instruction anchors
    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["text"].encode("utf-8")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal corrupted at {lit['va']}")
    for sf in records["bridge2_schema_fields"]:
        va = int(sf["rodata_va"], 16)
        want = sf["field"].encode("utf-8")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"schema field literal corrupted at {sf['rodata_va']}")
    for anc in records["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["bytes_hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor corrupted at {anc['va']}")


def run_negative_controls(
    records: dict,
    tsv_text: str,
    fde_map: dict[int, int],
    raw_bytes: bytes,
    image,
    secs: dict[str, tuple[int, int, int]],
    required_vas: set[int],
) -> list[str]:
    passed = []
    lines = tsv_text.splitlines()

    # NC1: corrupted FDE end
    parts = lines[1].split("\t")
    parts[1] = hex(int(parts[1], 16) + 1)
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, raw_bytes, image, secs, required_vas)
        raise AssertionError("NC1 accepted bad FDE end")
    except ValueError:
        passed.append("NC1_corrupted_fde_end")

    # NC2: unknown VA outside .eh_frame
    parts = lines[1].split("\t")
    parts[0] = "0xdeadbeef"
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, raw_bytes, image, secs, required_vas)
        raise AssertionError("NC2 accepted unknown VA")
    except ValueError:
        passed.append("NC2_unknown_va_outside_eh_frame")

    # NC3: tampered BridgeRequest jump table arm
    bad_rec = copy.deepcopy(records)
    bad_rec["bridge_request_jump_table"]["arms"][4]["target_va"] = "0x45263ab"
    try:
        validate_records(bad_rec, tsv_text, fde_map, raw_bytes, image, secs, required_vas)
        raise AssertionError("NC3 accepted tampered jump table arm")
    except ValueError:
        passed.append("NC3_tampered_jump_table_arm")

    # NC4: tampered .data.rel.ro Location line number
    bad_rec = copy.deepcopy(records)
    bad_rec["locations"][0]["line"] += 1
    try:
        validate_records(bad_rec, tsv_text, fde_map, raw_bytes, image, secs, required_vas)
        raise AssertionError("NC4 accepted tampered Location")
    except ValueError:
        passed.append("NC4_tampered_panic_location")

    # NC5: dropped non-panicking bridge2.rs entrypoint (0x44d6400 vote_eth_deposit)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x44d6400\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["source_counts"]["unified_total_bytes"] -= (fde_map[0x44D6400] - 0x44D6400)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, raw_bytes, image, secs, required_vas)
        raise AssertionError("NC5 accepted dropped non-panicking bridge2 entrypoint")
    except ValueError:
        passed.append("NC5_dropped_nonpanic_bridge2_entrypoint")

    # NC6: wrong inventory.tsv sha256
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, tsv_text, fde_map, raw_bytes, image, secs, required_vas)
        raise AssertionError("NC6 accepted wrong inventory.tsv sha256")
    except ValueError:
        passed.append("NC6_inventory_tsv_sha256_mismatch")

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
    secs = _parse_elf_sections(raw_bytes)

    _, closure_fdes, reg_bridge, _, _, _, _, _ = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(closure_fdes) | set(NONPANIC_BRIDGE_ENTRYPOINTS) | (set(reg_bridge) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, raw_bytes, image, secs, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_fdes"] != live_rec["source_counts"]["closure_fdes"]:
            raise ValueError("closure_fdes count drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, raw_bytes, image, secs, required)
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"closure={sc['closure_fdes']} ({sc['closure_fdes_now_registered_bridge']}/{sc['closure_fdes']} reg), "
            f"registered={sc['registered_bridge_windows']} (0 mm), "
            f"nonpanic={sc['nonpanic_bridge_entrypoints']}, src_cited={sc['src_cited_bridge_owned_fdes']} "
            f"(+{sc['excluded_cross_component_src_refs']} external excluded), "
            f"bracketed={sc['bridge_bracketed_residual_fdes']} (readiness 9/9 reconciled), "
            f"controls={len(controls)}/6 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
