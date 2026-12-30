#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-009-node115-storage-mapped-inventory.

Unifies all binary-backed `storage` inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) directly
from artifacts/node/115/hl-node (zero dependency on git-ignored work/index/*.tsv):
  1. RE-009-node115-storage-db-closure: 5/5 db/src/*.rs files, 28/28 .data.rel.ro
     panic Location structs verified directly via .rela.dyn, and all 21 enclosing
     .eh_frame FDEs (32,810 B).
  2. All registered node #115 first-party `storage` byte-windows (serde visitors,
     Display/Debug impls, 0x16928b0/0x16929b0/0x1692ab0/0x1698c00, 6 db_hub shard
     routers, DbHub/DbHome/OwnedDbHome/BlockReader/checkpoint helpers, 0 mismatches).
  3. All non-sibling `#115` FDEs cited across the 8 `storage` implementation_paths
     crates under src/node115-* (excluding sibling-component Locations and sibling
     registered windows).
  4. All strictly `storage`-bracketed uncompared residual `.eh_frame` FDEs (excluding
     sibling-component callers such as 0x38c40f0 carrying l1/src/abci/engine.rs into
     external_callers.tsv).
  5. Separate, non-inflating RocksDB 0.21.0 + librocksdb-sys C-API FFI call-surface
     inventory: all 8/8 z_vendor/rocksdb/src/*.rs .data.rel.ro Locations, all 312
     registered dependency-tagged `storage` windows (90,404 B) + companion wrappers,
     and all 32 librocksdb-sys 0.11.0+8.1.1 rocksdb_* C-API GOT slots & .text
     entrypoints called directly by storage/RocksDB FDEs.
  6. Verified .rodata literals (incl. 29-kind 2-byte prefix table 0x7bd4ed and
     .data.rel.ro table pointer 0x6479df0), .text instruction anchors, static E8+GOT
     call-graph xrefs, RE-009-i3910-storage-residual-fdes reconciliation, and 6
     negative corruption controls.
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
ROCKSDB_FFI_TSV_PATH = HERE / "rocksdb_ffi_surface.tsv"
EXTERNAL_CALLERS_TSV_PATH = HERE / "external_callers.tsv"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105896032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

STORAGE_CLOSURE = ROOT / "research/work-items/RE-009-node115-storage-db-closure/records.json"
RESIDUAL_FDES_JSON = ROOT / "research/work-items/RE-009-i3910-storage-residual-fdes/residual.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

OBSERVED_DB_SRC_FILES = [
    "db/src/block_reader.rs",
    "db/src/db_home.rs",
    "db/src/db_hub.rs",
    "db/src/owned_db_home.rs",
    "db/src/rocks_db.rs",
]

OBSERVED_ROCKSDB_SRC_FILES = [
    "/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/db.rs",
    "/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/db_iterator.rs",
    "/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/db_options.rs",
]

COMPANION_ROCKSDB_WRAPPERS: dict[int, str] = {
    0x3D5ED10: "rocksdb_open_column_families_wrapper",
    0x3D5E960: "rocksdb_get_with_read_options",
    0x3D5EBA0: "rocksdb_put_with_write_options",
    0x3D4C310: "rocksdb_write_batch_delete_a",
    0x3D4C6A0: "rocksdb_write_batch_delete_b",
    0x1697060: "rocksdb_checkpoint_object_create",
    0x16971B0: "rocksdb_property_value",
    0x1696E00: "rocksdb_create_checkpoint",
}

KNOWN_EXTERNAL_CALLERS: dict[int, tuple[str, str]] = {
    0x38C40F0: ("abci", "l1/src/abci/engine.rs daily-tar caller (bracket-excluded)"),
    0x5A64AA0: ("transport", "tcp_rocksdb_stream_ingest caller from rocksdb-profiles"),
    0x15A20A0: ("abci", "abci_state_load_hardfork_guard caller from rocksdb-profiles"),
    0x5A04E40: ("abci", "abci_engine_apply_block caller from rocksdb-profiles"),
    0x5483850: ("exchange", "exchange_begin_block caller from rocksdb-profiles"),
    0x54897E0: ("exchange", "exchange_end_block caller from rocksdb-profiles"),
    0x4DE4A60: ("abci", "abci_digest_quorum_update caller from rocksdb-profiles"),
}

DEC11_NAMED_OUTSIDE_CLOSURE: dict[int, str] = {
    0x16928B0: "dec11_named_storage_helper_16928b0",
    0x16929B0: "dec11_named_storage_helper_16929b0",
    0x1692AB0: "dec11_named_storage_helper_1692ab0",
    0x1698C00: "dec11_named_db_hub_shard_copy_1698c00",
}

RODATA_LITERALS = [
    {"name": "db_hub_subdir", "va": "0x443e3b", "ascii": "/hyperliquid_data/db_hub"},
    {"name": "ckpt_outer_missing", "va": "0x433a08", "ascii": "checkpoint outer dir does not exist "},
    {"name": "no_ckpts_to_load", "va": "0x435938", "ascii": "no checkpoints to load: "},
    {"name": "unable_load_ckpt", "va": "0x436988", "ascii": "unable to load any current checkpoint from "},
    {"name": "ckpt_complete_path", "va": "0x44bb46", "ascii": "/CHECKPOINT_COMPLETE"},
    {"name": "ckpt_subdir_path", "va": "0x43473b", "ascii": "/checkpoint"},
    {"name": "db_kind_prefixes_29", "va": "0x7bd4ed", "ascii": "cAlunfbiPsufaTrhetfHaHohtsthupuasegPdedrvbEtEnEbsosqEaEcEs"},
    {"name": "evm_state_dir", "va": "0x459a58", "ascii": "EvmState"},
    {"name": "evm_state_cf_accounts", "va": "0x456bf0", "ascii": "EvmStateAccounts"},
    {"name": "evm_state_cf_contracts", "va": "0x7bd710", "ascii": "EvmStateContracts"},
    {"name": "evm_state_cf_storage", "va": "0x7bd721", "ascii": "EvmStateStorage"},
    {"name": "exchange_dir", "va": "0x4595c0", "ascii": "Exchange"},
    {"name": "rpc_dir", "va": "0x47b428", "ascii": "Rpc"},
    {"name": "invalid_marker_write", "va": "0x7bd730", "ascii": "InvalidMarkerWrite"},
    {"name": "invalid_data_write", "va": "0x451bf0", "ascii": "InvalidDataWrite"},
    {"name": "rocksdb_read_opts_err", "va": "0x7bd742", "ascii": "Unable to create RocksDB read options"},
    {"name": "rocksdb_write_opts_err", "va": "0x94440f", "ascii": "Could not create RocksDB write options"},
    {"name": "rocksdb_null_cf_err", "va": "0x7bd7da", "ascii": "Received null column family handle from DB."},
    {"name": "rocksdb_ckpt_obj_err", "va": "0x47b42b", "ascii": "Could not create checkpoint object."},
]

INSTRUCTION_ANCHORS = [
    {"name": "db_hub_mkdir_0777", "va": "0x1692ce3", "hex": "c7442428ff010000", "note": "mov dword ptr [rsp+0x28], 0x1ff (0o777)"},
    {"name": "db_home_reject_plus", "va": "0x4469183", "hex": "83fe2b", "note": "cmp esi, 0x2b ('+')"},
    {"name": "db_home_reject_minus", "va": "0x4469188", "hex": "83fe2d", "note": "cmp esi, 0x2d ('-')"},
    {"name": "db_home_digit_cmp", "va": "0x44691d7", "hex": "83fe09", "note": "cmp esi, 9 (unsigned decimal digit check)"},
    {"name": "db_hub_live_tier_cmp", "va": "0x3d4c7fa", "hex": "4080fd14", "note": "cmp bpl, 0x14 (live tier kind threshold)"},
    {"name": "db_hub_live_shard1_bt", "va": "0x3d4c825", "hex": "b80001e000440fa3f8", "note": "mov eax, 0x00e00100; bt eax, r15d (shard 1 bitmask)"},
    {"name": "db_hub_live_prefix_lea", "va": "0x3d4c899", "hex": "488d0550d572024e8b24f8", "note": "lea rax, [rip+0x272d550] -> 0x6479df0 29-kind prefix pointer table"},
    {"name": "db_hub_live_shard2_mov", "va": "0x3d4cacb", "hex": "41b502", "note": "mov r13b, 2 (shard 2 tag)"},
    {"name": "db_hub_slow_shard0_bt", "va": "0x57c58f5", "hex": "b8fffe1f03440fa3f8", "note": "mov eax, 0x031ffeff; bt eax, r15d (shard 0 bitmask)"},
    {"name": "db_hub_slow_shard1_bt", "va": "0x57c5935", "hex": "b80001e000440fa3f8", "note": "mov eax, 0x00e00100; bt eax, r15d (shard 1 bitmask)"},
    {"name": "db_hub_slow_prefix_lea", "va": "0x57c59a9", "hex": "488d0588b6ce004e8b24f8", "note": "lea rax, [rip+0xceb688] -> 0x6479df0 (slow shard prefix table)"},
]

DATA_TABLE_ANCHORS = [
    {
        "name": "db_hub_prefix_ptr_table_entry0",
        "va": "0x6479df0",
        "expected_reloc_target": "0x7bd4ed",
        "note": "First entry of 29-kind 2-byte prefix slice table in .data.rel.ro -> .rodata 0x7bd4ed ('cA')",
    },
]

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_storagemap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_storagemap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_reloc_maps(raw: bytes, img):
    ro_va, ro_off, ro_sz = img.sections[".rodata"]
    rd_va, rd_off, rd_sz = img.sections[".rela.dyn"]
    dr_va, dr_off, dr_sz = img.sections[".data.rel.ro"]
    got_map: dict[int, int] = {}
    loc_map: dict[int, tuple[str, int, int]] = {}
    for i in range(0, rd_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, rd_off + i)
        if (r_info & 0xFFFFFFFF) != 8:
            continue
        got_map[r_offset] = r_addend
        if dr_va <= r_offset < dr_va + dr_sz and ro_va <= r_addend < ro_va + ro_sz:
            foff = dr_off + (r_offset - dr_va)
            if foff + 24 <= len(raw):
                length, line, col = struct.unpack_from("<QII", raw, foff + 8)
                if 4 <= length <= 160 and 1 <= line <= 50000 and 1 <= col <= 500:
                    soff = ro_off + (r_addend - ro_va)
                    sbytes = raw[soff : soff + length]
                    if sbytes.endswith(b".rs") and all(32 <= b < 127 for b in sbytes):
                        loc_map[r_offset] = (sbytes.decode("ascii"), line, col)
    return got_map, loc_map


def _is_sibling_first_party_location(path: str) -> bool:
    if path.startswith("/") or path.startswith("db/src/") or path.startswith("base/src/"):
        return False
    return "/" in path and path.endswith(".rs")


def _scan_fde(raw: bytes, img, fde_map: dict[int, int], got_map: dict[int, int], loc_map: dict[int, tuple[str, int, int]], va: int):
    text_va, text_off, _ = img.sections[".text"]
    end = fde_map[va]
    code = raw[text_off + (va - text_va) : text_off + (end - text_va)]
    locs: set[tuple[str, int, int]] = set()
    gots: set[tuple[int, int]] = set()
    e8s: set[int] = set()
    n = len(code)
    for i in range(n - 6):
        b0 = code[i]
        if b0 in (0x48, 0x4C) and code[i + 1] == 0x8D and (code[i + 2] & 0xC7) == 0x05:
            if i + 7 <= n:
                disp = struct.unpack_from("<i", code, i + 3)[0]
                tgt = va + i + 7 + disp
                if tgt in loc_map:
                    locs.add(loc_map[tgt])
        elif b0 == 0x8D and (code[i + 1] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", code, i + 2)[0]
            tgt = va + i + 6 + disp
            if tgt in loc_map:
                locs.add(loc_map[tgt])
        if b0 == 0xFF and code[i + 1] in (0x15, 0x25):
            disp = struct.unpack_from("<i", code, i + 2)[0]
            g = va + i + 6 + disp
            if g in got_map:
                gots.add((g, got_map[g]))
        if b0 == 0xE8:
            disp = struct.unpack_from("<i", code, i + 1)[0]
            t = va + i + 5 + disp
            if t in fde_map:
                e8s.add(t)
    return sorted(locs), sorted(gots), sorted(e8s)


def _va_to_file_offset(img, va: int) -> int:
    for _, (sva, soff, ssz) in img.sections.items():
        if sva <= va < sva + ssz:
            return soff + (va - sva)
    raise ValueError(f"VA {hex(va)} not found in ELF sections")


def build_inventory():
    own = _load_ownership()
    target = ROOT / TARGET_REL
    raw = target.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if len(raw) != TARGET_SIZE or actual_sha != TARGET_SHA256:
        raise ValueError(f"Target binary mismatch: size={len(raw)} sha256={actual_sha}")

    img = own.Image(raw)
    fdes = own.load_fdes(raw)
    fde_map = {s: e for s, e in fdes}
    fde_starts = sorted(fde_map.keys())
    got_map, loc_map = _parse_reloc_maps(raw, img)

    db_locations = sorted(
        [{"va": hex(va), "file": f, "line": ln, "col": col} for va, (f, ln, col) in loc_map.items() if f in OBSERVED_DB_SRC_FILES],
        key=lambda r: int(r["va"], 16),
    )
    rocksdb_locations = sorted(
        [{"va": hex(va), "file": f, "line": ln, "col": col} for va, (f, ln, col) in loc_map.items() if f in OBSERVED_ROCKSDB_SRC_FILES],
        key=lambda r: int(r["va"], 16),
    )

    sc = json.loads(STORAGE_CLOSURE.read_text(encoding="utf-8"))
    closure_fdes: dict[int, dict] = {}
    for r in sc["db_src_fdes"]:
        va = int(r["start"], 16)
        end = int(r["end"], 16)
        if fde_map.get(va) != end:
            raise ValueError(f"Closure FDE {hex(va)} mismatch against .eh_frame")
        closure_fdes[va] = {"role": r["role"], "end": end}

    reg = byte_progress.load_registry(ROOT)
    va_to_w: dict[int, dict] = {}
    reg_fp: dict[int, dict] = {}
    reg_dep: dict[int, dict] = {}
    librocksdb_total = 0
    librocksdb_c_api = 0
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_w[w["start"]] = w
        lbl = w.get("label", "")
        if "librocksdb-sys" in lbl:
            librocksdb_total += 1
            if "rocksdb_" in lbl:
                librocksdb_c_api += 1
        if w["component"] == "storage":
            if fde_map.get(w["start"]) != w["end"]:
                raise ValueError(f"Registered storage window {w['id']} extent mismatch")
            if not w.get("dependency"):
                reg_fp[w["start"]] = w
            else:
                reg_dep[w["start"]] = w

    comps = json.loads(COMPONENTS_JSON.read_text(encoding="utf-8"))
    st_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "storage")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in st_paths:
        for f in (ROOT / p_rel).rglob("*.rs"):
            if "/vendor/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore", encoding="utf-8")):
                va = int(m, 16)
                if va not in fde_map or va in KNOWN_EXTERNAL_CALLERS:
                    continue
                if va in va_to_w:
                    w = va_to_w[va]
                    if w["component"] == "storage" and not w.get("dependency"):
                        src_cited[va].add(rel_f)
                else:
                    locs, _, _ = _scan_fde(raw, img, fde_map, got_map, loc_map, va)
                    if not any(_is_sibling_first_party_location(l[0]) for l in locs):
                        src_cited[va].add(rel_f)

    known_fp = set(closure_fdes) | set(reg_fp) | set(src_cited)
    known_fp = {va for va in known_fp if va not in reg_dep}

    bracketed: list[int] = []
    bracket_excluded_external: dict[int, tuple[str, str]] = dict(KNOWN_EXTERNAL_CALLERS)
    for idx, va in enumerate(fde_starts):
        if va in known_fp or va in va_to_w:
            continue
        prev_st = False
        for j in range(idx - 1, -1, -1):
            pva = fde_starts[j]
            if pva in known_fp:
                prev_st = True
                break
            if pva in va_to_w:
                break
        next_st = False
        for j in range(idx + 1, len(fde_starts)):
            nva = fde_starts[j]
            if nva in known_fp:
                next_st = True
                break
            if nva in va_to_w:
                break
        if prev_st and next_st:
            locs, _, _ = _scan_fde(raw, img, fde_map, got_map, loc_map, va)
            sib_locs = sorted({l[0] for l in locs if _is_sibling_first_party_location(l[0])})
            if sib_locs or va in KNOWN_EXTERNAL_CALLERS:
                if va not in bracket_excluded_external:
                    bracket_excluded_external[va] = ("sibling_location", f"bracket-excluded: {','.join(sib_locs)}")
            else:
                bracketed.append(va)

    unified_fp = sorted(known_fp | set(bracketed))
    unified_fp_set = set(unified_fp)

    inventory_rows = []
    internal_e8_edges = 0
    outbound_sibling_counts: collections.Counter[str] = collections.Counter()
    outbound_dep_counts: collections.Counter[str] = collections.Counter()
    uncompared_outbound_callees: set[int] = set()
    ffi_callers: dict[tuple[int, int], set[int]] = collections.defaultdict(set)
    rocksdb_loc_referrers: dict[str, set[str]] = collections.defaultdict(set)

    for va in unified_fp:
        end = fde_map[va]
        size = end - va
        locs, gots, e8s = _scan_fde(raw, img, fde_map, got_map, loc_map, va)
        loc_files = sorted({l[0] for l in locs})

        sources = []
        if va in closure_fdes:
            sources.append("db_closure")
        if va in reg_fp:
            sources.append("registered_fp")
        if va in src_cited:
            sources.append("src_cited")
        if va in bracketed:
            sources.append("bracketed_residual")

        role = (
            closure_fdes[va]["role"]
            if va in closure_fdes
            else (
                DEC11_NAMED_OUTSIDE_CLOSURE[va]
                if va in DEC11_NAMED_OUTSIDE_CLOSURE
                else (
                    reg_fp[va].get("label", "")
                    if va in reg_fp
                    else (
                        COMPANION_ROCKSDB_WRAPPERS[va]
                        if va in COMPANION_ROCKSDB_WRAPPERS
                        else (f"src_cited:{sorted(src_cited[va])[0]}" if va in src_cited else "storage_bracketed_residual")
                    )
                )
            )
        )

        for tgt in e8s:
            if tgt in unified_fp_set:
                internal_e8_edges += 1
            elif tgt in va_to_w:
                w = va_to_w[tgt]
                if w.get("dependency"):
                    outbound_dep_counts[f"{w['component']}:{w['dependency']}"] += 1
                else:
                    outbound_sibling_counts[w["component"]] += 1
            else:
                uncompared_outbound_callees.add(tgt)

        for g, tgt in gots:
            if 0x5D30000 <= tgt < 0x6300000 and tgt in fde_map:
                ffi_callers[(g, tgt)].add(va)

        for l in locs:
            if l[0] in OBSERVED_ROCKSDB_SRC_FILES:
                rocksdb_loc_referrers[f"{l[0]}:{l[1]}:{l[2]}"].add(hex(va))

        inventory_rows.append(
            {
                "start": hex(va),
                "end": hex(end),
                "size": size,
                "sources": ",".join(sources),
                "registered_window_id": reg_fp[va]["id"] if va in reg_fp else "",
                "locations": ",".join(loc_files),
                "e8_callee_count": len(e8s),
                "role": role,
            }
        )

    rocksdb_scan_vas = sorted(set(reg_dep) | set(COMPANION_ROCKSDB_WRAPPERS))
    for va in rocksdb_scan_vas:
        locs, gots, e8s = _scan_fde(raw, img, fde_map, got_map, loc_map, va)
        for g, tgt in gots:
            if 0x5D30000 <= tgt < 0x6300000 and tgt in fde_map:
                ffi_callers[(g, tgt)].add(va)
        for tgt in e8s:
            if 0x5D30000 <= tgt < 0x6300000 and tgt in fde_map:
                ffi_callers[(0, tgt)].add(va)
        for l in locs:
            if l[0] in OBSERVED_ROCKSDB_SRC_FILES:
                rocksdb_loc_referrers[f"{l[0]}:{l[1]}:{l[2]}"].add(hex(va))

    ffi_rows = []
    for (g, tgt), callers in sorted(ffi_callers.items(), key=lambda kv: kv[0][1]):
        w = va_to_w.get(tgt)
        label = w["label"] if w else "(unregistered)"
        m = re.search(r"(rocksdb_[a-zA-Z0-9_]+)", label)
        symbol = m.group(1) if m else label
        ffi_rows.append(
            {
                "got_va": hex(g) if g else "",
                "target_va": hex(tgt),
                "target_end": hex(fde_map[tgt]),
                "size": fde_map[tgt] - tgt,
                "symbol": symbol,
                "registry_label": label,
                "caller_count": len(callers),
                "sample_callers": ",".join(hex(c) for c in sorted(callers)[:8]),
            }
        )

    external_rows = []
    for va in sorted(bracket_excluded_external):
        comp, reason = bracket_excluded_external[va]
        end = fde_map[va]
        locs, _, _ = _scan_fde(raw, img, fde_map, got_map, loc_map, va)
        external_rows.append(
            {
                "start": hex(va),
                "end": hex(end),
                "size": end - va,
                "owner_component": comp,
                "locations": ",".join(sorted({l[0] for l in locs})),
                "reason": reason,
            }
        )

    res_data = json.loads(RESIDUAL_FDES_JSON.read_text(encoding="utf-8"))
    res_vas = [int(r["start"], 16) if isinstance(r["start"], str) else int(r["start"]) for r in res_data["records"]]
    res_registered_now = [hex(v) for v in res_vas if v in reg_fp or v in reg_dep]
    res_still_unreg = [hex(v) for v in res_vas if v not in reg_fp and v not in reg_dep]
    res_missing_from_unified = [hex(v) for v in res_vas if v not in unified_fp_set and v not in reg_dep]
    if res_missing_from_unified:
        raise ValueError(f"Legacy residual FDEs missing from unified inventory: {res_missing_from_unified}")

    for lit in RODATA_LITERALS:
        va = int(lit["va"], 16)
        off = _va_to_file_offset(img, va)
        exp = lit["ascii"].encode("ascii")
        actual = raw[off : off + len(exp)]
        if actual != exp:
            raise ValueError(f"Rodata literal {lit['name']} at {lit['va']} mismatch: {actual!r} != {exp!r}")

    for anc in INSTRUCTION_ANCHORS:
        va = int(anc["va"], 16)
        off = _va_to_file_offset(img, va)
        exp = bytes.fromhex(anc["hex"])
        actual = raw[off : off + len(exp)]
        if actual != exp:
            raise ValueError(f"Instruction anchor {anc['name']} at {anc['va']} mismatch: {actual.hex()} != {anc['hex']}")

    for tbl in DATA_TABLE_ANCHORS:
        va = int(tbl["va"], 16)
        exp_tgt = int(tbl["expected_reloc_target"], 16)
        if got_map.get(va) != exp_tgt:
            raise ValueError(f"Data table reloc {tbl['name']} at {tbl['va']} mismatch: {got_map.get(va)} != {hex(exp_tgt)}")

    for va, role in DEC11_NAMED_OUTSIDE_CLOSURE.items():
        if va not in unified_fp_set or va not in reg_fp:
            raise ValueError(f"Dec 11 named storage FDE {hex(va)} ({role}) missing from unified/registered set")

    dep_by_kind = collections.Counter(w.get("dependency", "") for w in reg_dep.values())
    outside_closure = [va for va in unified_fp if va not in closure_fdes]

    records = {
        "schema_version": 1,
        "work_item": "RE-009-node115-storage-mapped-inventory",
        "component": "storage",
        "issue": 3910,
        "target_binary": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "summary": {
            "unified_first_party_fdes": len(unified_fp),
            "unified_first_party_bytes": sum(fde_map[v] - v for v in unified_fp),
            "db_src_files": len(OBSERVED_DB_SRC_FILES),
            "db_src_locations_verified": len(db_locations),
            "db_closure_fdes": len(closure_fdes),
            "db_closure_bytes": sum(fde_map[v] - v for v in closure_fdes),
            "registered_fp_storage_windows": len(reg_fp),
            "registered_fp_storage_bytes": sum(w["end"] - w["start"] for w in reg_fp.values()),
            "registered_fp_extent_mismatches": 0,
            "src_cited_storage_fdes": len(src_cited),
            "bracketed_residual_fdes": len(bracketed),
            "bracketed_residual_bytes": sum(fde_map[v] - v for v in bracketed),
            "outside_db_closure_fdes": len(outside_closure),
            "dec11_named_outside_closure_verified": len(DEC11_NAMED_OUTSIDE_CLOSURE),
            "rocksdb_dep_storage_windows": len(reg_dep),
            "rocksdb_dep_storage_bytes": sum(w["end"] - w["start"] for w in reg_dep.values()),
            "rocksdb_dep_by_bucket": dict(sorted(dep_by_kind.items())),
            "rocksdb_src_locations_verified": len(rocksdb_locations),
            "rocksdb_c_api_ffi_targets_called": len(ffi_rows),
            "librocksdb_sys_registry_windows": librocksdb_total,
            "librocksdb_sys_c_api_registry_windows": librocksdb_c_api,
            "external_callers_excluded": len(external_rows),
            "external_callers_excluded_bytes": sum(r["size"] for r in external_rows),
            "rodata_literals_verified": len(RODATA_LITERALS),
            "instruction_anchors_verified": len(INSTRUCTION_ANCHORS),
            "data_table_anchors_verified": len(DATA_TABLE_ANCHORS),
            "internal_e8_edges": internal_e8_edges,
            "outbound_sibling_e8_edges": dict(sorted(outbound_sibling_counts.items())),
            "outbound_dependency_e8_edges": dict(sorted(outbound_dep_counts.items())),
            "distinct_uncompared_outbound_e8_callees": len(uncompared_outbound_callees),
            "legacy_residual_packet_total": len(res_vas),
            "legacy_residual_now_registered": len(res_registered_now),
            "legacy_residual_still_unregistered": res_still_unreg,
            "total_function_windows_for_identity": None,
        },
        "db_src_locations": db_locations,
        "rocksdb_src_locations": [
            {**r, "sample_referrers": sorted(rocksdb_loc_referrers.get(f"{r['file']}:{r['line']}:{r['col']}", []))}
            for r in rocksdb_locations
        ],
        "rodata_literals": RODATA_LITERALS,
        "instruction_anchors": INSTRUCTION_ANCHORS,
        "data_table_anchors": DATA_TABLE_ANCHORS,
    }
    return records, inventory_rows, ffi_rows, external_rows, (raw, img, fde_map, got_map, loc_map)


def _write_tsv(path: Path, fieldnames: list[str], rows: list[dict]):
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, delimiter="\t", lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def _verify_saved_state(records, inventory_rows, ffi_rows, external_rows, binary_ctx):
    raw, img, fde_map, got_map, loc_map = binary_ctx
    seen = set()
    for r in inventory_rows:
        va = int(r["start"], 16)
        end = int(r["end"], 16)
        if va in seen:
            raise ValueError(f"Duplicate inventory FDE {r['start']}")
        seen.add(va)
        if fde_map.get(va) != end or (end - va) != int(r["size"]):
            raise ValueError(f"Inventory FDE extent mismatch at {r['start']}: expected {hex(fde_map.get(va, 0))}, got {r['end']}")

    if len(records["db_src_locations"]) != 28:
        raise ValueError(f"Expected 28 db/src Locations, got {len(records['db_src_locations'])}")
    for loc in records["db_src_locations"]:
        va = int(loc["va"], 16)
        actual = loc_map.get(va)
        if actual != (loc["file"], loc["line"], loc["col"]):
            raise ValueError(f"db/src Location mismatch at {loc['va']}: {actual} != {loc}")

    if len(records["rocksdb_src_locations"]) != 8:
        raise ValueError(f"Expected 8 z_vendor/rocksdb Locations, got {len(records['rocksdb_src_locations'])}")
    for loc in records["rocksdb_src_locations"]:
        va = int(loc["va"], 16)
        actual = loc_map.get(va)
        if actual != (loc["file"], loc["line"], loc["col"]):
            raise ValueError(f"rocksdb Location mismatch at {loc['va']}: {actual} != {loc}")

    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        off = _va_to_file_offset(img, va)
        exp = lit["ascii"].encode("ascii")
        if raw[off : off + len(exp)] != exp:
            raise ValueError(f"Rodata literal mismatch: {lit['name']}")

    for anc in records["instruction_anchors"]:
        va = int(anc["va"], 16)
        off = _va_to_file_offset(img, va)
        exp = bytes.fromhex(anc["hex"])
        if raw[off : off + len(exp)] != exp:
            raise ValueError(f"Instruction anchor mismatch: {anc['name']}")

    for tbl in records["data_table_anchors"]:
        va = int(tbl["va"], 16)
        exp_tgt = int(tbl["expected_reloc_target"], 16)
        if got_map.get(va) != exp_tgt:
            raise ValueError(f"Data table reloc mismatch: {tbl['name']}")

    if len(ffi_rows) < 30:
        raise ValueError(f"Too few RocksDB C-API FFI targets: {len(ffi_rows)}")
    for row in ffi_rows:
        tgt = int(row["target_va"], 16)
        end = int(row["target_end"], 16)
        if fde_map.get(tgt) != end:
            raise ValueError(f"FFI target FDE mismatch: {row['target_va']}")
        if row["got_va"]:
            g = int(row["got_va"], 16)
            if got_map.get(g) != tgt:
                raise ValueError(f"FFI GOT mismatch at {row['got_va']}: {hex(got_map.get(g, 0))} != {row['target_va']}")

    if records["summary"]["total_function_windows_for_identity"] is not None:
        raise ValueError("total_function_windows_for_identity must remain null")
    ext_vas = {int(r["start"], 16) for r in external_rows}
    if seen & ext_vas:
        raise ValueError(f"Overlap between unified inventory and external callers: {seen & ext_vas}")


def _run_negative_controls(records, inventory_rows, ffi_rows, external_rows, binary_ctx):
    controls = []

    def expect_fail(name, mutator):
        r2 = copy.deepcopy(records)
        inv2 = copy.deepcopy(inventory_rows)
        ffi2 = copy.deepcopy(ffi_rows)
        ext2 = copy.deepcopy(external_rows)
        mutator(r2, inv2, ffi2, ext2)
        try:
            _verify_saved_state(r2, inv2, ffi2, ext2, binary_ctx)
        except ValueError as exc:
            controls.append((name, str(exc)))
            return
        raise AssertionError(f"Negative control {name} was NOT rejected!")

    expect_fail("mutated_fde_end", lambda r, inv, f, e: inv[0].__setitem__("end", hex(int(inv[0]["end"], 16) + 1)))
    expect_fail("mutated_db_src_location_line", lambda r, inv, f, e: r["db_src_locations"][0].__setitem__("line", 999999))
    expect_fail("mutated_rocksdb_location_file", lambda r, inv, f, e: r["rocksdb_src_locations"][0].__setitem__("file", "z_vendor/rocksdb/src/fake.rs"))
    expect_fail("mutated_rodata_prefix_table", lambda r, inv, f, e: r["rodata_literals"][6].__setitem__("ascii", "XX" + r["rodata_literals"][6]["ascii"][2:]))
    expect_fail("mutated_rocksdb_ffi_got_target", lambda r, inv, f, e: f[0].__setitem__("target_va", hex(int(f[0]["target_va"], 16) + 16)))
    expect_fail("mutated_instruction_anchor_byte", lambda r, inv, f, e: r["instruction_anchors"][0].__setitem__("hex", "00" + r["instruction_anchors"][0]["hex"][2:]))
    return controls


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Regenerate records.json and TSV tables")
    ap.add_argument("--self-test", action="store_true", help="Verify saved files against #115 binary and run negative controls")
    args = ap.parse_args()

    records, inv_rows, ffi_rows, ext_rows, binary_ctx = build_inventory()

    if args.generate:
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        _write_tsv(
            INVENTORY_TSV_PATH,
            ["start", "end", "size", "sources", "registered_window_id", "locations", "e8_callee_count", "role"],
            inv_rows,
        )
        _write_tsv(
            ROCKSDB_FFI_TSV_PATH,
            ["got_va", "target_va", "target_end", "size", "symbol", "registry_label", "caller_count", "sample_callers"],
            ffi_rows,
        )
        _write_tsv(
            EXTERNAL_CALLERS_TSV_PATH,
            ["start", "end", "size", "owner_component", "locations", "reason"],
            ext_rows,
        )
        s = records["summary"]
        print(
            f"GENERATED: unified_fp={s['unified_first_party_fdes']} FDEs ({s['unified_first_party_bytes']} B), "
            f"db_closure={s['db_closure_fdes']}, reg_fp={s['registered_fp_storage_windows']}, "
            f"src_cited={s['src_cited_storage_fdes']}, bracketed={s['bracketed_residual_fdes']}, "
            f"rocksdb_dep={s['rocksdb_dep_storage_windows']} ({s['rocksdb_dep_storage_bytes']} B), "
            f"rocksdb_c_api_ffi={s['rocksdb_c_api_ffi_targets_called']}, "
            f"external_excluded={s['external_callers_excluded']}"
        )
        return 0

    saved_records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    with INVENTORY_TSV_PATH.open() as f:
        saved_inv = list(csv.DictReader(f, delimiter="\t"))
    with ROCKSDB_FFI_TSV_PATH.open() as f:
        saved_ffi = list(csv.DictReader(f, delimiter="\t"))
    with EXTERNAL_CALLERS_TSV_PATH.open() as f:
        saved_ext = list(csv.DictReader(f, delimiter="\t"))

    _verify_saved_state(saved_records, saved_inv, saved_ffi, saved_ext, binary_ctx)

    ss = saved_records["summary"]
    if ss["unified_first_party_fdes"] != len(saved_inv):
        raise ValueError("summary.unified_first_party_fdes mismatch with inventory.tsv")
    if ss["unified_first_party_bytes"] != sum(int(r["size"]) for r in saved_inv):
        raise ValueError("summary.unified_first_party_bytes mismatch with inventory.tsv")
    if ss["rocksdb_c_api_ffi_targets_called"] != len(saved_ffi):
        raise ValueError("summary.rocksdb_c_api_ffi_targets_called mismatch with rocksdb_ffi_surface.tsv")
    if ss["external_callers_excluded"] != len(saved_ext):
        raise ValueError("summary.external_callers_excluded mismatch with external_callers.tsv")

    saved_vas = {int(r["start"], 16) for r in saved_inv}
    for r in json.loads(STORAGE_CLOSURE.read_text(encoding="utf-8"))["db_src_fdes"]:
        if int(r["start"], 16) not in saved_vas:
            raise ValueError(f"Closure FDE {r['start']} missing from saved inventory.tsv")
    for va in DEC11_NAMED_OUTSIDE_CLOSURE:
        if va not in saved_vas:
            raise ValueError(f"Dec 11 named FDE {hex(va)} missing from saved inventory.tsv")

    controls = _run_negative_controls(saved_records, saved_inv, saved_ffi, saved_ext, binary_ctx) if args.self_test else []
    print(
        f"PASS: target={TARGET_SHA256[:12]} unified_fp={ss['unified_first_party_fdes']} FDEs "
        f"({ss['unified_first_party_bytes']} B), db_src=5/5 files & {ss['db_src_locations_verified']}/28 Locations, "
        f"closure={ss['db_closure_fdes']}, reg_fp={ss['registered_fp_storage_windows']} (0 mm), "
        f"src_cited={ss['src_cited_storage_fdes']}, bracketed={ss['bracketed_residual_fdes']}, "
        f"outside_closure={ss['outside_db_closure_fdes']}, "
        f"rocksdb_dep={ss['rocksdb_dep_storage_windows']} ({ss['rocksdb_dep_storage_bytes']} B), "
        f"rocksdb_locs={ss['rocksdb_src_locations_verified']}/8, "
        f"rocksdb_ffi={ss['rocksdb_c_api_ffi_targets_called']}, "
        f"ext_excluded={ss['external_callers_excluded']}, "
        f"literals={ss['rodata_literals_verified']}, anchors={ss['instruction_anchors_verified']}, "
        f"controls={len(controls)}/6 rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
