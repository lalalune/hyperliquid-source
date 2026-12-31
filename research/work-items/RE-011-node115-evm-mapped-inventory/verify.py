#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-011-node115-evm-mapped-inventory.

Unifies all binary-backed `evm` (`l1/src/evm/{evm_db,evm_state,hash,hyper_evm}.rs` +
`reth`/`revm` private-fork boundaries) inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. All 4/4 `l1/src/evm/*.rs` source files and 9/9 `.data.rel.ro` `core::panic::Location`
     structs authenticated directly via `.rela.dyn` in `artifacts/node/115/hl-node`
  2. `RE-011-node115-evm-closure` (30 FDEs = 10 Location-referencing + 20 companion business),
     honestly split into `evm`-owned vs `registered_elsewhere` sibling boundary rows
  3. All live registered `evm` byte-windows (verified 0 extent mismatches against `.eh_frame`)
  4. All `#115` FDEs cited across all 15/15 `evm.implementation_paths` crates (split into
     `evm`-owned vs `registered_elsewhere`)
  5. Explicit `reth`/`revm`/HyperEVM private-fork & execution boundary FDEs (closing `evm`'s
     `first_task`: 4 `reth-*` fork boundaries, dual-block spec/builders, `EvmDb` loader,
     `CoreWriter` parser + 17-entry jump table `0x79e340`, `revm` call-frame continuation,
     system-contract installer, mode-13 gas, scaled precompile selector, and the 23-FDE
     read-precompile callback cluster `0x38df640..0x38ea682`)
  6. All strictly `evm`-bracketed uncompared residual `.eh_frame` FDEs (tagged as uncompared,
     ownership-unclaimed) and static `E8` call-graph xrefs (`total_function_windows_for_identity: null`).

Directly parses `artifacts/node/115/hl-node` `.eh_frame` (zero dependency on ignored
`work/index/` files) and enforces 6 negative corruption controls (`NC1`–`NC6`).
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

EVM_CLOSURE = ROOT / "research/work-items/RE-011-node115-evm-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

FORK_AND_EXECUTION_BOUNDARIES: dict[int, dict[str, str]] = {
    0x5BCCF90: {
        "name": "reth_chainspec_hardfork_table",
        "layer": "reth_fork",
        "crate": "reth-chainspec (v2.3.0/v2.4.1 era, -14 lines src/spec.rs)",
    },
    0x5BD51A0: {
        "name": "reth_ethereum_forks_mod",
        "layer": "reth_fork",
        "crate": "reth-ethereum-forks (src/hardforks/mod.rs:150:20)",
    },
    0x2A1FD20: {
        "name": "reth_rpc_eth_types_fee_history",
        "layer": "reth_fork",
        "crate": "reth-rpc-eth-types (sync calculate_reward_percentiles_for_block)",
    },
    0x5BDA990: {
        "name": "reth_rpc_server_types_result",
        "layer": "reth_fork",
        "crate": "reth-rpc-server-types (-7 lines src/result.rs)",
    },
    0x433DC40: {
        "name": "hyperevm_dual_block_spec_and_base_fee",
        "layer": "hyperevm_exec",
        "crate": "l1/src/evm/hyper_evm.rs (3M/30M gas, SpecId, Osaka cap, 0.1 gwei floor)",
    },
    0x434BDA0: {
        "name": "hyperevm_system_contracts_installer",
        "layer": "hyperevm_exec",
        "crate": "l1/src/evm/hyper_evm.rs (CoreWriter/HypeSystem/WHype installer)",
    },
    0x38C2690: {
        "name": "evmdb_loader_keyspaces_lt_hashes",
        "layer": "evmdb_adapter",
        "crate": "l1/src/evm/evm_db.rs (Ea/Ec/Es 0x1a/0x1b/0x1c + /lt_hashes.json)",
    },
    0x38BF120: {
        "name": "core_writer_raw_action_parser",
        "layer": "hyperevm_exec",
        "crate": "l1/src/evm/hyper_evm.rs (RawAction v1 parser + JT 0x79e340)",
    },
    0x38BE030: {
        "name": "read_precompile_dispatcher",
        "layer": "revm_precompile",
        "crate": "l1/src/evm/hyper_evm.rs (0x0800..=0x0814 router)",
    },
    0x2C71EB0: {
        "name": "dual_block_builder_dispatch",
        "layer": "hyperevm_exec",
        "crate": "l1/src/evm/hyper_evm.rs (build_small/big_evm_block_and_apply_l1_effects)",
    },
    0x2C71250: {
        "name": "dual_block_builder_inner",
        "layer": "hyperevm_exec",
        "crate": "l1/src/evm/hyper_evm.rs (shared small/big block execution body)",
    },
    0x2962AA0: {
        "name": "revm_call_frame_continuation",
        "layer": "revm_interpreter",
        "crate": "revm-interpreter call-result reserve-word continuation",
    },
    0x5BE2560: {
        "name": "mode13_intrinsic_gas_calc",
        "layer": "revm_gas",
        "crate": "revm/EIP-7623 mode-13 intrinsic + floor gas calculator",
    },
    0x2B93030: {
        "name": "mode13_gas_admission",
        "layer": "revm_gas",
        "crate": "revm/EIP-7623 mode-13 gas admission gate",
    },
    0x46A0EB0: {
        "name": "scaled_precompile_divisor_selector",
        "layer": "revm_precompile",
        "crate": "revm-precompile 36.0.x scaled standard precompile divisor selector",
    },
}

CORE_WRITER_JT_VA = 0x79E340
CORE_WRITER_JT_LEN = 17
CORE_WRITER_JT_EXPECTED = [
    0x38BF533,
    0x38BFA48,
    0x38BF889,
    0x38BFCAC,
    0x38BFCC8,
    0x38BF93F,
    0x38BFAD7,
    0x38BFB17,
    0x38BFDB6,
    0x38BFD20,
    0x38BF6DA,
    0x38BF9C8,
    0x38BF745,
    0x38C0323,
    0x38BF665,
    0x38BFB6D,
    0x38BFC35,
]

EXTRA_RODATA_LITERALS = [
    {
        "name": "reth_chainspec_hardfork_names",
        "va": "0x45a5af",
        "text": "ParisCancunPragueOsakaAmsterdam",
    },
    {
        "name": "evmdb_lt_hashes_filename",
        "va": "0x44f3cb",
        "text": "/lt_hashes.json",
    },
    {
        "name": "reth_rpc_server_types_literal",
        "va": "0x9418a3",
        "text": "serializing String can't fail",
    },
]

READ_PRECOMPILE_CLUSTER_START = 0x38DF640
READ_PRECOMPILE_CLUSTER_END = 0x38EA682

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import elf_index  # noqa: E402


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_evmmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_evmmap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _sections_by_name(data: bytes) -> dict[str, dict]:
    return {s["name"]: s for s in elf_index.sections(data)}


def _parse_rela_dyn(data: bytes) -> dict[int, int]:
    sec = _sections_by_name(data)[".rela.dyn"]
    off, size = sec["offset"], sec["size"]
    relas: dict[int, int] = {}
    for pos in range(off, off + size, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, pos)
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            relas[r_offset] = r_addend
    return relas


def _verify_locations_via_rela(data: bytes, img, relas: dict[int, int], locations: list[dict]) -> None:
    for loc in locations:
        va = int(loc["va"], 16)
        off = img.offset(va)
        file_va = relas.get(va)
        if file_va is None:
            raise ValueError(f"Location {loc['va']} missing R_X86_64_RELATIVE entry in .rela.dyn")
        file_len, line, col = struct.unpack_from("<QII", data, off + 8)
        f_off = img.offset(file_va)
        got_file = data[f_off : f_off + file_len].decode("utf-8", errors="strict")
        if got_file != loc["file"] or line != loc["line"] or col != loc["column"]:
            raise ValueError(
                f"Location mismatch at {loc['va']}: got ({got_file}:{line}:{col}), "
                f"expected ({loc['file']}:{loc['line']}:{loc['column']})"
            )


def _scan_e8_calls(img, start: int, end: int, fde_starts: set[int]) -> list[int]:
    off = img.offset(start)
    code = img.data[off : off + (end - start)]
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


def build_inventory() -> tuple[dict, list[dict]]:
    target_path = ROOT / TARGET_REL
    data = target_path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if sha != TARGET_SHA256:
        raise ValueError(f"target SHA-256 mismatch: {sha} != {TARGET_SHA256}")

    own = _load_ownership()
    img = own.Image(data)
    fdes = own.load_fdes(data)
    fde_map: dict[int, int] = {s: e for s, e in fdes}
    fde_starts = set(fde_map.keys())
    sorted_starts = sorted(fde_starts)

    relas = _parse_rela_dyn(data)
    fc = json.loads(EVM_CLOSURE.read_text())
    locations = fc["locations"]
    _verify_locations_via_rela(data, img, relas, locations)

    # Confirm completeness: scan .rela.dyn for ANY Location referencing l1/src/evm/*.rs
    seen_evm_loc_vas: set[int] = set()
    secs = _sections_by_name(data)
    relro_va, relro_size = secs[".data.rel.ro"]["address"], secs[".data.rel.ro"]["size"]
    ro_va, ro_size = secs[".rodata"]["address"], secs[".rodata"]["size"]
    for r_va, target_va in relas.items():
        if not (relro_va <= r_va < relro_va + relro_size):
            continue
        if not (ro_va <= target_va < ro_va + ro_size):
            continue
        r_off = img.offset(r_va)
        if r_off + 24 > len(data):
            continue
        file_len, line, col = struct.unpack_from("<QII", data, r_off + 8)
        if 12 <= file_len <= 64 and 1 <= line <= 50000 and 1 <= col <= 500:
            t_off = img.offset(target_va)
            raw_path = data[t_off : t_off + file_len]
            if raw_path.startswith(b"l1/src/evm/") and raw_path.endswith(b".rs"):
                seen_evm_loc_vas.add(r_va)
    expected_loc_vas = {int(loc["va"], 16) for loc in locations}
    if seen_evm_loc_vas != expected_loc_vas:
        raise ValueError(
            f"Incomplete l1/src/evm/*.rs Location set: found {sorted(map(hex, seen_evm_loc_vas))}, "
            f"expected {sorted(map(hex, expected_loc_vas))}"
        )

    # Load live byte-windows registry
    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_evm: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "evm":
            if fde_map.get(w["start"]) != w["end"]:
                raise ValueError(
                    f"Registered evm window {hex(w['start'])}..{hex(w['end'])} mismatches "
                    f".eh_frame end {hex(fde_map.get(w['start'], 0))}"
                )
            reg_evm[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    # Closure 30 FDEs
    closure_fdes: dict[int, dict] = {}
    for grp in ("location_referencing_fdes", "companion_business_fdes"):
        for r in fc[grp]:
            va = int(r["start"], 16)
            if va not in fde_map:
                raise ValueError(f"Closure FDE {hex(va)} missing from .eh_frame")
            closure_fdes[va] = {"group": grp, "name": r.get("name", grp)}

    # Src-cited FDEs across all 15 evm implementation_paths
    comps = json.loads(COMPONENTS_JSON.read_text())
    evm_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "evm")
    hex_re = re.compile(r"0x([0-9a-fA-F]{6,8})\b")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in evm_paths:
        cdir = ROOT / p_rel
        if not (cdir / "Cargo.toml").is_file():
            raise ValueError(f"Missing Cargo.toml for evm path {p_rel}")
        for f in cdir.rglob("*.rs"):
            if "/vendor/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            txt = f.read_text(errors="ignore")
            for m in hex_re.finditer(txt):
                v = int(m.group(1), 16)
                if v in fde_map:
                    src_cited[v].add(rel_f)

    # Read precompile callback cluster 0x38df640..0x38ea682
    rp_cluster = {
        s for s in sorted_starts if READ_PRECOMPILE_CLUSTER_START <= s <= READ_PRECOMPILE_CLUSTER_END
    }

    # Verify all fork/execution boundary FDEs exist in .eh_frame
    for va in FORK_AND_EXECUTION_BOUNDARIES:
        if va not in fde_map:
            raise ValueError(f"Fork/execution boundary FDE {hex(va)} missing from .eh_frame")

    # Classify strictly evm-owned seed vs registered_elsewhere boundary
    candidate_vas = (
        set(reg_evm.keys())
        | set(closure_fdes.keys())
        | set(src_cited.keys())
        | set(FORK_AND_EXECUTION_BOUNDARIES.keys())
        | rp_cluster
    )
    evm_owned_seed: set[int] = set()
    sibling_boundary: dict[int, str] = {}
    for va in candidate_vas:
        other = va_to_comp.get(va)
        if other is not None and other != "evm":
            sibling_boundary[va] = other
        else:
            evm_owned_seed.add(va)

    # Strictly evm-bracketed uncompared residuals
    known_idx = [
        (i, s, "evm" if s in evm_owned_seed else va_to_comp.get(s))
        for i, s in enumerate(sorted_starts)
        if s in evm_owned_seed or s in va_to_comp
    ]
    bracketed: set[int] = set()
    for a, b in zip(known_idx, known_idx[1:]):
        if a[2] == "evm" and b[2] == "evm":
            for k in range(a[0] + 1, b[0]):
                bracketed.add(sorted_starts[k])

    unified_vas = sorted(evm_owned_seed | sibling_boundary.keys() | bracketed)

    # Static E8 call-graph scan across evm-owned FDEs
    internal_edges = 0
    sibling_callees: dict[str, set[int]] = collections.defaultdict(set)
    uncompared_callees: set[int] = set()
    for va in sorted(evm_owned_seed):
        for tgt in _scan_e8_calls(img, va, fde_map[va], fde_starts):
            if tgt in evm_owned_seed:
                internal_edges += 1
            elif tgt in va_to_comp:
                sibling_callees[va_to_comp[tgt]].add(tgt)
            else:
                uncompared_callees.add(tgt)

    # Verify instruction anchors, literals, guard pairs, system contracts, and CoreWriter JT
    for anc in fc["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["bytes_hex"])
        off = img.offset(va)
        got = data[off : off + len(want)]
        if got != want:
            raise ValueError(f"Instruction anchor {anc['name']} mismatch at {anc['va']}")

    rodata_literals = list(fc["rodata_literals"]) + list(EXTRA_RODATA_LITERALS)
    for lit in rodata_literals:
        va = int(lit["va"], 16)
        want = lit["text"].encode("utf-8")
        off = img.offset(va)
        got = data[off : off + len(want)]
        if got != want:
            raise ValueError(f"Rodata literal {lit['name']} mismatch at {lit['va']}")

    for gp in fc["rodata_guard_pairs"]:
        va = int(gp["va"], 16)
        off = img.offset(va)
        got = list(struct.unpack_from("<dd", data, off))
        if got != gp["values"]:
            raise ValueError(f"Guard pair {gp['name']} mismatch at {gp['va']}: {got}")

    for sc in fc["system_contracts"]:
        a_off = img.offset(int(sc["addr_rodata_va"], 16))
        if data[a_off : a_off + 20].hex() != sc["address_hex"]:
            raise ValueError(f"System contract address mismatch for {sc['name']}")
        b_off = img.offset(int(sc["bytecode_rodata_va"], 16))
        code = data[b_off : b_off + sc["bytecode_len"]]
        if hashlib.sha256(code).hexdigest() != sc["bytecode_sha256"]:
            raise ValueError(f"System contract bytecode digest mismatch for {sc['name']}")

    jt_off = img.offset(CORE_WRITER_JT_VA)
    jt_targets = [
        CORE_WRITER_JT_VA + struct.unpack_from("<i", data, jt_off + i * 4)[0]
        for i in range(CORE_WRITER_JT_LEN)
    ]
    if jt_targets != CORE_WRITER_JT_EXPECTED:
        raise ValueError(f"CoreWriter jump table mismatch at {hex(CORE_WRITER_JT_VA)}")

    # Build TSV rows
    rows: list[dict] = []
    for va in unified_vas:
        end = fde_map[va]
        sources: list[str] = []
        if va in reg_evm:
            sources.append("registered_evm_window")
        if va in closure_fdes:
            sources.append(f"closure:{closure_fdes[va]['group']}")
        if va in src_cited:
            sources.append("src_cited")
        if va in FORK_AND_EXECUTION_BOUNDARIES:
            sources.append(f"fork_boundary:{FORK_AND_EXECUTION_BOUNDARIES[va]['layer']}")
        if va in rp_cluster:
            sources.append("read_precompile_cluster")
        if va in bracketed:
            sources.append("bracketed_uncompared_residual")

        if va in sibling_boundary:
            ownership_status = f"registered_elsewhere:{sibling_boundary[va]}"
        elif va in bracketed:
            ownership_status = "uncompared_bracketed_unclaimed"
        else:
            ownership_status = "evm_owned"

        label = ""
        if va in FORK_AND_EXECUTION_BOUNDARIES:
            label = FORK_AND_EXECUTION_BOUNDARIES[va]["name"]
        elif va in closure_fdes and closure_fdes[va]["name"]:
            label = closure_fdes[va]["name"]
        elif va in reg_evm:
            label = reg_evm[va]["label"]

        rows.append(
            {
                "start": hex(va),
                "end": hex(end),
                "size": end - va,
                "ownership_status": ownership_status,
                "sources": ",".join(sources),
                "label": label,
            }
        )

    owned_bytes = sum(fde_map[va] - va for va in evm_owned_seed)
    sibling_bytes = sum(fde_map[va] - va for va in sibling_boundary)
    bracketed_bytes = sum(fde_map[va] - va for va in bracketed)
    total_bytes = owned_bytes + sibling_bytes + bracketed_bytes

    records = {
        "schema_version": 1,
        "packet": "RE-011-node115-evm-mapped-inventory",
        "component": "evm",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "total_function_windows_for_identity": None,
        "summary": {
            "source_files_verified": len({loc["file"] for loc in locations}),
            "locations_verified_via_rela_dyn": len(locations),
            "unified_fdes": len(unified_vas),
            "unified_bytes": total_bytes,
            "evm_owned_fdes": len(evm_owned_seed),
            "evm_owned_bytes": owned_bytes,
            "registered_evm_windows": len(reg_evm),
            "registered_evm_bytes": sum(w["end"] - s for s, w in reg_evm.items()),
            "registered_extent_mismatches": 0,
            "closure_fdes_total": len(closure_fdes),
            "closure_fdes_evm_owned": sum(1 for v in closure_fdes if v in evm_owned_seed),
            "closure_fdes_registered_elsewhere": sum(1 for v in closure_fdes if v in sibling_boundary),
            "implementation_paths_verified": len(evm_paths),
            "src_cited_fdes_total": len(src_cited),
            "src_cited_fdes_evm_owned": sum(1 for v in src_cited if v in evm_owned_seed),
            "fork_and_execution_boundary_fdes": len(FORK_AND_EXECUTION_BOUNDARIES),
            "read_precompile_cluster_fdes": len(rp_cluster),
            "sibling_boundary_fdes_excluded_from_owned": len(sibling_boundary),
            "sibling_boundary_bytes": sibling_bytes,
            "bracketed_uncompared_residual_fdes": len(bracketed),
            "bracketed_uncompared_residual_bytes": bracketed_bytes,
            "instruction_anchors_verified": len(fc["instruction_anchors"]),
            "rodata_literals_verified": len(rodata_literals),
            "rodata_guard_pairs_verified": len(fc["rodata_guard_pairs"]),
            "system_contracts_verified": len(fc["system_contracts"]),
            "core_writer_jump_table_entries_verified": CORE_WRITER_JT_LEN,
            "e8_internal_edges": internal_edges,
            "e8_sibling_components": len(sibling_callees),
            "e8_uncompared_outbound_callees": len(uncompared_callees),
        },
        "source_files": sorted({loc["file"] for loc in locations}),
        "locations": locations,
        "fork_and_execution_boundaries": [
            {
                "start": hex(va),
                "end": hex(fde_map[va]),
                "size": fde_map[va] - va,
                "name": meta["name"],
                "layer": meta["layer"],
                "crate": meta["crate"],
                "registered_component": va_to_comp.get(va),
            }
            for va, meta in sorted(FORK_AND_EXECUTION_BOUNDARIES.items())
        ],
        "core_writer_jump_table": {
            "va": hex(CORE_WRITER_JT_VA),
            "entries": CORE_WRITER_JT_LEN,
            "slot_14_reject_target": hex(jt_targets[13]),
            "targets": [hex(t) for t in jt_targets],
        },
        "instruction_anchors": fc["instruction_anchors"],
        "rodata_literals": rodata_literals,
        "rodata_guard_pairs": fc["rodata_guard_pairs"],
        "system_contracts": fc["system_contracts"],
        "sibling_boundary_breakdown": dict(
            sorted(collections.Counter(sibling_boundary.values()).items())
        ),
        "e8_outbound_by_component": {
            comp: len(vas) for comp, vas in sorted(sibling_callees.items())
        },
        "implementation_paths": evm_paths,
        "negative_controls": [
            "NC1_corrupted_fde_extent_rejected",
            "NC2_corrupted_location_line_rejected",
            "NC3_corrupted_core_writer_jt_slot14_rejected",
            "NC4_corrupted_system_contract_sha256_rejected",
            "NC5_corrupted_reth_chainspec_literal_rejected",
            "NC6_dropped_required_evm_fde_rejected",
        ],
    }
    return records, rows


def validate_committed(
    committed_rec: dict,
    committed_rows: list[dict],
    data: bytes,
    img,
    fde_map: dict[int, int],
    relas: dict[int, int],
    required_vas: set[int],
) -> None:
    if committed_rec.get("target_sha256") != TARGET_SHA256:
        raise ValueError("committed target_sha256 mismatch")
    if committed_rec.get("total_function_windows_for_identity") is not None:
        raise ValueError("total_function_windows_for_identity must remain null")

    # 1. Verify every committed FDE row directly against #115 .eh_frame
    seen: set[int] = set()
    owned_cnt = 0
    sibling_cnt = 0
    bracketed_cnt = 0
    for row in committed_rows:
        va = int(row["start"], 16)
        end = int(row["end"], 16)
        sz = int(row["size"])
        if va not in fde_map:
            raise ValueError(f"VA {hex(va)} not in #115 .eh_frame")
        if fde_map[va] != end or end - va != sz:
            raise ValueError(f"FDE extent mismatch at {hex(va)}: {hex(end)} vs {hex(fde_map[va])}")
        seen.add(va)
        st = row["ownership_status"]
        if st == "evm_owned":
            owned_cnt += 1
        elif st.startswith("registered_elsewhere:"):
            sibling_cnt += 1
        elif st == "uncompared_bracketed_unclaimed":
            bracketed_cnt += 1
        else:
            raise ValueError(f"unknown ownership_status {st!r}")

    s = committed_rec["summary"]
    if (
        len(seen) != s["unified_fdes"]
        or owned_cnt != s["evm_owned_fdes"]
        or sibling_cnt != s["sibling_boundary_fdes_excluded_from_owned"]
        or bracketed_cnt != s["bracketed_uncompared_residual_fdes"]
    ):
        raise ValueError("summary FDE counts do not match inventory.tsv")

    missing = required_vas - seen
    if missing:
        raise ValueError(f"required evm/fork VAs missing from inventory.tsv: {len(missing)}")

    # 2. Verify all 9 Locations directly against #115 .rela.dyn + .data.rel.ro
    _verify_locations_via_rela(data, img, relas, committed_rec["locations"])

    # 3. Verify all instruction anchors, literals, guard pairs, system contracts & CoreWriter JT directly against ELF
    for anc in committed_rec["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["bytes_hex"])
        off = img.offset(va)
        if data[off : off + len(want)] != want:
            raise ValueError(f"Instruction anchor {anc['name']} mismatch at {anc['va']}")

    for lit in committed_rec["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["text"].encode("utf-8")
        off = img.offset(va)
        if data[off : off + len(want)] != want:
            raise ValueError(f"Rodata literal {lit['name']} mismatch at {lit['va']}")

    for gp in committed_rec["rodata_guard_pairs"]:
        va = int(gp["va"], 16)
        off = img.offset(va)
        if list(struct.unpack_from("<dd", data, off)) != gp["values"]:
            raise ValueError(f"Guard pair {gp['name']} mismatch at {gp['va']}")

    for sc in committed_rec["system_contracts"]:
        a_off = img.offset(int(sc["addr_rodata_va"], 16))
        if data[a_off : a_off + 20].hex() != sc["address_hex"]:
            raise ValueError(f"System contract address mismatch for {sc['name']}")
        b_off = img.offset(int(sc["bytecode_rodata_va"], 16))
        code = data[b_off : b_off + sc["bytecode_len"]]
        if hashlib.sha256(code).hexdigest() != sc["bytecode_sha256"]:
            raise ValueError(f"System contract bytecode digest mismatch for {sc['name']}")

    jt = committed_rec["core_writer_jump_table"]
    jt_va = int(jt["va"], 16)
    jt_off = img.offset(jt_va)
    got_targets = [
        hex(jt_va + struct.unpack_from("<i", data, jt_off + i * 4)[0])
        for i in range(int(jt["entries"]))
    ]
    if got_targets != jt["targets"] or got_targets[13] != jt["slot_14_reject_target"]:
        raise ValueError(f"CoreWriter jump table mismatch at {jt['va']}")


def run_negative_controls(
    committed_rec: dict,
    committed_rows: list[dict],
    data: bytes,
    img,
    fde_map: dict[int, int],
    relas: dict[int, int],
    required_vas: set[int],
) -> list[str]:
    passed: list[str] = []

    def expect_reject(name: str, mut_rec: dict, mut_rows: list[dict]) -> None:
        try:
            validate_committed(mut_rec, mut_rows, data, img, fde_map, relas, required_vas)
        except ValueError:
            passed.append(name)
            return
        raise AssertionError(f"Negative control {name} was NOT rejected!")

    # NC1: corrupted FDE extent
    r1 = copy.deepcopy(committed_rows)
    r1[0]["end"] = hex(int(r1[0]["end"], 16) + 16)
    expect_reject("NC1_corrupted_fde_extent_rejected", copy.deepcopy(committed_rec), r1)

    # NC2: corrupted Location line
    rec2 = copy.deepcopy(committed_rec)
    rec2["locations"][0]["line"] += 1
    expect_reject("NC2_corrupted_location_line_rejected", rec2, copy.deepcopy(committed_rows))

    # NC3: corrupted CoreWriter JT slot 14 target
    rec3 = copy.deepcopy(committed_rec)
    rec3["core_writer_jump_table"]["targets"][13] = "0x38bf533"
    expect_reject("NC3_corrupted_core_writer_jt_slot14_rejected", rec3, copy.deepcopy(committed_rows))

    # NC4: corrupted system contract SHA-256
    rec4 = copy.deepcopy(committed_rec)
    rec4["system_contracts"][0]["bytecode_sha256"] = "0" * 64
    expect_reject("NC4_corrupted_system_contract_sha256_rejected", rec4, copy.deepcopy(committed_rows))

    # NC5: corrupted reth-chainspec hardfork literal
    rec5 = copy.deepcopy(committed_rec)
    for lit in rec5["rodata_literals"]:
        if lit["name"] == "reth_chainspec_hardfork_names":
            lit["text"] = "ParisCancunPragueOsakaCorrupt"
    expect_reject("NC5_corrupted_reth_chainspec_literal_rejected", rec5, copy.deepcopy(committed_rows))

    # NC6: dropped required evm/fork boundary row from inventory.tsv
    r6 = [r for r in copy.deepcopy(committed_rows) if int(r["start"], 16) != 0x433DC40]
    rec6 = copy.deepcopy(committed_rec)
    rec6["summary"]["unified_fdes"] -= 1
    rec6["summary"]["evm_owned_fdes"] -= 1
    expect_reject("NC6_dropped_required_evm_fde_rejected", rec6, r6)

    return passed


def _read_tsv(path: Path) -> list[dict]:
    with path.open(newline="") as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


def _write_tsv(path: Path, rows: list[dict]) -> None:
    fields = ["start", "end", "size", "ownership_status", "sources", "label"]
    with path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, delimiter="\t", lineterminator="\n")
        w.writeheader()
        for row in rows:
            w.writerow(row)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    records, rows = build_inventory()
    if args.generate:
        RECORDS_PATH.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
        _write_tsv(INVENTORY_TSV_PATH, rows)
        print(f"Generated {RECORDS_PATH.name} and {INVENTORY_TSV_PATH.name} ({len(rows)} rows)")
        return

    data = (ROOT / TARGET_REL).read_bytes()
    own = _load_ownership()
    img = own.Image(data)
    fde_map = {s: e for s, e in own.load_fdes(data)}
    relas = _parse_rela_dyn(data)
    fc = json.loads(EVM_CLOSURE.read_text())
    required_vas = (
        {int(r["start"], 16) for grp in ("location_referencing_fdes", "companion_business_fdes") for r in fc[grp]}
        | set(FORK_AND_EXECUTION_BOUNDARIES.keys())
        | {s for s in fde_map if READ_PRECOMPILE_CLUSTER_START <= s <= READ_PRECOMPILE_CLUSTER_END}
    )

    committed_rec = json.loads(RECORDS_PATH.read_text())
    committed_rows = _read_tsv(INVENTORY_TSV_PATH)
    validate_committed(committed_rec, committed_rows, data, img, fde_map, relas, required_vas)

    nc = (
        run_negative_controls(committed_rec, committed_rows, data, img, fde_map, relas, required_vas)
        if args.self_test
        else []
    )
    s = committed_rec["summary"]
    print(
        f"OK: evm mapped inventory verified ({s['unified_fdes']} unified FDEs / {s['unified_bytes']} B = "
        f"{s['evm_owned_fdes']} evm_owned / {s['evm_owned_bytes']} B + "
        f"{s['sibling_boundary_fdes_excluded_from_owned']} registered_elsewhere / {s['sibling_boundary_bytes']} B + "
        f"{s['bracketed_uncompared_residual_fdes']} bracketed_unclaimed / {s['bracketed_uncompared_residual_bytes']} B; "
        f"{s['registered_evm_windows']} registered windows 0 mm; "
        f"{s['locations_verified_via_rela_dyn']} Locations via .rela.dyn; "
        f"{s['fork_and_execution_boundary_fdes']} reth/revm/HyperEVM boundaries; "
        f"{len(nc)}/6 negative controls rejected)"
    )


if __name__ == "__main__":
    main()
