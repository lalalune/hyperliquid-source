#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-010-node115-l1-shared-mapped-inventory.

Unifies all binary-backed l1-shared inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-010-node115-l1-shared-closure (53 FDEs: 39 panic-Location FDEs across all 8/8
     residual l1/src/*.rs files + 14 core business FDEs, plus 13 .data.rel.ro Location
     structs verified via .rela.dyn, 4 .rodata literals, 5 .rodata constants, and 11
     instruction anchors)
  2. Exhaustive binary partition of all 77 observed l1/src/*.rs strings in #115 across
     the 13 domain l1/* components (69 files) vs l1-shared (8 residual files, 0 uncategorized)
  3. All live registered node115 l1-shared byte-windows (fp-l1-shared.json + inline)
  4. All non-panicking & micro-crate helper FDEs cited across all 6 l1-shared crates
     (src/l1-shared, src/node115-agent-erase-state, src/node115-event-context-id,
     src/node115-nonce-key-decode, src/node115-slice20-equal, src/node115-token-id),
     explicitly excluding external async/spot-deploy caller FDEs to prevent inflation
  5. All uncompared .eh_frame FDEs strictly bracketed between consecutive l1-shared FDEs
     plus full static E8 call-graph xref classification.

Verifies every unified FDE directly against artifacts/node/115/hl-node .eh_frame,
checks all Locations/literals/constants/anchors, and runs 5 negative corruption controls.
"""
from __future__ import annotations

import argparse
import collections
import copy
import csv
import fnmatch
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

L1_SHARED_CLOSURE = ROOT / "research/work-items/RE-010-node115-l1-shared-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

# Key non-panicking / micro-crate helper FDEs omitted by the panic-Location-only scan
NONPANIC_CORE_HELPERS: dict[int, str] = {
    0x46F40B0: "chain_ext_tag3_wrapper_selector",
    0x46E7EC0: "chain_ext_tag3_wrapper_init",
    0x46E8B90: "chain_ext_gated_static_init",
    0x46AA250: "decimal_scaler_w1_const6",
    0x274B760: "decimal_scaler_w2_copy1",
    0x57C70C0: "decimal_scaler_w2_copy2",
    0x5A00B00: "decimal_scaler_w3_quote_sub_base",
    0x5A00CC0: "decimal_scaler_w4_6_sub_sz",
    0x421DC00: "event_context_id_builder",
    0x5436860: "raw_sig_tracker_slice20_equal",
    0x3BE7FC0: "agent_tracker_sweep_pass",
    0x3BE8660: "agent_tracker_pending_cleanup",
    0x1ED1180: "agent_tracker_deserialize_seq",
    0x3C453F0: "token_id_keccak_helper",
}

# External caller FDEs mentioned in comments/docs of l1-shared crates (excluded from owned union)
EXCLUDED_EXTERNAL_CALLERS: dict[int, str] = {
    0x2AEAEF0: "external_async_future_caller_checking_chain_tag3",
    0x2CB6500: "external_async_future_caller_checking_chain_tag3",
    0x2C57090: "external_spot_deploy_charge_caller_of_0x421dc00",
    0x55CBCC0: "external_spot_deploy_charge_caller_of_0x421dc00",
    0x55CC610: "external_spot_deploy_charge_caller_of_0x421dc00",
}

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_l1shared_map", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_l1shared_map"] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _t, _f, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        end = data.index(b"\x00", shstr_off + sh_name)
        sections[data[shstr_off + sh_name : end].decode("ascii")] = (sh_addr, sh_offset, sh_size)
    return sections


def _load_relative_relocs(data: bytes, sections: dict[str, tuple[int, int, int]]) -> dict[int, int]:
    _, rela_off, rela_sz = sections[".rela.dyn"]
    relocs: dict[int, int] = {}
    for off in range(rela_off, rela_off + rela_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            relocs[r_offset] = r_addend
    return relocs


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


def _partition_l1_source_files(raw_bytes: bytes, comps: dict) -> dict:
    all_l1_files = sorted(
        set(m.group(0).decode("ascii") for m in re.finditer(rb"l1/src/[a-zA-Z0-9_/.-]+\.rs", raw_bytes))
    )
    domain_l1_comps = [
        c for c in comps["components"] if c["id"] != "l1-shared" and any("l1/" in p for p in c.get("patterns", []))
    ]
    by_comp: dict[str, list[str]] = collections.defaultdict(list)
    residual: list[str] = []
    for path in all_l1_files:
        norm = path.replace("l1/src/", "l1/", 1)
        matched = None
        for c in domain_l1_comps:
            for pat in c.get("patterns", []):
                if fnmatch.fnmatchcase(norm, pat):
                    matched = c["id"]
                    break
            if matched is not None:
                break
        if matched is not None:
            by_comp[matched].append(path)
        else:
            residual.append(path)
    return {
        "total_l1_src_files_observed": len(all_l1_files),
        "domain_component_file_counts": {k: len(v) for k, v in sorted(by_comp.items())},
        "l1_shared_residual_files": residual,
    }


def _collect_sources(fde_map: dict[int, int]):
    cl = json.loads(L1_SHARED_CLOSURE.read_text())
    closure_fdes: dict[int, dict] = {}
    for r in cl["l1_shared_location_fdes"]:
        va = int(r["start"], 16)
        closure_fdes[va] = {
            "group": "l1_shared_location_fdes",
            "role": ",".join(r.get("source_files", [])),
        }
    for r in cl["l1_shared_business_fdes"]:
        va = int(r["start"], 16)
        if va in closure_fdes:
            closure_fdes[va]["group"] = "location+business"
            closure_fdes[va]["role"] = r.get("name", closure_fdes[va]["role"])
        else:
            closure_fdes[va] = {
                "group": "l1_shared_business_fdes",
                "role": f"{r.get('name', '')}: {r.get('role', '')}",
            }

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_l1s: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "l1-shared":
            reg_l1s[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    comps = json.loads(COMPONENTS_JSON.read_text())
    l1s_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "l1-shared")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    crate_scope: dict[str, dict] = {}
    for p_rel in l1s_paths:
        owned_vas: set[int] = set()
        cross_comp: dict[str, str] = {}
        excluded_callers: dict[str, str] = {}
        for f in sorted((ROOT / p_rel).rglob("*.rs")):
            if "/vendor/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va not in fde_map:
                    continue
                if va in EXCLUDED_EXTERNAL_CALLERS:
                    excluded_callers[hex(va)] = EXCLUDED_EXTERNAL_CALLERS[va]
                    continue
                if va in va_to_comp and va_to_comp[va] != "l1-shared":
                    cross_comp[hex(va)] = va_to_comp[va]
                    continue
                src_cited[va].add(rel_f)
                owned_vas.add(va)
        crate_scope[p_rel] = {
            "owned_fde_count": len(owned_vas),
            "owned_fdes": [hex(v) for v in sorted(owned_vas)],
            "cross_component_callees": dict(sorted(cross_comp.items())),
            "excluded_external_callers": dict(sorted(excluded_callers.items())),
        }

    for va, role in NONPANIC_CORE_HELPERS.items():
        if va in fde_map:
            src_cited[va].add(f"nonpanic_core:{role}")

    # Strictly l1-shared-bracketed uncompared FDEs (between consecutive l1-shared-attributed FDEs)
    sorted_fdes = sorted(fde_map.keys())
    known_l1s = (set(closure_fdes) | set(reg_l1s) | set(src_cited)) - set(EXCLUDED_EXTERNAL_CALLERS)
    bracketed: set[int] = set()
    prev_owner = None
    run: list[int] = []
    for va in sorted_fdes:
        if va in known_l1s and (va not in va_to_comp or va_to_comp[va] == "l1-shared"):
            owner = "l1-shared"
        else:
            owner = va_to_comp.get(va)
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "l1-shared" and owner == "l1-shared" and run:
                bracketed.update(run)
            run = []
            prev_owner = owner

    return comps, cl, closure_fdes, reg_l1s, src_cited, bracketed, va_to_comp, crate_scope


def _verify_location(image, relocs: dict[int, int], loc: dict) -> None:
    va = int(loc["va"], 16)
    if va not in relocs:
        raise ValueError(f"missing R_X86_64_RELATIVE relocation for Location at {loc['va']}")
    file_va = relocs[va]
    off = image.offset(va)
    slen, line, col = struct.unpack_from("<QII", image.data, off + 8)
    file_off = image.offset(file_va)
    file_str = image.data[file_off : file_off + slen].decode("utf-8")
    if file_str != loc["file"] or line != loc["line"] or col != loc["col"]:
        raise ValueError(f"Location mismatch at {loc['va']}: got {file_str}:{line}:{col}")


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    image = own.Image(raw_bytes)
    sections = _parse_elf_sections(raw_bytes)
    relocs = _load_relative_relocs(raw_bytes, sections)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map)

    comps, cl, closure_fdes, reg_l1s, src_cited, bracketed, va_to_comp, crate_scope = _collect_sources(fde_map)
    l1_partition = _partition_l1_source_files(raw_bytes, comps)

    expected_8 = sorted(cl["observed_source_files"])
    if sorted(l1_partition["l1_shared_residual_files"]) != expected_8:
        raise ValueError(
            f"l1/src residual file partition mismatch: {l1_partition['l1_shared_residual_files']} != {expected_8}"
        )

    # Verify all 13 .data.rel.ro Location structs via .rela.dyn against hl-node
    locations_verified = []
    for loc in cl["locations"]:
        _verify_location(image, relocs, loc)
        locations_verified.append(
            {"va": loc["va"], "file": loc["file"], "line": loc["line"], "col": loc["col"]}
        )

    rodata_literals = []
    for lit in cl["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")
        rodata_literals.append({"name": lit["name"], "va": lit["va"], "ascii": lit["ascii"]})

    rodata_constants = []
    for cst in cl["rodata_constants"]:
        va = int(cst["va"], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant mismatch at {cst['va']}")
        rodata_constants.append({"name": cst["name"], "va": cst["va"], "hex": cst["hex"]})

    instruction_anchors = []
    for anc in cl["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")
        instruction_anchors.append({"name": anc["name"], "va": anc["va"], "hex": anc["hex"]})

    closure_cross_registered = {
        hex(va): va_to_comp[va]
        for va in sorted(closure_fdes)
        if va in va_to_comp and va_to_comp[va] != "l1-shared"
    }

    union_vas = sorted((set(closure_fdes) | set(reg_l1s) | set(src_cited) | bracketed) - set(EXCLUDED_EXTERNAL_CALLERS))
    union_set = set(union_vas)

    rows_tsv = [
        "start_va\tend_va\tsize\tin_closure\tin_registry\tin_src_cited\tin_bracket\tregistry_owner\tcategories\tlabel"
    ]
    entries = []
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()

    for va in union_vas:
        end = fde_map[va]
        size = end - va
        in_c = va in closure_fdes
        in_r = va in reg_l1s
        in_s = va in src_cited
        in_b = va in bracketed
        if in_r and reg_l1s[va]["end"] != end:
            raise ValueError(f"registered window end mismatch at {hex(va)}")

        reg_owner = va_to_comp.get(va, "unregistered")
        cats = []
        if in_c:
            cats.append("closure:" + closure_fdes[va]["group"])
        if in_r:
            cats.append("registered_window")
        if in_s:
            cats.append("src_cited_helper")
        if in_b:
            cats.append("l1_shared_bracketed_residual")

        if va in NONPANIC_CORE_HELPERS:
            label = f"nonpanic_core:{NONPANIC_CORE_HELPERS[va]}"
        elif in_r:
            label = reg_l1s[va]["label"]
        elif in_c:
            label = closure_fdes[va]["role"]
        elif in_s:
            label = "src_cited:" + ",".join(sorted(src_cited[va]))[:100]
        else:
            label = "l1_shared_bracketed_uncompared_fde"
        label = label.replace("\t", " ").replace("\n", " ")

        for callee in _scan_e8_calls(image, va, end, fde_starts):
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_c)}\t{int(in_r)}\t{int(in_s)}\t{int(in_b)}\t{reg_owner}\t{';'.join(cats)}\t{label}"
        )
        entries.append((va, end, size, in_c, in_r, in_s, in_b))

    nonpanic_checks = {f"{name}_{hex(va)}": va in union_set for va, name in NONPANIC_CORE_HELPERS.items()}
    if not all(nonpanic_checks.values()):
        raise ValueError(f"non-panicking core helper check failed: {nonpanic_checks}")

    tsv_text = "\n".join(rows_tsv) + "\n"
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "l1-shared",
        "issue": 3914,
        "target_binary": {
            "path": TARGET_REL,
            "size": len(raw_bytes),
            "sha256": TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
        },
        "l1_source_file_partition": l1_partition,
        "source_counts": {
            "closure_fdes": len(closure_fdes),
            "closure_matched_in_l1_shared_registry": len(set(closure_fdes) & set(reg_l1s)),
            "registered_l1_shared_windows": len(reg_l1s),
            "registered_l1_shared_bytes": sum(w["end"] - va for va, w in reg_l1s.items()),
            "src_cited_l1_shared_fdes": len(src_cited),
            "l1_shared_bracketed_residual_fdes": len(bracketed),
            "l1_shared_bracketed_residual_bytes": sum(fde_map[v] - v for v in bracketed),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": sum(e[2] for e in entries),
        },
        "closure_cross_registered_fdes": closure_cross_registered,
        "excluded_external_callers": {hex(k): v for k, v in sorted(EXCLUDED_EXTERNAL_CALLERS.items())},
        "crate_scope_mapping": crate_scope,
        "nonpanic_core_helper_checks": nonpanic_checks,
        "locations_verified": locations_verified,
        "rodata_literals": rodata_literals,
        "rodata_constants": rodata_constants,
        "instruction_anchors": instruction_anchors,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "note": (
                "Unifies the 53-FDE closure (all 8/8 residual l1/src/*.rs files out of 77 observed "
                "in #115), all registered l1-shared byte-windows, all non-panicking & micro-crate "
                "helper FDEs across all 6 l1-shared crates (explicitly excluding external callers), "
                "and all strictly l1-shared-bracketed residual FDEs. total_function_windows for "
                "identity stays null pending attribution of outbound uncompared callees."
            ),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(
    records: dict, tsv_text: str, fde_map: dict[int, int], image, relocs: dict[int, int], required_vas: set[int]
) -> None:
    if records["target_binary"]["sha256"] != TARGET_SHA256:
        raise ValueError("target_binary sha256 mismatch")
    if hashlib.sha256(tsv_text.encode()).hexdigest() != records["inventory_tsv_sha256"]:
        raise ValueError("inventory.tsv sha256 mismatch")

    for loc in records["locations_verified"]:
        _verify_location(image, relocs, loc)

    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")

    for cst in records["rodata_constants"]:
        va = int(cst["va"], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant mismatch at {cst['va']}")

    for anc in records["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")

    reader = csv.DictReader(tsv_text.splitlines(), delimiter="\t")
    seen: set[int] = set()
    total_bytes = 0
    for row in reader:
        va = int(row["start_va"], 16)
        end = int(row["end_va"], 16)
        size = int(row["size"])
        if va not in fde_map:
            raise ValueError(f"start_va {hex(va)} is not an #115 .eh_frame FDE")
        if fde_map[va] != end or (end - va) != size:
            raise ValueError(f"extent mismatch at {hex(va)}: {hex(end)} vs {hex(fde_map[va])}")
        if va in seen:
            raise ValueError(f"duplicate FDE {hex(va)}")
        seen.add(va)
        total_bytes += size

    sc = records["source_counts"]
    if len(seen) != sc["unified_distinct_fdes"] or total_bytes != sc["unified_total_bytes"]:
        raise ValueError("source_counts mismatch against inventory.tsv")

    missing = required_vas - seen
    if missing:
        raise ValueError(f"missing required FDEs: {[hex(v) for v in sorted(missing)[:10]]}")


def run_negative_controls(
    records: dict, tsv_text: str, fde_map: dict[int, int], image, relocs: dict[int, int], required_vas: set[int]
) -> list[str]:
    passed: list[str] = []
    lines = tsv_text.splitlines()

    # Control 1: tampered FDE end extent (+1 byte)
    parts = lines[1].split("\t")
    parts[1] = hex(int(parts[1], 16) + 1)
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, relocs, required_vas)
        raise AssertionError("control 1 accepted bad FDE end extent")
    except ValueError:
        passed.append("bad_fde_end_extent")

    # Control 2: bogus non-FDE start VA
    parts = lines[1].split("\t")
    parts[0] = hex(int(parts[0], 16) + 1)
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, relocs, required_vas)
        raise AssertionError("control 2 accepted non-FDE start VA")
    except ValueError:
        passed.append("non_fde_start_va")

    # Control 3: tampered .rodata constant (sha256_iv)
    bad_rec = copy.deepcopy(records)
    h = bad_rec["rodata_constants"][0]["hex"]
    bad_rec["rodata_constants"][0]["hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, relocs, required_vas)
        raise AssertionError("control 3 accepted tampered rodata constant")
    except ValueError:
        passed.append("tampered_rodata_constant")

    # Control 4: dropped non-panicking helper FDE (0x46f40b0 chain_ext tag-3 wrapper)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x46f40b0\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["source_counts"]["unified_total_bytes"] -= (fde_map[0x46F40B0] - 0x46F40B0)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, relocs, required_vas)
        raise AssertionError("control 4 accepted dropped non-panicking l1-shared helper")
    except ValueError:
        passed.append("dropped_nonpanic_core_helper")

    # Control 5: wrong inventory.tsv sha256
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, relocs, required_vas)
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
        RECORDS_PATH.write_text(json.dumps(live_rec, indent=2) + "\n")
        INVENTORY_TSV_PATH.write_text(live_tsv)

    committed_rec = json.loads(RECORDS_PATH.read_text())
    committed_tsv = INVENTORY_TSV_PATH.read_text()

    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    image = own.Image(raw_bytes)
    sections = _parse_elf_sections(raw_bytes)
    relocs = _load_relative_relocs(raw_bytes, sections)
    fde_map = dict(own.load_fdes(raw_bytes))
    _, _, closure_fdes, reg_l1s, _, _, _, _ = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(closure_fdes) | set(NONPANIC_CORE_HELPERS) | (set(reg_l1s) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, image, relocs, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_fdes"] != live_rec["source_counts"]["closure_fdes"]:
            raise ValueError("closure_fdes count drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, relocs, required)
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"closure={sc['closure_fdes']} ({sc['closure_matched_in_l1_shared_registry']} reg), "
            f"registered={sc['registered_l1_shared_windows']} ({sc['registered_l1_shared_bytes']:,} B), "
            f"src_cited={sc['src_cited_l1_shared_fdes']}, bracketed={sc['l1_shared_bracketed_residual_fdes']} "
            f"({sc['l1_shared_bracketed_residual_bytes']:,} B), "
            f"controls={len(controls)}/5 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
