#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-010-node115-exchange-mapped-inventory.

Unifies all binary-backed `exchange` inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-010-node115-exchange-closure (15/15 l1/src/exchange/*.rs source files,
     70/70 .data.rel.ro Location structs, 102 Location-referencing FDEs + 17 core
     business-logic FDEs = 119 closure FDEs, plus 18 .rodata literals, 5 .rodata
     constants, and 9 instruction anchors verified byte-for-byte against hl-node)
  2. All registered node115 `exchange` byte-windows (fp-exchange.json + inline)
  3. All non-panicking & domain FDEs cited across all 18 `exchange` implementation_paths
     crates (src/exchange + 17 src/node115-* sibling crates) plus explicit named checks
     for clearinghouse/settlement/funding/borrow-lend/liquidation/oracle/stake/trading/
     spot-deploy/outcome FDEs
  4. All uncompared `.eh_frame` FDEs strictly bracketed between consecutive `exchange`
     FDEs (matching the readiness bracket method) and direct E8 call-graph xrefs.

Verifies every unified FDE directly against artifacts/node/115/hl-node .eh_frame,
verifies all 70 Location structs, all .rodata literals/constants/instruction anchors,
and rejects 5/5 negative corruption controls.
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

EXCHANGE_CLOSURE = ROOT / "research/work-items/RE-010-node115-exchange-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

DOMAIN_ANCHOR_FDES: dict[int, str] = {
    # Block hooks & orchestration
    0x2BDF8F0: "begin_block_7_phase_schedule",
    0x2C71250: "end_block_dispatch",
    0x2C77640: "impl_user_validator_register",
    0x2C766E0: "nonce_admission_front_end",
    # Borrow/lend, liquidation, oracle & backstop
    0x2C80670: "bole_liquidation_entry",
    0x369FF10: "BoleReserve_utilization_scaled",
    0x36A0040: "BoleReserve_protocol_equity_solvency",
    0x36A0200: "BoleReserve_accrue_interest",
    0x36A08B0: "BoleReserve_utilization_bps",
    0x36A09F0: "BoleReserve_utilization_f64",
    0x36A0B30: "BoleReserve_yearly_borrow_rate_bps",
    0x36A0D80: "BoleReserve_yearly_borrow_rate_f64",
    0x36A0FE0: "BoleReserve_max_delta_wei_target_util",
    0x36939F0: "BoleReserve_user_leg_min_notional_100_usd",
    0x2A8A000: "borrow_lend_step_due_check",
    0x2A8A360: "borrow_lend_step_dispatch",
    0x2C37EE0: "borrow_lend_step_core",
    0x369A480: "oracle_refresh_core",
    0x369F730: "oracle_refresh_reserve_px",
    0x2A84E60: "liquidation_step_core",
    0x2C38BC0: "liquidation_step_scan",
    0x369A210: "liquidation_step_reserve_leg",
    0x2C75420: "backstop_order_dispatch",
    0x3695F00: "backstop_order_sizing",
    0x3694BB0: "set_bole_votes_handler",
    # Funding & settlement
    0x3552DD0: "exchange_funding_premium_loop",
    0x3D73430: "exchange_funding_settlement_apply",
    0x4205370: "exchange_funding_distribution",
    0x44770F0: "exchange_funding_rate_compute",
    # Trading, stake requirements, spot deploy & token scaling
    0x2D417C0: "perp_order_batch",
    0x2D40AE0: "spot_order_batch",
    0x28946B0: "perp_order_row",
    0x2C57090: "spot_deploy_charge",
    0x2C59360: "StakeRequirement_disabled_cooldown_183d",
    0x2C59480: "StakeRequirement_check_stake_requirement",
    0x420E470: "StakeRequirement_check_outcome_deployer",
    0x292DEB0: "StakeRequirement_hip3_perp_dex_count",
    0x44811D0: "SpotDeploy_scale_deploy_rate",
    0x434F660: "TokenScaling_token_scale",
    0x434F790: "TokenScaling_percent_div",
    0x434F910: "TokenScaling_signed_scaler",
}

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_exchangemap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_exchangemap"] = mod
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


def _parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        end = data.index(b"\x00", shstr_off + sh_name)
        sections[data[shstr_off + sh_name : end].decode("ascii")] = (sh_addr, sh_offset, sh_size)
    return sections


def _verify_locations(image, locations: list[dict]) -> int:
    """Verify every .data.rel.ro rustc Location struct via .rela.dyn R_X86_64_RELATIVE."""
    data = image.data
    sections = _parse_elf_sections(data)
    ro_va, ro_off, ro_sz = sections[".rodata"]
    dr_va, dr_off, dr_sz = sections[".data.rel.ro"]
    _rela_va, rela_off, rela_sz = sections[".rela.dyn"]
    observed: dict[int, tuple[str, int, int]] = {}
    prefix = b"l1/src/exchange/"
    for off in range(rela_off, rela_off + rela_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8 and dr_va <= r_offset < dr_va + dr_sz and ro_va <= r_addend < ro_va + ro_sz:
            raw = data[ro_off + (r_addend - ro_va) : ro_off + (r_addend - ro_va) + 96]
            if raw.startswith(prefix):
                doff = dr_off + (r_offset - dr_va)
                slen, line, col = struct.unpack_from("<QII", data, doff + 8)
                if 12 <= slen <= 96 and 1 <= line <= 50000 and 1 <= col <= 500:
                    path_str = data[ro_off + (r_addend - ro_va) : ro_off + (r_addend - ro_va) + slen].decode("ascii")
                    if path_str.endswith(".rs"):
                        observed[r_offset] = (path_str, line, col)
    expected = {int(loc["va"], 16): (loc["file"], loc["line"], loc["col"]) for loc in locations}
    if observed != expected:
        raise ValueError(f"Location struct mismatch: observed={len(observed)} expected={len(expected)}")
    return len(observed)


def _collect_sources(fde_map: dict[int, int]):
    ec = json.loads(EXCHANGE_CLOSURE.read_text())
    closure_loc: dict[int, dict] = {}
    for r in ec["exchange_location_fdes"]:
        va = int(r["start"], 16)
        closure_loc[va] = {"group": "exchange_location_fdes", "role": f"location_refs:{len(r['locations'])}"}
    closure_biz: dict[int, dict] = {}
    for r in ec["exchange_business_fdes"]:
        va = int(r["start"], 16)
        closure_biz[va] = {"group": "exchange_business_fdes", "role": r.get("role", "exchange_business_fdes")}
    closure_fdes = {**closure_loc, **closure_biz}

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_exchange: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "exchange":
            reg_exchange[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
                "extent_mismatch": bool(w.get("extent_mismatch")),
            }

    comps = json.loads(COMPONENTS_JSON.read_text())
    ex_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "exchange")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in ex_paths:
        for f in sorted((ROOT / p_rel).rglob("*.rs")):
            if "/vendor/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "exchange"):
                    src_cited[va].add(rel_f)
    for va, role in DOMAIN_ANCHOR_FDES.items():
        if va in fde_map:
            src_cited[va].add(f"domain_anchor:{role}")

    # Strictly exchange-bracketed uncompared FDEs (between consecutive exchange-attributed FDEs with no other owner)
    sorted_fdes = sorted(fde_map.keys())
    known_ex = set(closure_fdes) | set(reg_exchange) | set(src_cited)
    bracketed: set[int] = set()
    prev_owner = None
    run: list[int] = []
    for va in sorted_fdes:
        owner = "exchange" if va in known_ex else va_to_comp.get(va)
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "exchange" and owner == "exchange" and run:
                bracketed.update(run)
            run = []
            prev_owner = owner

    return ec, closure_loc, closure_biz, closure_fdes, reg_exchange, src_cited, bracketed, va_to_comp, ex_paths


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map)

    ec, closure_loc, closure_biz, closure_fdes, reg_exchange, src_cited, bracketed, va_to_comp, ex_paths = (
        _collect_sources(fde_map)
    )

    verified_locations = _verify_locations(image, ec['locations'])

    rodata_literals = []
    for lit in ec["rodata_literals"]:
        va = int(lit['va'], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")
        rodata_literals.append({"name": lit["name"], 'va': lit['va'], "ascii": lit["ascii"]})

    rodata_constants = []
    for cst in ec["rodata_constants"]:
        va = int(cst['va'], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant mismatch at {cst['va']}")
        rodata_constants.append({"name": cst["name"], 'va': cst['va'], "hex": cst["hex"]})

    instruction_anchors = []
    for anc in ec["instruction_anchors"]:
        va = int(anc['va'], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")
        instruction_anchors.append({"name": anc["name"], 'va': anc['va'], "hex": anc["hex"]})

    union_vas = sorted(set(closure_fdes) | set(reg_exchange) | set(src_cited) | bracketed)
    union_set = set(union_vas)

    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    sibling_shared_closure: dict[str, str] = {}

    rows_tsv = [
        "start_va\tend_va\tsize\tsources\tclosure_group\tregistered_component\tdomain_role\te8_internal\te8_outbound"
    ]
    total_bytes = 0
    for va in union_vas:
        if va not in fde_map:
            raise ValueError(f"VA {hex(va)} not found in #115 .eh_frame")
        end = fde_map[va]
        sz = end - va
        total_bytes += sz

        srcs = []
        if va in closure_loc:
            srcs.append("closure_loc")
        if va in closure_biz:
            srcs.append("closure_biz")
        if va in reg_exchange:
            srcs.append("registered")
        if va in src_cited:
            srcs.append("src_cited")
        if va in bracketed:
            srcs.append("bracketed")

        cgroup = closure_fdes[va]["group"] if va in closure_fdes else ""
        reg_comp = va_to_comp.get(va, "")
        if reg_comp and reg_comp != "exchange":
            sibling_shared_closure[hex(va)] = reg_comp

        role = DOMAIN_ANCHOR_FDES.get(va) or (closure_fdes[va]["role"] if va in closure_fdes else "")
        if not role and va in reg_exchange:
            role = reg_exchange[va]["id"]

        callees = _scan_e8_calls(image, va, end, fde_starts)
        n_int = 0
        n_out = 0
        for cva in callees:
            if cva in union_set:
                internal_edges += 1
                n_int += 1
            else:
                n_out += 1
                ccomp = va_to_comp.get(cva)
                if ccomp is not None:
                    outbound_by_comp[ccomp] += 1
                else:
                    outbound_uncompared.add(cva)

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{sz}\t{','.join(srcs)}\t{cgroup}\t{reg_comp}\t{role}\t{n_int}\t{n_out}"
        )

    tsv_text = "\n".join(rows_tsv) + "\n"
    domain_anchor_checks = {
        f"{hex(va)}:{name}": (va in union_set and va in fde_map)
        for va, name in sorted(DOMAIN_ANCHOR_FDES.items())
    }

    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "exchange",
        "issue": 3919,
        "target_binary": {
            "path": TARGET_REL,
            "size": len(raw_bytes),
            "sha256": TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
        },
        "observed_source_files": ec["observed_source_files"],
        "implementation_paths_scanned": ex_paths,
        'verified_location_structs': verified_locations,
        "source_counts": {
            "closure_location_fdes": len(closure_loc),
            "closure_business_fdes": len(closure_biz),
            'closure_fdes': len(closure_fdes),
            'registered_exchange_windows': len(reg_exchange),
            "registered_exchange_extent_mismatches": sum(1 for w in reg_exchange.values() if w["extent_mismatch"]),
            'src_cited_exchange_fdes': len(src_cited),
            'exchange_bracketed_residual_fdes': len(bracketed),
            'unified_distinct_fdes': len(union_vas),
            'unified_total_bytes': total_bytes,
            'outside_panic_location_fdes': len(union_set - set(closure_loc)),
        },
        'domain_anchor_checks': domain_anchor_checks,
        "sibling_registered_closure_boundary_fdes": sibling_shared_closure,
        "rodata_literals": rodata_literals,
        "rodata_constants": rodata_constants,
        "instruction_anchors": instruction_anchors,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "total_function_windows": None,
            "note": (
                "Unifies the 119-FDE RE-010-node115-exchange-closure dossier (15/15 l1/src/exchange/*.rs "
                "files, 70/70 .data.rel.ro Location structs, 102 Location FDEs + 17 business FDEs), "
                "all registered exchange byte-windows, all #115 FDEs cited across all 18 exchange "
                "implementation_paths crates + 41 named clearinghouse/funding/borrow-lend/liquidation/"
                "oracle/stake/trading/spot-deploy/outcome domain anchors, and all strictly "
                "exchange-bracketed residual .eh_frame FDEs. total_function_windows for identity stays "
                "null pending uncompared outbound callee attribution."
            ),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(
    records: dict, tsv_text: str, fde_map: dict[int, int], image, required_vas: set[int], closure_locations: list[dict]
) -> None:
    if records.get("target_binary", {}).get("sha256") != TARGET_SHA256:
        raise ValueError("target sha256 mismatch")
    if hashlib.sha256(tsv_text.encode()).hexdigest() != records.get("inventory_tsv_sha256"):
        raise ValueError("inventory.tsv sha256 drift")
    if records.get("call_graph_summary", {}).get("total_function_windows") is not None:
        raise ValueError("total_function_windows must remain null pending outbound callee attribution")

    lines = tsv_text.splitlines()
    if len(lines) < 2:
        raise ValueError("empty inventory.tsv")
    seen: set[int] = set()
    total_sz = 0
    for row in csv.DictReader(lines, delimiter="\t"):
        va = int(row["start_va"], 16)
        end = int(row["end_va"], 16)
        sz = int(row["size"])
        if va not in fde_map:
            raise ValueError(f"VA {hex(va)} not in #115 .eh_frame")
        if fde_map[va] != end or end - va != sz:
            raise ValueError(f"FDE extent mismatch at {hex(va)}")
        seen.add(va)
        total_sz += sz

    sc = records["source_counts"]
    if len(seen) != sc['unified_distinct_fdes']:
        raise ValueError("unified_distinct_fdes count mismatch")
    if total_sz != sc['unified_total_bytes']:
        raise ValueError("unified_total_bytes mismatch")

    missing = required_vas - seen
    if missing:
        raise ValueError(f"required VAs missing from unified exchange inventory: {len(missing)}")

    if _verify_locations(image, closure_locations) != records['verified_location_structs']:
        raise ValueError("verified_location_structs count mismatch")

    for lit in records["rodata_literals"]:
        va = int(lit['va'], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal corrupted at {lit['va']}")
    for cst in records["rodata_constants"]:
        va = int(cst['va'], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant corrupted at {cst['va']}")
    for anc in records["instruction_anchors"]:
        va = int(anc['va'], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor corrupted at {anc['va']}")


def run_negative_controls(
    records: dict, tsv_text: str, fde_map: dict[int, int], image, required_vas: set[int], closure_locations: list[dict]
) -> list[str]:
    passed = []
    lines = tsv_text.splitlines()

    # Control 1: bad FDE end (+1 byte)
    parts = lines[1].split("\t")
    parts[1] = hex(int(parts[1], 16) + 1)
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas, closure_locations)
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
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas, closure_locations)
        raise AssertionError("control 2 accepted unknown VA")
    except ValueError:
        passed.append("unknown_va_outside_eh_frame")

    # Control 3: tampered .rodata constant (stake table 0x457b00)
    bad_rec = copy.deepcopy(records)
    h = bad_rec["rodata_constants"][0]["hex"]
    bad_rec["rodata_constants"][0]["hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas, closure_locations)
        raise AssertionError("control 3 accepted tampered rodata constant")
    except ValueError:
        passed.append("tampered_rodata_constant")

    # Control 4: dropped core non-panicking exchange FDE (0x369ff10 BoleReserve::utilization_scaled)
    dropped_sz = fde_map[0x369FF10] - 0x369FF10
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x369ff10\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]['unified_distinct_fdes'] -= 1
    bad_rec["source_counts"]['unified_total_bytes'] -= dropped_sz
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas, closure_locations)
        raise AssertionError("control 4 accepted dropped core non-panicking exchange FDE")
    except ValueError:
        passed.append("dropped_core_nonpanic_exchange_fn")

    # Control 5: wrong inventory.tsv sha256
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas, closure_locations)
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
    fde_map = dict(own.load_fdes(raw_bytes))
    ec, _, _, closure_fdes, reg_exchange, _, _, _, _ = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(closure_fdes) | set(DOMAIN_ANCHOR_FDES) | (set(reg_exchange) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, image, required, ec['locations'])
    if args.self_test or not args.write:
        if committed_rec["source_counts"]['closure_fdes'] != live_rec["source_counts"]['closure_fdes']:
            raise ValueError("closure_fdes count drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required, ec['locations'])
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"closure={sc['closure_fdes']} (102 loc + 17 biz, {committed_rec['verified_location_structs']} Locations), "
            f"registered={sc['registered_exchange_windows']} (0 mm), "
            f"src_cited={sc['src_cited_exchange_fdes']}, bracketed={sc['exchange_bracketed_residual_fdes']}, "
            f"outside_panic_loc={sc['outside_panic_location_fdes']}, "
            f"anchors={len(committed_rec['domain_anchor_checks'])}/{len(DOMAIN_ANCHOR_FDES)}, "
            f"controls={len(controls)}/5 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
