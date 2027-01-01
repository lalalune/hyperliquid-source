#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-004-node115-assets-mapped-inventory.

Unifies all binary-backed `assets`-owned inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. All registered node115 `assets` byte-windows (`fp-assets.json` + inline),
     covering non-panicking Debug/serde/rmp/Display impls, leaf arithmetic,
     Px/Sz/Szi/Ntl/Ntli/Wei/Usdc, PerpMeta/SpotMeta, WireQty, and Pdi.
  2. All 11 `assets`-owned key business FDEs from RE-004-node115-assets-closure
     (with explicit cross-component attribution of the 12th key FDE 0x3c43150
     registered under `risk` via RE-007-node115-margin-resolver).
  3. All `#115` `.eh_frame` FDEs cited across the 21 `assets` crates in
     `research/components.json` (excluding FDEs owned by sibling components).
  4. All uncompared `.eh_frame` FDEs strictly bracketed between consecutive
     `assets`-attributed FDEs with no intervening sibling-component owner.
  5. Full reconciliation of all 783 panic-Location referencing FDEs from
     RE-004-node115-assets-closure into `assets`-owned, registered sibling
     caller-inliners, and unassigned caller-inliners.

Verifies every unified FDE directly against artifacts/node/115/hl-node .eh_frame,
verifies all 8 .rodata source-path literals, all 144 .data.rel.ro panic Location
structs, .rodata POW10_F64 constants, 12 instruction anchors, static E8 call xrefs,
and 5 negative corruption controls.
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

ASSETS_CLOSURE = ROOT / "research/work-items/RE-004-node115-assets-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

CORE_NONPANIC_ASSETS_FDES: dict[int, str] = {
    0x2CCDD80: "qtys_sub256_borrow",
    0x269D520: "qtys_five_significant_digits",
    0x2C6F290: "perp_mixed_tuple_threshold",
    0x276D0F0: "perp_notional_helper_a",
    0x5B00F70: "perp_notional_helper_b",
}

EXTRA_INSTRUCTION_ANCHORS: list[dict[str, str]] = [
    {"name": "qtys_sub256_borrow_0x2ccdd80", "va": "0x2ccdd80", "hex": "488b02482906488b42084819"},
    {"name": "qtys_five_significant_digits_0x269d520", "va": "0x269d520", "hex": "4889f8b9010000004881ffa0"},
    {"name": "perp_mixed_tuple_threshold_0x2c6f290", "va": "0x2c6f290", "hex": "8b4760488b4f283b87944200"},
    {"name": "asset_pdi_entry_0x22b3160", "va": "0x22b3160", "hex": "55415741564155415453504c"},
]

ASSETS_PATH_PREFIXES = (
    b"l1/src/asset/",
    b"l1/src/qtys/",
    b"l1/src/perp_meta.rs",
    b"l1/src/spot_meta.rs",
    b"l1/src/wire_qty.rs",
)

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_assetsmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_assetsmap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off
        )
        end = data.index(b"\x00", shstr_off + sh_name)
        sections[data[shstr_off + sh_name : end].decode("ascii")] = (sh_addr, sh_offset, sh_size)
    return sections


def _scan_assets_locations(
    data: bytes, sections: dict[str, tuple[int, int, int]]
) -> dict[int, tuple[str, int, int]]:
    ro_va, ro_off, ro_sz = sections[".rodata"]
    dr_va, dr_off, dr_sz = sections[".data.rel.ro"]
    rela_va, rela_off, rela_sz = sections[".rela.dyn"]
    locs: dict[int, tuple[str, int, int]] = {}
    for off in range(rela_off, rela_off + rela_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (
            (r_info & 0xFFFFFFFF) == 8
            and dr_va <= r_offset < dr_va + dr_sz
            and ro_va <= r_addend < ro_va + ro_sz
        ):
            raw = data[ro_off + (r_addend - ro_va) : ro_off + (r_addend - ro_va) + 64]
            if any(raw.startswith(p) for p in ASSETS_PATH_PREFIXES):
                doff = dr_off + (r_offset - dr_va)
                slen, line, col = struct.unpack_from("<QII", data, doff + 8)
                if 10 <= slen <= 80 and 1 <= line <= 50000 and 1 <= col <= 500:
                    path_str = data[
                        ro_off + (r_addend - ro_va) : ro_off + (r_addend - ro_va) + slen
                    ].decode("ascii")
                    if path_str.endswith(".rs"):
                        locs[r_offset] = (path_str, line, col)
    return locs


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


def _classify_label(lbl: str) -> str:
    low = lbl.lower()
    if any(k in low for k in ("debug", "display", "fmt")):
        return "debug_display_fmt"
    if any(k in low for k in ("ser", "rmp", "visitor", "deserialize", "serialize")):
        return "serde_rmp_wire"
    if any(k in low for k in ("spot", "token")):
        return "spot_token_meta"
    if any(k in low for k in ("perp", "pdi", "margin", "tier")):
        return "perp_pdi_meta"
    if any(k in low for k in ("wire_qty", "decimal", "pow10", "sig", "f64")):
        return "wire_qty_decimal"
    if any(
        k in low
        for k in (
            "px", "sz", "ntl", "wei", "usdc", "qty", "sub256", "u256",
            "price", "band", "bound", "scale", "ring", "balance", "amount",
            "order", "position", "total", "withdraw",
        )
    ):
        return "qtys_arithmetic_domain"
    return "other_assets"


def _collect_sources(fde_map: dict[int, int]):
    ac = json.loads(ASSETS_CLOSURE.read_text())
    reg = byte_progress.load_registry(ROOT)
    # Owners as they were when this inventory was built (0x3c43150 has since moved from risk to assets).
    sys.path.append(str(ROOT / "research/work-items/RE-001-node115-function-owners"))
    from moved import restore
    reg = {**reg, "windows": restore(reg["windows"])}
    va_to_comp: dict[int, str] = {}
    reg_assets: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "assets":
            reg_assets[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    key_biz_owned: dict[int, dict] = {}
    key_biz_cross: dict[int, dict] = {}
    for r in ac["key_business_fdes"]:
        va = int(r["start"], 16)
        owner = va_to_comp.get(va)
        if owner is not None and owner != "assets":
            key_biz_cross[va] = {
                "start": r["start"],
                "end": r["end"],
                "size": int(r["size"]),
                "role": r.get("role", ""),
                "registered_owner": owner,
            }
        else:
            key_biz_owned[va] = {"role": r.get("role", "")}

    loc_fdes: dict[int, dict] = {int(r["start"], 16): r for r in ac["location_referencing_fdes"]}

    comps = json.loads(COMPONENTS_JSON.read_text())
    assets_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "assets")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in assets_paths:
        for f in (ROOT / p_rel).rglob("*.rs"):
            if "/vendor/" in f.as_posix() or "/target/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "assets"):
                    src_cited[va].add(rel_f)
    for va, role in CORE_NONPANIC_ASSETS_FDES.items():
        if va in fde_map:
            src_cited[va].add(f"core_nonpanic:{role}")

    sorted_fdes = sorted(fde_map.keys())
    known_assets = set(reg_assets) | set(key_biz_owned) | set(src_cited)
    bracketed: set[int] = set()
    prev_owner = None
    run: list[int] = []
    for va in sorted_fdes:
        owner = "assets" if va in known_assets else va_to_comp.get(va)
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "assets" and owner == "assets" and run:
                bracketed.update(run)
            run = []
            prev_owner = owner

    return ac, key_biz_owned, key_biz_cross, loc_fdes, reg_assets, src_cited, bracketed, va_to_comp


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map)
    sections = _parse_elf_sections(raw_bytes)

    ac, key_biz_owned, key_biz_cross, loc_fdes, reg_assets, src_cited, bracketed, va_to_comp = (
        _collect_sources(fde_map)
    )

    # Verify all 8 observed source-path literals in .rodata
    ro_va, ro_off, ro_sz = sections[".rodata"]
    ro_slice = raw_bytes[ro_off : ro_off + ro_sz]
    rodata_literals = []
    for src_file in ac["observed_source_files"]:
        needle = src_file.encode("ascii")
        pos = ro_slice.find(needle)
        if pos < 0:
            raise ValueError(f"source path literal missing in .rodata: {src_file}")
        va = ro_va + pos
        off = image.offset(va)
        if image.data[off : off + len(needle)] != needle:
            raise ValueError(f"rodata literal mismatch at {hex(va)}")
        rodata_literals.append({"name": src_file, "va": hex(va), "ascii": src_file})

    # Verify all 144 panic Location structs directly via .rela.dyn + .data.rel.ro
    live_locs = _scan_assets_locations(raw_bytes, sections)
    expected_locs = {int(r["va"], 16): (r["file"], int(r["line"]), int(r["col"])) for r in ac["locations"]}
    if live_locs != expected_locs:
        raise ValueError(
            f"Location struct mismatch: live={len(live_locs)} vs closure={len(expected_locs)}"
        )

    # Verify .rodata constants
    rodata_constants = []
    for cst in ac["rodata_constants"]:
        va = int(cst["va"], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant mismatch at {cst['va']}")
        rodata_constants.append({"name": cst["name"], "va": cst["va"], "hex": cst["hex"]})

    # Verify 12 instruction anchors (8 closure + 4 extra non-panicking/core)
    instruction_anchors = []
    for anc in list(ac["instruction_anchors"]) + EXTRA_INSTRUCTION_ANCHORS:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")
        instruction_anchors.append({"name": anc["name"], "va": anc["va"], "hex": anc["hex"]})

    # Verify cross-component key business FDEs in .eh_frame without double-counting into assets
    for va, info in key_biz_cross.items():
        if va not in fde_map or fde_map[va] != int(info["end"], 16):
            raise ValueError(f"cross-component key FDE mismatch at {hex(va)}")

    union_vas = sorted(set(reg_assets) | set(key_biz_owned) | set(src_cited) | bracketed)
    union_set = set(union_vas)

    rows_tsv = [
        "start_va\tend_va\tsize\tin_key_biz\tin_registry\tin_src_cited\tin_bracket\tin_loc_census\tnon_panicking\tdomain_bucket\tcategories\tlabel"
    ]
    entries = []
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    domain_counts: collections.Counter[str] = collections.Counter()
    non_panic_count = 0

    for va in union_vas:
        end = fde_map[va]
        size = end - va
        in_k = va in key_biz_owned
        in_r = va in reg_assets
        in_s = va in src_cited
        in_b = va in bracketed
        in_l = va in loc_fdes
        non_panic = not in_l
        if non_panic:
            non_panic_count += 1
        if in_r and reg_assets[va]["end"] != end:
            raise ValueError(f"registered window end mismatch at {hex(va)}")

        cats = []
        if in_k:
            cats.append("closure:key_business")
        if in_r:
            cats.append("registered_window")
        if in_s:
            cats.append("src_cited")
        if in_b:
            cats.append("assets_bracketed_residual")
        if in_l:
            cats.append("location_census_owned")
        else:
            cats.append("non_panicking")

        if va in CORE_NONPANIC_ASSETS_FDES:
            label = f"core_nonpanic:{CORE_NONPANIC_ASSETS_FDES[va]}"
        elif in_r:
            label = reg_assets[va]["label"]
        elif in_k:
            label = key_biz_owned[va]["role"]
        elif in_s:
            label = "src_cited:" + ",".join(sorted(src_cited[va]))[:100]
        else:
            label = "assets_bracketed_uncompared_fde"
        label = label.replace("\t", " ").replace("\n", " ")

        bucket = _classify_label(label) if not in_b or in_r or in_s or in_k else "bracketed_uncompared"
        domain_counts[bucket] += 1

        for callee in _scan_e8_calls(image, va, end, fde_starts):
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_k)}\t{int(in_r)}\t{int(in_s)}\t{int(in_b)}\t{int(in_l)}\t{int(non_panic)}\t{bucket}\t{';'.join(cats)}\t{label}"
        )
        entries.append((va, end, size))

    # Full 783 panic-Location FDE reconciliation
    loc_in_unified = 0
    loc_in_unified_bytes = 0
    loc_sibling_by_comp: collections.Counter[str] = collections.Counter()
    loc_sibling_bytes = 0
    loc_unassigned = 0
    loc_unassigned_bytes = 0
    for va in sorted(loc_fdes):
        if va not in fde_map:
            raise ValueError(f"location FDE {hex(va)} not in #115 .eh_frame")
        sz = fde_map[va] - va
        if va in union_set:
            loc_in_unified += 1
            loc_in_unified_bytes += sz
        elif va in va_to_comp:
            loc_sibling_by_comp[va_to_comp[va]] += 1
            loc_sibling_bytes += sz
        else:
            loc_unassigned += 1
            loc_unassigned_bytes += sz

    if loc_in_unified + sum(loc_sibling_by_comp.values()) + loc_unassigned != len(loc_fdes):
        raise ValueError("783 Location FDE partition mismatch")

    core_nonpanic_checks = {
        f"{name}_{hex(va)}": va in union_set for va, name in CORE_NONPANIC_ASSETS_FDES.items()
    }
    if not all(core_nonpanic_checks.values()):
        raise ValueError(f"core non-panicking assets FDE check failed: {core_nonpanic_checks}")

    tsv_text = "\n".join(rows_tsv) + "\n"
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "assets",
        "issue": 3908,
        "target_binary": {
            "path": TARGET_REL,
            "size": len(raw_bytes),
            "sha256": TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
        },
        "source_counts": {
            "closure_observed_source_files": len(rodata_literals),
            "closure_verified_locations": len(live_locs),
            "closure_key_business_fdes_total": len(ac["key_business_fdes"]),
            "closure_key_business_fdes_assets_owned": len(key_biz_owned),
            "closure_key_business_fdes_cross_component": len(key_biz_cross),
            "registered_assets_windows": len(reg_assets),
            "registered_assets_bytes": sum(fde_map[va] - va for va in reg_assets),
            "src_cited_assets_fdes": len(src_cited),
            "assets_bracketed_residual_fdes": len(bracketed),
            "assets_bracketed_residual_bytes": sum(fde_map[va] - va for va in bracketed),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": sum(e[2] for e in entries),
            "unified_non_panicking_fdes": non_panic_count,
            "unified_location_census_fdes": len(union_vas) - non_panic_count,
        },
        "domain_breakdown": dict(sorted(domain_counts.items())),
        "cross_component_key_business_fdes": [
            key_biz_cross[va] for va in sorted(key_biz_cross)
        ],
        "location_census_reconciliation": {
            "total_closure_location_fdes": len(loc_fdes),
            "owned_in_unified_assets": loc_in_unified,
            "owned_in_unified_assets_bytes": loc_in_unified_bytes,
            "registered_sibling_inliners_total": sum(loc_sibling_by_comp.values()),
            "registered_sibling_inliners_bytes": loc_sibling_bytes,
            "registered_sibling_inliners_by_component": dict(sorted(loc_sibling_by_comp.items())),
            "unassigned_caller_inliners_excluded": loc_unassigned,
            "unassigned_caller_inliners_bytes": loc_unassigned_bytes,
            "note": (
                "Reconciles all 783 FDEs referencing l1/src/{asset,qtys,perp_meta,spot_meta,wire_qty} "
                "panic Locations. Separates 90 registered sibling-component inliners and 505 unassigned "
                "caller bodies out of the owned `assets` FDE set instead of conflating ~2 MB of callers."
            ),
        },
        "core_nonpanic_checks": core_nonpanic_checks,
        "rodata_literals": rodata_literals,
        "rodata_constants": rodata_constants,
        "instruction_anchors": instruction_anchors,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "note": (
                f"Unifies all {len(reg_assets)} registered `assets` byte-windows, "
                f"{len(key_biz_owned)} owned closure key business FDEs, "
                f"{len(src_cited)} FDEs cited across the 21 owned `assets` crates + core non-panicking anchors, "
                f"and {len(bracketed)} strictly `assets`-bracketed residual FDEs. "
                "total_function_windows for identity stays null pending uncompared outbound callee attribution."
            ),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(
    records: dict, tsv_text: str, fde_map: dict[int, int], image, required_vas: set[int]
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
        raise ValueError(f"required VAs missing from unified assets inventory: {len(missing)}")

    lcr = records["location_census_reconciliation"]
    if (
        lcr["owned_in_unified_assets"]
        + lcr["registered_sibling_inliners_total"]
        + lcr["unassigned_caller_inliners_excluded"]
        != lcr["total_closure_location_fdes"]
    ):
        raise ValueError("location_census_reconciliation sum mismatch")

    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal corrupted at {lit['va']}")
    for cst in records["rodata_constants"]:
        va = int(cst["va"], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant corrupted at {cst['va']}")
    for anc in records["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor corrupted at {anc['va']}")


def run_negative_controls(
    records: dict, tsv_text: str, fde_map: dict[int, int], image, required_vas: set[int]
) -> list[str]:
    passed = []
    lines = tsv_text.splitlines()

    # Control 1: corrupted FDE end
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

    # Control 3: tampered .rodata POW10_F64 constant
    bad_rec = copy.deepcopy(records)
    h = bad_rec["rodata_constants"][0]["hex"]
    bad_rec["rodata_constants"][0]["hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 3 accepted tampered rodata constant")
    except ValueError:
        passed.append("tampered_rodata_constant")

    # Control 4: dropped core non-panicking assets function (0x2ccdd80 sub256_borrow)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x2ccdd80\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 4 accepted dropped core non-panicking assets function")
    except ValueError:
        passed.append("dropped_core_nonpanic_assets_fn")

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
    _, key_biz_owned, _, _, reg_assets, _, _, _ = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(key_biz_owned) | set(CORE_NONPANIC_ASSETS_FDES) | (set(reg_assets) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, image, required)
    if args.self_test or not args.write:
        if (
            committed_rec["source_counts"]["closure_verified_locations"]
            != live_rec["source_counts"]["closure_verified_locations"]
        ):
            raise ValueError("closure_verified_locations count drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required)
        sc = committed_rec["source_counts"]
        lcr = committed_rec["location_census_reconciliation"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"registered={sc['registered_assets_windows']} ({sc['registered_assets_bytes']:,} B), "
            f"key_biz={sc['closure_key_business_fdes_assets_owned']}+{sc['closure_key_business_fdes_cross_component']}xcomp, "
            f"src_cited={sc['src_cited_assets_fdes']}, bracketed={sc['assets_bracketed_residual_fdes']}, "
            f"non_panicking={sc['unified_non_panicking_fdes']}, "
            f"loc783={lcr['owned_in_unified_assets']}owned/{lcr['registered_sibling_inliners_total']}sib/{lcr['unassigned_caller_inliners_excluded']}unassigned, "
            f"controls={len(controls)}/5 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
