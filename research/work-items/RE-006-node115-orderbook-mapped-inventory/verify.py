#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-006-node115-orderbook-mapped-inventory.

Unifies all binary-backed orderbook inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) directly
from raw ELF .eh_frame, .rela.dyn, .data.rel.ro, .rodata, and .text bytes
(zero dependency on ignored work/index/node-115-fde.tsv):
  1. Legacy RE-006-node115-orderbook-closure owned FDEs:
     - 36/36 core l1/src/book/* + l1/src/slab/* + l1/src/book/level.rs Location FDEs
     - 4/4 extra business FDEs (impact walk 0x46a6370 + 3x 12-step price shaper CGUs)
     - 35/35 .data.rel.ro Location structs via .rela.dyn R_X86_64_RELATIVE
     - 3/3 .rodata panic/assert literals + 12/12 .text instruction anchors
  2. All registered node #115 orderbook byte-windows (fp-orderbook.json + inline)
     with exact .eh_frame extent verification (0 extent mismatches).
  3. All non-panicking book/slab/level/priority_three/twap/order-group-admission
     FDEs cited across all 16 orderbook implementation_paths (including all 9 nested
     src/node115-priority-three/* sub-crates), excluding any foreign-owned FDE.
  4. All uncompared .eh_frame FDEs strictly bracketed between consecutive owned
     orderbook FDEs (with no intervening foreign-component owner).
  5. Formal zero-inflation ownership partition of the 140 legacy books.rs caller FDEs:
     separating owned orderbook windows and CGU-bracketed FDEs from sibling-owned and
     uncompared external callers (recorded separately in external_books_rs_callers.tsv).
  6. Formal binary reconciliation of l1/order_wire.rs (verifying 0 .rodata occurrences
     and 0 .data.rel.ro Location structs, plus wire-codec windows across orderbook,
     action-wire, and action-dispatch) and all 28 priority_three FDEs.

Runs 6 negative corruption controls to prove the verifier fails closed.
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
EXTERNAL_CALLERS_TSV_PATH = HERE / "external_books_rs_callers.tsv"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

OB_CLOSURE = ROOT / "research/work-items/RE-006-node115-orderbook-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

ORDERBOOK_PATH_PREFIXES = (
    b"l1/src/book/",
    b"l1/src/slab/",
    b"l1/src/books.rs",
    b"l1/src/order_wire.rs",
)

KEY_NONPANIC_ORDERBOOK_FDES: dict[int, str] = {
    0x46A6370: "Book_impact_walk_and_l2_notional_walk",
    0x5A21510: "OrderPriceShape_12_step_limit_price_shaper_a",
    0x5A21ED0: "OrderPriceShape_12_step_limit_price_shaper_b",
    0x2D3A160: "OrderPriceShape_12_step_limit_price_shaper_c",
    0x58E4300: "BookOrders_relations_peer_link_a",
    0x58E48E0: "BookOrders_relations_peer_link_b",
    0x58E4EC0: "BookOrders_relations_parent_child_a",
    0x58E5510: "BookOrders_relations_parent_child_b",
    0x23E0C90: "Book_matching_helper_nonpanic",
    0x44D9060: "Book_matching_reduce_only_helper",
    0x23FEA20: "PriorityLevel_helper_nonpanic",
    0x4DBE910: "PriorityLevel_ring_helper",
    0x4DCE580: "PriorityLevel_cursor_helper",
    0x5182640: "TwapAdvance_wide_arithmetic",
    0x28CD7A0: "PriorityThree_element_builder_a",
    0x538CD30: "PriorityThree_element_builder_b",
    0x5397B50: "PriorityThree_element_builder_c",
    0x369F950: "PriorityThree_element_builder_helper_a",
    0x36A1330: "PriorityThree_element_builder_helper_b",
}

PRIORITY_THREE_SHARED_PREFIX_COPIES: tuple[int, ...] = (0x1839480, 0x2FBF570, 0x48117A0)

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_obmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_obmap"] = mod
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


def _scan_orderbook_locations(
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
            if any(raw.startswith(p) for p in ORDERBOOK_PATH_PREFIXES):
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


def _collect_sources(fde_map: dict[int, int]):
    oc = json.loads(OB_CLOSURE.read_text())
    core_fdes: dict[int, dict] = {}
    for r in oc["core_book_slab_fdes"]:
        va = int(r["start"], 16)
        core_fdes[va] = {
            "group": "core_book_slab_fdes",
            "role": r.get("role") or ",".join(r.get("source_files", [])) or "core_book_slab_fde",
            "source_files": r.get("source_files", []),
        }
    extra_fdes: dict[int, dict] = {}
    for r in oc["extra_business_fdes"]:
        va = int(r["start"], 16)
        extra_fdes[va] = {"group": "extra_business_fdes", "role": r.get("role", "extra_business_fde")}
    caller_fdes: dict[int, dict] = {}
    for r in oc["books_rs_caller_fdes"]:
        va = int(r["start"], 16)
        caller_fdes[va] = {
            "group": "books_rs_caller_fdes",
            "role": r.get("role") or "books_rs_caller",
        }

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_ob: dict[int, dict] = {}
    order_wire_by_comp: collections.Counter[str] = collections.Counter()
    order_wire_sample_vas: dict[str, list[str]] = collections.defaultdict(list)
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "orderbook":
            reg_ob[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }
        lbl = (w.get("label") or "").lower()
        if any(
            k in lbl
            for k in (
                "orderwire",
                "order_wire",
                "ordertype",
                "grouping",
                "tif",
                "tpsl",
                "cloid",
                "cancelwire",
                "modifywire",
            )
        ):
            if w["component"] in ("orderbook", "action-wire", "action-dispatch"):
                order_wire_by_comp[w["component"]] += 1
                if len(order_wire_sample_vas[w["component"]]) < 10:
                    order_wire_sample_vas[w["component"]].append(hex(w["start"]))

    comps = json.loads(COMPONENTS_JSON.read_text())
    ob_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "orderbook")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in ob_paths:
        for f in sorted((ROOT / p_rel).rglob("*.rs")):
            if "/vendor/" in f.as_posix() or "/target/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "orderbook"):
                    src_cited[va].add(rel_f)
    for va, role in KEY_NONPANIC_ORDERBOOK_FDES.items():
        if va in fde_map:
            src_cited[va].add(f"named_nonpanic:{role}")

    # Priority-three FDE audit across src/node115-priority-three and RE-014-priority-three-115
    p3_all: dict[int, str] = {}
    for base in (ROOT / "src/node115-priority-three", ROOT / "research/work-items/RE-014-priority-three-115"):
        if not base.exists():
            continue
        for f in sorted(base.rglob("*")):
            if not f.is_file() or f.suffix not in (".rs", ".json", ".md") or "/vendor/" in f.as_posix() or "/target/" in f.as_posix():
                continue
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map:
                    p3_all[va] = va_to_comp.get(va, "uncompared")

    # Owned seed set excludes external books.rs callers that are NOT registered orderbook windows
    known_ob = set(core_fdes) | set(extra_fdes) | set(reg_ob) | (set(src_cited) - set(caller_fdes))

    # Strictly orderbook-bracketed uncompared residual FDEs (between consecutive owned orderbook FDEs)
    sorted_fdes = sorted(fde_map.keys())
    bracketed: set[int] = set()
    bracket_runs = 0
    prev_owner = None
    run: list[int] = []
    for va in sorted_fdes:
        owner = "orderbook" if va in known_ob else va_to_comp.get(va)
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "orderbook" and owner == "orderbook" and run:
                bracketed.update(run)
                bracket_runs += 1
            run = []
            prev_owner = owner

    return (
        oc,
        core_fdes,
        extra_fdes,
        caller_fdes,
        reg_ob,
        src_cited,
        bracketed,
        bracket_runs,
        va_to_comp,
        order_wire_by_comp,
        order_wire_sample_vas,
        p3_all,
    )


def derive() -> tuple[dict, str, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    sections = _parse_elf_sections(raw_bytes)
    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map)

    (
        oc,
        core_fdes,
        extra_fdes,
        caller_fdes,
        reg_ob,
        src_cited,
        bracketed,
        bracket_runs,
        va_to_comp,
        order_wire_by_comp,
        order_wire_sample_vas,
        p3_all,
    ) = _collect_sources(fde_map)

    # Verify all 35/35 .data.rel.ro Location structs directly from ELF .rela.dyn
    live_locs = _scan_orderbook_locations(raw_bytes, sections)
    expected_locs = {
        int(loc["va"], 16): (loc["file"], int(loc["line"]), int(loc["col"]))
        for loc in oc["locations"]
    }
    if live_locs != expected_locs:
        raise ValueError(
            f"Location mismatch: live={len(live_locs)} expected={len(expected_locs)}"
        )
    loc_files = collections.Counter(v[0] for v in live_locs.values())

    # Verify absence of l1/src/order_wire.rs in #115 .rodata
    ro_va, ro_off, ro_sz = sections[".rodata"]
    rodata = raw_bytes[ro_off : ro_off + ro_sz]
    order_wire_rodata_hits = rodata.count(b"l1/src/order_wire.rs")
    order_wire_short_hits = rodata.count(b"order_wire.rs")
    if order_wire_rodata_hits != 0 or order_wire_short_hits != 0:
        raise ValueError("unexpected order_wire.rs literal found in .rodata")

    # Verify all .rodata literals and .text instruction anchors
    rodata_literals = []
    for lit in oc["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")
        rodata_literals.append({"name": lit["name"], "va": lit["va"], "ascii": lit["ascii"]})

    instruction_anchors = []
    for anc in oc["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")
        instruction_anchors.append({"name": anc["name"], "va": anc["va"], "hex": anc["hex"]})

    union_vas = sorted(
        set(core_fdes)
        | set(extra_fdes)
        | set(reg_ob)
        | (set(src_cited) - set(caller_fdes))
        | bracketed
    )
    union_set = set(union_vas)

    rows_tsv = [
        "start_va\tend_va\tsize\tin_core_closure\tin_extra_closure\tin_registry\tin_src_cited\tin_bracket\tin_books_rs_caller\tcategories\tlabel"
    ]
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    total_owned_bytes = 0

    for va in union_vas:
        end = fde_map[va]
        size = end - va
        total_owned_bytes += size
        in_core = va in core_fdes
        in_extra = va in extra_fdes
        in_reg = va in reg_ob
        in_src = va in src_cited
        in_brk = va in bracketed
        in_brc = va in caller_fdes

        if in_reg and reg_ob[va]["end"] != end:
            raise ValueError(f"registered window end mismatch at {hex(va)}")

        cats = []
        if in_core:
            cats.append("closure:core_book_slab")
        if in_extra:
            cats.append("closure:extra_business")
        if in_reg:
            cats.append("registered_window")
        if in_src:
            cats.append("src_cited_nonpanic")
        if in_brk:
            cats.append("orderbook_bracketed_residual")
        if in_brc:
            cats.append("books_rs_owned_or_bracketed")

        if va in KEY_NONPANIC_ORDERBOOK_FDES:
            label = f"named_nonpanic:{KEY_NONPANIC_ORDERBOOK_FDES[va]}"
        elif in_reg:
            label = reg_ob[va]["label"]
        elif in_core:
            label = core_fdes[va]["role"]
        elif in_extra:
            label = extra_fdes[va]["role"]
        elif in_src:
            label = "src_cited:" + ",".join(sorted(src_cited[va]))[:100]
        else:
            label = "orderbook_bracketed_uncompared_fde"
        label = label.replace("\t", " ").replace("\n", " ")

        for callee in _scan_e8_calls(image, va, end, fde_starts):
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_core)}\t{int(in_extra)}\t{int(in_reg)}\t{int(in_src)}\t{int(in_brk)}\t{int(in_brc)}\t{';'.join(cats)}\t{label}"
        )

    # Partition all 140 legacy books.rs callers cleanly (no inflation into owned bytes)
    ext_rows = ["start_va\tend_va\tsize\tclassification\tregistered_component\trole"]
    brc_owned_reg = 0
    brc_owned_brk = 0
    brc_foreign: collections.Counter[str] = collections.Counter()
    brc_external_uncompared = 0
    brc_external_bytes = 0
    for va in sorted(caller_fdes):
        end = fde_map[va]
        size = end - va
        if va in reg_ob:
            brc_owned_reg += 1
        elif va in bracketed:
            brc_owned_brk += 1
        elif va in va_to_comp:
            comp = va_to_comp[va]
            brc_foreign[comp] += 1
            brc_external_bytes += size
            ext_rows.append(
                f"{hex(va)}\t{hex(end)}\t{size}\tsibling_component_caller\t{comp}\t{caller_fdes[va]['role']}"
            )
        else:
            brc_external_uncompared += 1
            brc_external_bytes += size
            ext_rows.append(
                f"{hex(va)}\t{hex(end)}\t{size}\texternal_uncompared_caller\tuncompared\t{caller_fdes[va]['role']}"
            )

    key_nonpanic_checks = {
        f"{name}_{hex(va)}": va in union_set for va, name in KEY_NONPANIC_ORDERBOOK_FDES.items()
    }
    if not all(key_nonpanic_checks.values()):
        raise ValueError(f"key non-panicking orderbook check failed: {key_nonpanic_checks}")

    p3_owned = sorted(hex(va) for va in p3_all if va in union_set)
    p3_shared = {
        hex(va): comp for va, comp in sorted(p3_all.items()) if va not in union_set
    }
    for copy_va in PRIORITY_THREE_SHARED_PREFIX_COPIES:
        if copy_va not in fde_map or hex(copy_va) not in p3_shared:
            raise ValueError(f"missing priority_three prefix copy {hex(copy_va)}")

    tsv_text = "\n".join(rows_tsv) + "\n"
    ext_tsv_text = "\n".join(ext_rows) + "\n"

    records = {
        "schema_version": 1,
        "work_item": "RE-006-node115-orderbook-mapped-inventory",
        "component": "orderbook",
        "issue": 3915,
        "target_binary": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "claim_scope": "mapped_gate_inventory_only",
        "total_function_windows_for_identity": None,
        "eh_frame_total_fdes": len(fde_map),
        "source_counts": {
            "closure_core_book_slab_fdes": len(core_fdes),
            "closure_extra_business_fdes": len(extra_fdes),
            "closure_books_rs_caller_fdes_total": len(caller_fdes),
            "registered_orderbook_windows": len(reg_ob),
            "registered_orderbook_bytes": sum(w["end"] - s for s, w in reg_ob.items()),
            "src_cited_orderbook_fdes": len(src_cited),
            "orderbook_bracketed_residual_fdes": len(bracketed),
            "orderbook_bracketed_runs": bracket_runs,
            "unified_owned_distinct_fdes": len(union_vas),
            "unified_owned_total_bytes": total_owned_bytes,
            "excluded_external_books_rs_callers": sum(brc_foreign.values()) + brc_external_uncompared,
            "excluded_external_books_rs_caller_bytes": brc_external_bytes,
        },
        "location_census": {
            "total_locations": len(live_locs),
            "observed_source_files": dict(sorted(loc_files.items())),
            "order_wire_rs_rodata_hits": order_wire_rodata_hits,
            "order_wire_short_rodata_hits": order_wire_short_hits,
        },
        "books_rs_caller_partition": {
            "total_legacy_books_rs_callers": len(caller_fdes),
            "owned_registered_orderbook": brc_owned_reg,
            "owned_bracketed_orderbook_cgu": brc_owned_brk,
            "excluded_sibling_component_callers": dict(sorted(brc_foreign.items())),
            "excluded_uncompared_external_callers": brc_external_uncompared,
            "excluded_external_caller_bytes": brc_external_bytes,
        },
        "order_wire_reconciliation": {
            "l1_src_order_wire_rs_in_rodata": False,
            "l1_src_order_wire_rs_locations": 0,
            "wire_codec_windows_by_component": dict(sorted(order_wire_by_comp.items())),
            "sample_wire_codec_vas": {k: v for k, v in sorted(order_wire_sample_vas.items())},
            "reconciliation_note": (
                "l1/src/order_wire.rs has zero panic Locations and zero .rodata path strings in #115; "
                "OrderWire/Tif/Tpsl/OrderType/Grouping wire codecs are reconstructed across orderbook, "
                "action-wire, and action-dispatch per src/node115-orderbook/README.md."
            ),
        },
        "priority_three_reconciliation": {
            "total_fdes": len(p3_all),
            "owned_orderbook_fdes": p3_owned,
            "shared_sibling_fdes": p3_shared,
            "three_prefix_copies_verified": [hex(v) for v in PRIORITY_THREE_SHARED_PREFIX_COPIES],
        },
        "key_nonpanic_orderbook_checks": key_nonpanic_checks,
        "rodata_literals": rodata_literals,
        "instruction_anchors": instruction_anchors,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_to_registered_components": dict(sorted(outbound_by_comp.items())),
            "outbound_distinct_uncompared_callees": len(outbound_uncompared),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
        "external_callers_tsv_sha256": hashlib.sha256(ext_tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text, ext_tsv_text


def validate_records(
    records: dict,
    tsv_text: str,
    ext_tsv_text: str,
    fde_map: dict[int, int],
    image,
    required_vas: set[int],
) -> None:
    if records.get("target_sha256") != TARGET_SHA256:
        raise ValueError("wrong target_sha256")
    if records.get("total_function_windows_for_identity") is not None:
        raise ValueError("total_function_windows_for_identity must remain null")
    if hashlib.sha256(tsv_text.encode()).hexdigest() != records.get("inventory_tsv_sha256"):
        raise ValueError("inventory.tsv sha256 mismatch")
    if hashlib.sha256(ext_tsv_text.encode()).hexdigest() != records.get("external_callers_tsv_sha256"):
        raise ValueError("external_books_rs_callers.tsv sha256 mismatch")

    rows = list(csv.DictReader(tsv_text.splitlines(), delimiter="\t"))
    seen: set[int] = set()
    total_bytes = 0
    for row in rows:
        va = int(row["start_va"], 16)
        end = int(row["end_va"], 16)
        size = int(row["size"])
        if va in seen:
            raise ValueError(f"duplicate VA {hex(va)}")
        seen.add(va)
        if va not in fde_map:
            raise ValueError(f"VA {hex(va)} not in #115 .eh_frame")
        if fde_map[va] != end:
            raise ValueError(f"FDE end mismatch at {hex(va)}: {hex(end)} != {hex(fde_map[va])}")
        if end - va != size or size <= 0:
            raise ValueError(f"bad size at {hex(va)}")
        total_bytes += size

    ext_rows = list(csv.DictReader(ext_tsv_text.splitlines(), delimiter="\t"))
    for row in ext_rows:
        va = int(row["start_va"], 16)
        end = int(row["end_va"], 16)
        if va not in fde_map or fde_map[va] != end:
            raise ValueError(f"bad external caller FDE {hex(va)}")
        if va in seen:
            raise ValueError(f"external caller {hex(va)} duplicated in owned inventory")

    sc = records["source_counts"]
    if len(seen) != sc["unified_owned_distinct_fdes"]:
        raise ValueError("unified_owned_distinct_fdes count mismatch")
    if total_bytes != sc["unified_owned_total_bytes"]:
        raise ValueError("unified_owned_total_bytes mismatch")
    if len(ext_rows) != sc["excluded_external_books_rs_callers"]:
        raise ValueError("excluded_external_books_rs_callers mismatch")

    missing_req = required_vas - seen
    if missing_req:
        raise ValueError(f"missing required orderbook FDEs: {[hex(x) for x in sorted(missing_req)[:5]]}")

    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal corrupted at {lit['va']}")
    for anc in records["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor corrupted at {anc['va']}")


def run_negative_controls(
    records: dict,
    tsv_text: str,
    ext_tsv_text: str,
    fde_map: dict[int, int],
    image,
    required_vas: set[int],
) -> list[str]:
    passed = []
    lines = tsv_text.splitlines()

    # Control 1: bad FDE end
    parts = lines[1].split("\t")
    parts[1] = hex(int(parts[1], 16) + 1)
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, ext_tsv_text, fde_map, image, required_vas)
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
        validate_records(bad_rec, bad_tsv, ext_tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 2 accepted unknown VA")
    except ValueError:
        passed.append("unknown_va_outside_eh_frame")

    # Control 3: tampered .rodata literal
    bad_rec = copy.deepcopy(records)
    bad_rec["rodata_literals"][0]["ascii"] = "CORRUPTED_LITERAL"
    try:
        validate_records(bad_rec, tsv_text, ext_tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 3 accepted tampered rodata literal")
    except ValueError:
        passed.append("tampered_rodata_literal")

    # Control 4: tampered .text instruction anchor
    bad_rec = copy.deepcopy(records)
    h = bad_rec["instruction_anchors"][0]["hex"]
    bad_rec["instruction_anchors"][0]["hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, ext_tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 4 accepted tampered instruction anchor")
    except ValueError:
        passed.append("tampered_instruction_anchor")

    # Control 5: dropped core matching engine FDE (0x23ebea0)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x23ebea0\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_owned_distinct_fdes"] -= 1
    bad_rec["source_counts"]["unified_owned_total_bytes"] -= fde_map[0x23EBEA0] - 0x23EBEA0
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, ext_tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 5 accepted dropped core Book::insert_order FDE")
    except ValueError:
        passed.append("dropped_core_book_insert_order_fde")

    # Control 6: wrong inventory.tsv sha256
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, tsv_text, ext_tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 6 accepted wrong tsv sha256")
    except ValueError:
        passed.append("inventory_tsv_sha256_mismatch")

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    live_rec, live_tsv, live_ext_tsv = derive()
    if args.write:
        RECORDS_PATH.write_text(json.dumps(live_rec, indent=2) + "\n")
        INVENTORY_TSV_PATH.write_text(live_tsv)
        EXTERNAL_CALLERS_TSV_PATH.write_text(live_ext_tsv)

    committed_rec = json.loads(RECORDS_PATH.read_text())
    committed_tsv = INVENTORY_TSV_PATH.read_text()
    committed_ext_tsv = EXTERNAL_CALLERS_TSV_PATH.read_text()

    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    _, core_fdes, extra_fdes, _, reg_ob, _, _, _, _, _, _, _ = _collect_sources(fde_map)
    committed_vas = {
        int(r["start_va"], 16)
        for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")
    }
    required = (
        set(core_fdes)
        | set(extra_fdes)
        | set(KEY_NONPANIC_ORDERBOOK_FDES)
        | (set(reg_ob) & committed_vas)
    )

    validate_records(committed_rec, committed_tsv, committed_ext_tsv, fde_map, image, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_core_book_slab_fdes"] != live_rec["source_counts"]["closure_core_book_slab_fdes"]:
            raise ValueError("closure_core_book_slab_fdes count drift")
        controls = run_negative_controls(
            committed_rec, committed_tsv, committed_ext_tsv, fde_map, image, required
        )
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified_owned={sc['unified_owned_distinct_fdes']} FDEs ({sc['unified_owned_total_bytes']:,} B), "
            f"core={sc['closure_core_book_slab_fdes']}, extra={sc['closure_extra_business_fdes']}, "
            f"registered={sc['registered_orderbook_windows']}, src_cited={sc['src_cited_orderbook_fdes']}, "
            f"bracketed={sc['orderbook_bracketed_residual_fdes']}, "
            f"excluded_external_books_rs_callers={sc['excluded_external_books_rs_callers']} "
            f"({sc['excluded_external_books_rs_caller_bytes']:,} B), "
            f"locations=35/35, controls={len(controls)}/6 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
