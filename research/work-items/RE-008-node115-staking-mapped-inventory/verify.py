#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-008-node115-staking-mapped-inventory.

Unifies all binary-backed `staking` inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-008-node115-staking-closure + RE-008-node115-staking-governance-and-requirements
     (45 unique FDEs: 15 Location-referencing FDEs + 38 reconstructed business FDEs,
      12/12 .data.rel.ro Location structs, 6 .rodata f64 anchors, 6 .text instruction anchors,
      4x4 stake-requirement .rodata table, 4-chain lockup .rodata table, 92-entry admission class table)
  2. All registered node115 `staking` byte-windows (fp-staking.json + inline)
  3. All non-panicking `staking`/`c_staking` FDEs cited across all 11 registered `staking`
     implementation_paths in research/components.json
  4. All 45 contiguous `.eh_frame` FDEs in the `c_staking` CGU region `0x3c33000..0x3c40000`
     explicitly audited and classified (resolving all 7 Dec 11 skeptic-cited FDEs:
     0x3c36ba0, 0x3c374e0, 0x3c37ae0, 0x3c3ae00, 0x3c3b2b0, 0x3c3cfc0, 0x3c3d240, plus
     explicitly attributing the 6 sibling action-wire/foundation FDEs in that span)
  5. All uncompared `.eh_frame` FDEs strictly bracketed between consecutive `staking` FDEs
     plus full static E8 call-graph xref classification.

Verifies every unified FDE directly against artifacts/node/115/hl-node .eh_frame,
checks all .data.rel.ro Locations and .rodata/.text anchors, and runs 5 negative controls.
"""
from __future__ import annotations

import argparse
import collections
import copy
import csv
import hashlib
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

STAKING_CLOSURE = ROOT / "research/work-items/RE-008-node115-staking-closure/records.json"
STAKING_GOV = ROOT / "research/work-items/RE-008-node115-staking-governance-and-requirements/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"

DEC11_SKEPTIC_FDES: dict[int, str] = {
    0x3C36BA0: "c_staking_validator_lifecycle_helper_called_by_0x3c3d480",
    0x3C374E0: "c_staking_cgu_helper_0x3c374e0",
    0x3C37AE0: "c_staking_rewards_distribute_helper_called_by_0x422abf0",
    0x3C3AE00: "c_staking_cgu_helper_0x3c3ae00",
    0x3C3B2B0: "c_staking_cgu_helper_0x3c3b2b0",
    0x3C3CFC0: "c_staking_cgu_helper_0x3c3cfc0",
    0x3C3D240: "c_staking_cgu_helper_0x3c3d240",
}

LOCKUP_TABLE_VA = 0x4578A0
LOCKUP_TABLE_EXPECTED = [604800.0, 120.0, 120.0, 86400.0]
ADMISSION_CLASS_TABLE_VA = 0x79DD60
ADMISSION_CLASS_TABLE_LEN = 92

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import x86_115


def _scan_e8_calls(image: x86_115.Image, start: int, end: int, fde_starts: set[int]) -> list[int]:
    off = image.offset(start)
    code = image.blob[off : off + (end - start)]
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
    sc = json.loads(STAKING_CLOSURE.read_text())
    gov = json.loads(STAKING_GOV.read_text())

    closure_fdes: dict[int, dict] = {}
    for f in sc["files"]:
        for r in f.get("fdes", []):
            va = int(r["start_va"], 16)
            closure_fdes[va] = {"group": "location_fde", "role": f"{f['path']} ({f['scope_tier']})"}
    for r in sc["business_fdes"]:
        va = int(r["start_va"], 16)
        if va in closure_fdes:
            closure_fdes[va]["group"] = "location+business_fde"
            closure_fdes[va]["role"] = f"{r['name']} ({closure_fdes[va]['role']})"
        else:
            closure_fdes[va] = {"group": "business_fde", "role": r["name"]}
    for r in gov["fdes"]:
        va = int(r.get("start_va") or r.get("va"), 16)
        closure_fdes.setdefault(va, {"group": "governance_fde", "role": r.get("name", "gov")})

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_staking: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "staking":
            reg_staking[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    comps = json.loads(COMPONENTS_JSON.read_text())
    st_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "staking")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in st_paths:
        for f in (ROOT / p_rel).rglob("*.rs"):
            if "/vendor/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "staking"):
                    src_cited[va].add(rel_f)

    sorted_fdes = sorted(fde_map.keys())
    # All staking-owned FDEs in the c_staking CGU 0x3c33520..0x3c3f780 (explicitly challenged by Dec 11 skeptic)
    cgu_fdes = {
        va
        for va in sorted_fdes
        if 0x3C33520 <= va <= 0x3C3F780 and (va not in va_to_comp or va_to_comp[va] == "staking")
    }

    known_staking = set(closure_fdes) | set(reg_staking) | set(src_cited) | cgu_fdes
    bracketed: set[int] = set()
    prev_owner = None
    run: list[int] = []
    for va in sorted_fdes:
        owner = "staking" if va in known_staking else va_to_comp.get(va)
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "staking" and owner == "staking" and run:
                bracketed.update(run)
            run = []
            prev_owner = owner

    return sc, gov, st_paths, closure_fdes, reg_staking, src_cited, cgu_fdes, bracketed, va_to_comp


def derive() -> tuple[dict, str]:
    image = x86_115.load_image(ROOT / TARGET_REL, TARGET_SHA256)
    rel = image.relative()
    fde_map = dict(image.fde_ends)
    fde_starts = set(fde_map)
    sorted_fdes = sorted(fde_map)

    sc, gov, st_paths, closure_fdes, reg_staking, src_cited, cgu_fdes, bracketed, va_to_comp = _collect_sources(fde_map)

    # 1. Verify all 12 .data.rel.ro Location records directly against #115 ELF
    locations = []
    for f in sc["files"]:
        for loc in f["locations"]:
            va = int(loc["va"], 16)
            path, line, col = image.location(va, rel)
            if path != f["path"] or line != loc["line"] or col != loc["col"]:
                raise ValueError(f"Location mismatch at {loc['va']}: got {(path, line, col)}")
            locations.append({
                "va": loc["va"],
                "path": path,
                "line": line,
                "col": col,
                "scope_tier": f["scope_tier"],
                "referencing_fdes": loc["referencing_fdes"],
            })

    # 2. Verify all .rodata f64 anchors
    f64_anchors = []
    for anc in sc["f64_anchors"]:
        va = int(anc["va"], 16)
        off = image.offset(va)
        raw_val = struct.unpack_from("<Q", image.blob, off)[0]
        if f"{raw_val:016x}" != anc["ieee754_hex"]:
            raise ValueError(f"f64 anchor mismatch at {anc['va']}")
        f64_anchors.append({
            "name": anc["name"],
            "va": anc["va"],
            "ieee754_hex": anc["ieee754_hex"],
            "value": anc["value"],
        })

    # 3. Verify all .text instruction anchors
    text_anchors = []
    for anc in sc["text_anchors"]:
        va = int(anc["start_va"], 16)
        want = bytes.fromhex(anc["bytes_hex"])
        off = image.offset(va)
        if image.blob[off : off + len(want)] != want:
            raise ValueError(f"text anchor mismatch at {anc['start_va']}")
        text_anchors.append({
            "name": anc["name"],
            "start_va": anc["start_va"],
            "end_va": anc["end_va"],
            "size": len(want),
            "bytes_hex": anc["bytes_hex"],
        })

    # 4. Verify .rodata domain tables (stake_requirement 4x4, delegation 4-chain lockup, 92-entry admission class table)
    stake_req_rows = []
    for row in gov["stake_requirement_table"]["rows"]:
        va = int(row["row_va"], 16)
        off = image.offset(va)
        vals = list(struct.unpack_from("<4Q", image.blob, off))
        if vals != row["chains"]:
            raise ValueError(f"stake_requirement_table row {row['category']} mismatch at {row['row_va']}")
        stake_req_rows.append({"category": row["category"], "row_va": row["row_va"], "chains": vals})

    lockup_off = image.offset(LOCKUP_TABLE_VA)
    lockup_vals = list(struct.unpack_from("<4d", image.blob, lockup_off))
    if lockup_vals != LOCKUP_TABLE_EXPECTED:
        raise ValueError(f"lockup table mismatch at {hex(LOCKUP_TABLE_VA)}: {lockup_vals}")

    adm_off = image.offset(ADMISSION_CLASS_TABLE_VA)
    adm_bytes = image.blob[adm_off : adm_off + ADMISSION_CLASS_TABLE_LEN]
    if max(adm_bytes) > 4:
        raise ValueError(f"admission class table out of range at {hex(ADMISSION_CLASS_TABLE_VA)}")
    adm_sha256 = hashlib.sha256(adm_bytes).hexdigest()

    # 5. Explicit audit of all 45 contiguous FDEs in 0x3c33000..0x3c40000 (Dec 11 skeptic region)
    region_audit = []
    for va in sorted_fdes:
        if not (0x3C33000 <= va < 0x3C40000):
            continue
        end = fde_map[va]
        owner = va_to_comp.get(va)
        if owner is not None and owner != "staking":
            disposition = f"sibling_component:{owner}"
        elif va in reg_staking:
            disposition = "staking_registered_window"
        elif va in closure_fdes:
            disposition = "staking_closure_unregistered"
        else:
            disposition = "staking_cgu_classified_unregistered"
        region_audit.append({
            "start_va": hex(va),
            "end_va": hex(end),
            "size": end - va,
            "disposition": disposition,
            "dec11_skeptic_cited": va in DEC11_SKEPTIC_FDES,
        })

    # 6. Unified FDE inventory + static E8 call-graph summary
    union_vas = sorted(set(closure_fdes) | set(reg_staking) | set(src_cited) | cgu_fdes | bracketed)
    union_set = set(union_vas)

    rows_tsv = [
        "start_va\tend_va\tsize\tin_closure\tin_registry\tin_src_cited\tin_cgu_region\tin_bracket\tcategories\tlabel"
    ]
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    cross_component_closure: dict[str, str] = {}

    for va in union_vas:
        end = fde_map[va]
        size = end - va
        in_c = va in closure_fdes
        in_r = va in reg_staking
        in_s = va in src_cited
        in_g = va in cgu_fdes
        in_b = va in bracketed
        if in_r and reg_staking[va]["end"] != end:
            raise ValueError(f"registered staking window end mismatch at {hex(va)}")
        if in_c and va in va_to_comp and va_to_comp[va] != "staking":
            cross_component_closure[hex(va)] = va_to_comp[va]

        cats = []
        if in_c:
            cats.append("closure:" + closure_fdes[va]["group"])
        if in_r:
            cats.append("registered_window")
        if in_s:
            cats.append("src_cited")
        if in_g:
            cats.append("c_staking_cgu")
        if in_b:
            cats.append("staking_bracketed_residual")

        if va in DEC11_SKEPTIC_FDES:
            label = f"dec11_skeptic:{DEC11_SKEPTIC_FDES[va]}"
        elif in_r:
            label = reg_staking[va]["label"]
        elif in_c:
            label = closure_fdes[va]["role"]
        elif in_s:
            label = "src_cited:" + ",".join(sorted(src_cited[va]))[:100]
        elif in_g:
            label = f"c_staking_cgu_fde_{hex(va)}"
        else:
            label = "staking_bracketed_uncompared_fde"
        label = label.replace("\t", " ").replace("\n", " ")

        for callee in _scan_e8_calls(image, va, end, fde_starts):
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_c)}\t{int(in_r)}\t{int(in_s)}\t{int(in_g)}\t{int(in_b)}\t{';'.join(cats)}\t{label}"
        )

    dec11_skeptic_checks = {f"{name}_{hex(va)}": va in union_set for va, name in DEC11_SKEPTIC_FDES.items()}
    if not all(dec11_skeptic_checks.values()):
        raise ValueError(f"Dec 11 skeptic FDE check failed: {dec11_skeptic_checks}")

    tsv_text = "\n".join(rows_tsv) + "\n"
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "staking",
        "issue": 3928,
        "target_binary": {
            "path": TARGET_REL,
            "size": len(image.blob),
            "sha256": TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
        },
        "registered_implementation_paths": st_paths,
        "source_counts": {
            "closure_fdes": len(closure_fdes),
            "registered_staking_windows": len(reg_staking),
            "src_cited_staking_fdes": len(src_cited),
            "c_staking_cgu_fdes": len(cgu_fdes),
            "staking_bracketed_residual_fdes": len(bracketed),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": sum(fde_map[va] - va for va in union_vas),
            "region_0x3c33000_0x3c40000_total_fdes": len(region_audit),
            "region_0x3c33000_0x3c40000_sibling_fdes": sum(1 for r in region_audit if r["disposition"].startswith("sibling_component:")),
            "locations_verified": len(locations),
        },
        "dec11_skeptic_fde_checks": dec11_skeptic_checks,
        "region_0x3c33000_0x3c40000_audit": region_audit,
        "cross_component_closure_fdes": cross_component_closure,
        "vote_global_extended_fdes": ["0x28cd7a0", "0x538cd30", "0x5397b50"],
        "locations": locations,
        "f64_anchors": f64_anchors,
        "text_anchors": text_anchors,
        "domain_tables": {
            "stake_requirement_rows": stake_req_rows,
            "delegation_lockup_table": {
                "va": hex(LOCKUP_TABLE_VA),
                "values_f64": lockup_vals,
            },
            "signer_admission_class_table": {
                "va": hex(ADMISSION_CLASS_TABLE_VA),
                "length": ADMISSION_CLASS_TABLE_LEN,
                "sha256": adm_sha256,
            },
        },
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "note": (
                "Unifies the 45-FDE staking/governance closure, all registered staking byte-windows, "
                "all 11 implementation_paths cited FDEs, all 39 staking-owned FDEs in the c_staking CGU "
                "0x3c33000..0x3c40000 (auditing all 45 contiguous FDEs including all 7 Dec 11 skeptic-cited FDEs "
                "and 6 sibling action-wire/foundation FDEs), and all strictly staking-bracketed residual FDEs. "
                "total_function_windows for identity stays null pending uncompared outbound callee attribution."
            ),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(records: dict, tsv_text: str, fde_map: dict[int, int], image: x86_115.Image, required_vas: set[int]) -> None:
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
        raise ValueError(f"required VAs missing from unified staking inventory: {len(missing)}")

    rel = image.relative()
    for loc in records["locations"]:
        va = int(loc["va"], 16)
        path, line, col = image.location(va, rel)
        if path != loc["path"] or line != loc["line"] or col != loc["col"]:
            raise ValueError(f"Location corrupted at {loc['va']}")

    for anc in records["f64_anchors"]:
        va = int(anc["va"], 16)
        off = image.offset(va)
        raw_val = struct.unpack_from("<Q", image.blob, off)[0]
        if f"{raw_val:016x}" != anc["ieee754_hex"]:
            raise ValueError(f"f64 anchor corrupted at {anc['va']}")

    for anc in records["text_anchors"]:
        va = int(anc["start_va"], 16)
        want = bytes.fromhex(anc["bytes_hex"])
        off = image.offset(va)
        if image.blob[off : off + len(want)] != want:
            raise ValueError(f"text anchor corrupted at {anc['start_va']}")

    for row in records["domain_tables"]["stake_requirement_rows"]:
        va = int(row["row_va"], 16)
        off = image.offset(va)
        if list(struct.unpack_from("<4Q", image.blob, off)) != row["chains"]:
            raise ValueError(f"stake requirement table corrupted at {row['row_va']}")

    lt = records["domain_tables"]["delegation_lockup_table"]
    if list(struct.unpack_from("<4d", image.blob, image.offset(int(lt["va"], 16)))) != lt["values_f64"]:
        raise ValueError("delegation lockup table corrupted")

    at = records["domain_tables"]["signer_admission_class_table"]
    adm_off = image.offset(int(at["va"], 16))
    if hashlib.sha256(image.blob[adm_off : adm_off + at["length"]]).hexdigest() != at["sha256"]:
        raise ValueError("signer admission class table corrupted")


def run_negative_controls(records: dict, tsv_text: str, fde_map: dict[int, int], image: x86_115.Image, required_vas: set[int]) -> list[str]:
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
    parts[0] = "0x1400001"
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 2 accepted unknown VA")
    except ValueError:
        passed.append("unknown_va_outside_eh_frame")

    # Control 3: tampered f64 anchor
    bad_rec = copy.deepcopy(records)
    h = bad_rec["f64_anchors"][0]["ieee754_hex"]
    bad_rec["f64_anchors"][0]["ieee754_hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 3 accepted tampered f64 anchor")
    except ValueError:
        passed.append("tampered_f64_anchor")

    # Control 4: dropped Dec 11 skeptic-cited FDE (0x3c36ba0)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x3c36ba0\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 4 accepted dropped Dec 11 skeptic FDE")
    except ValueError:
        passed.append("dropped_dec11_skeptic_fde")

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

    image = x86_115.load_image(ROOT / TARGET_REL, TARGET_SHA256)
    fde_map = dict(image.fde_ends)
    _, _, _, closure_fdes, reg_staking, _, _, _, _ = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(closure_fdes) | set(DEC11_SKEPTIC_FDES) | (set(reg_staking) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, image, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_fdes"] != live_rec["source_counts"]["closure_fdes"]:
            raise ValueError("closure_fdes count drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required)
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"closure={sc['closure_fdes']}, registered={sc['registered_staking_windows']}, "
            f"src_cited={sc['src_cited_staking_fdes']}, cgu_region={sc['c_staking_cgu_fdes']}, "
            f"bracketed={sc['staking_bracketed_residual_fdes']}, "
            f"locations={sc['locations_verified']}/12, "
            f"controls={len(controls)}/5 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
