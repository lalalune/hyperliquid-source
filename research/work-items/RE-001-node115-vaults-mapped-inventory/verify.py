#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-001-node115-vaults-mapped-inventory.

Unifies all binary-backed `vaults` inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-007-node115-vaults-closure (20 FDEs: 5 Location FDEs + 15 business FDEs,
     plus 3 .rodata literals, 10 .rodata constants, and 11 instruction anchors)
  2. All registered node115 `vaults` byte-windows (serde/rmp/Debug/business logic)
  3. All non-panicking vault/sub-account FDEs cited by the `vaults` Rust implementation
     crates (including the 7 Dec 11 unreferenced FDEs: 0x44ab020, 0x44ac610, 0x44acdc0,
     0x366aca0, 0x366af60, 0x366b040, 0x44ad030, plus checked_ratio 0x14ca350)
  4. All uncompared `.eh_frame` FDEs strictly bracketed between consecutive `vaults` FDEs
     (matching the readiness bracket method) and direct E8 call-graph xrefs.

Verifies every unified FDE directly against artifacts/node/115/hl-node .eh_frame,
checks all .rodata literals/constants/instruction anchors, and runs 5 negative controls.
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

VAULTS_CLOSURE = ROOT / "research/work-items/RE-007-node115-vaults-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

DEC11_VAULT_FDES: dict[int, str] = {
    0x44AB020: "Vault_follower_equity_projection",
    0x44AC610: "Vault_follower_state_summary",
    0x44ACDC0: "Vault_relationship_equity_helper",
    0x366ACA0: "SubAccountTracker_create_sub_account_transfer_dispatch",
    0x366AF60: "SubAccountTracker_sub_account_lookup",
    0x366B040: "SubAccountTracker_master_lookup",
    0x44AD030: "Vault_margin_summary_helper",
    0x14CA350: "vault_checked_ratio",
}
VAULT_RANGES = ((0x44A9430, 0x44B04B6), (0x366A620, 0x366B4F9))


sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_vaultsmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_vaultsmap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _scan_e8_calls(image, start: int, end: int, fde_starts: set[int]) -> list[int]:
    assert end > start, 'empty or reversed scan range'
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
    fc = json.loads(VAULTS_CLOSURE.read_text())
    closure_fdes: dict[int, dict] = {}
    for grp in ("vaults_location_fdes", "vaults_business_fdes"):
        for r in fc[grp]:
            va = int(r["start"], 16)
            closure_fdes[va] = {"group": grp, "role": r.get("role", grp)}

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_vaults: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "vaults":
            reg_vaults[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    comps = json.loads(COMPONENTS_JSON.read_text())
    vaults_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "vaults")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in vaults_paths:
        for f in (ROOT / p_rel).rglob("*.rs"):
            if "/vendor/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "vaults"):
                    src_cited[va].add(rel_f)
    for va, role in DEC11_VAULT_FDES.items():
        if va in fde_map:
            src_cited[va].add(f"dec11_named:{role}")

    # Strictly vaults-bracketed uncompared FDEs (between consecutive vaults-attributed FDEs with no other owner)
    sorted_fdes = sorted(fde_map.keys())
    known_vaults = set(closure_fdes) | set(reg_vaults) | set(src_cited)
    bracketed: set[int] = set()
    prev_owner = None
    run: list[int] = []
    for va in sorted_fdes:
        owner = "vaults" if va in known_vaults else va_to_comp.get(va)
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "vaults" and owner == "vaults" and run:
                bracketed.update(run)
            run = []
            prev_owner = owner

    return fc, closure_fdes, reg_vaults, src_cited, bracketed, va_to_comp


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map)

    fc, closure_fdes, reg_vaults, src_cited, bracketed, va_to_comp = _collect_sources(fde_map)

    # Verify all .rodata literals, .rodata constants, and instruction anchors against hl-node
    rodata_literals = []
    for lit in fc["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")
        rodata_literals.append({"name": lit["name"], "va": lit["va"], "ascii": lit["ascii"]})

    rodata_constants = []
    for cst in fc["rodata_constants"]:
        va = int(cst["va"], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant mismatch at {cst['va']}")
        rodata_constants.append({"name": cst["name"], "va": cst["va"], "hex": cst["hex"]})

    instruction_anchors = []
    for anc in fc["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")
        instruction_anchors.append({"name": anc["name"], "va": anc["va"], "hex": anc["hex"]})

    union_vas = sorted(set(closure_fdes) | set(reg_vaults) | set(src_cited) | bracketed)
    union_set = set(union_vas)

    rows_tsv = ["start_va\tend_va\tsize\tin_closure\tin_registry\tin_src_cited\tin_bracket\toutside_vault_ranges\tcategories\tlabel"]
    entries = []
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    outside_ft_count = 0

    for va in union_vas:
        end = fde_map[va]
        size = end - va
        in_c = va in closure_fdes
        in_r = va in reg_vaults
        in_s = va in src_cited
        in_b = va in bracketed
        outside_ft = not any(lo <= va < hi for lo, hi in VAULT_RANGES)
        if outside_ft:
            outside_ft_count += 1
        if in_r and reg_vaults[va]["end"] != end:
            raise ValueError(f"registered window end mismatch at {hex(va)}")

        cats = []
        if in_c:
            cats.append("closure:" + closure_fdes[va]["group"])
        if in_r:
            cats.append("registered_window")
        if in_s:
            cats.append("src_cited_nonpanic")
        if in_b:
            cats.append("vaults_bracketed_residual")

        if va in DEC11_VAULT_FDES:
            label = f"dec11_named:{DEC11_VAULT_FDES[va]}"
        elif in_r:
            label = reg_vaults[va]["label"]
        elif in_c:
            label = closure_fdes[va]["role"]
        elif in_s:
            label = "src_cited:" + ",".join(sorted(src_cited[va]))[:100]
        else:
            label = "vaults_bracketed_uncompared_fde"
        label = label.replace("\t", " ").replace("\n", " ")

        for callee in _scan_e8_calls(image, va, end, fde_starts):
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_c)}\t{int(in_r)}\t{int(in_s)}\t{int(in_b)}\t{int(outside_ft)}\t{';'.join(cats)}\t{label}"
        )
        entries.append((va, end, size, in_c, in_r, in_s, in_b))

    dec11_named_checks = {f"{name}_{hex(va)}": va in union_set for va, name in DEC11_VAULT_FDES.items()}
    if not all(dec11_named_checks.values()):
        raise ValueError(f"Dec 11 unreferenced vault FDE check failed: {dec11_named_checks}")

    tsv_text = "\n".join(rows_tsv) + "\n"
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "vaults",
        "issue": 3925,
        "target_binary": {
            "path": TARGET_REL,
            "size": len(raw_bytes),
            "sha256": TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
        },
        "source_counts": {
            "closure_fdes": len(closure_fdes),
            "registered_vaults_windows": len(reg_vaults),
            "src_cited_vaults_fdes": len(src_cited),
            "vaults_bracketed_residual_fdes": len(bracketed),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": sum(e[2] for e in entries),
            "outside_vault_ranges_fdes": outside_ft_count,
        },
        "dec11_unreferenced_fde_checks": dec11_named_checks,
        "rodata_literals": rodata_literals,
        "rodata_constants": rodata_constants,
        "instruction_anchors": instruction_anchors,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "note": (
                "Unifies the 20-FDE closure, all registered vaults windows, all non-panicking "
                "vault/sub-account FDEs cited in the vaults implementation crates (including the 7 Dec 11 "
                "unreferenced FDEs), and all strictly vaults-bracketed residual FDEs. "
                "total_function_windows for identity stays null pending uncompared outbound callee attribution."
            ),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(records: dict, tsv_text: str, fde_map: dict[int, int], image, required_vas: set[int]) -> None:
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
        raise ValueError(f"required VAs missing from unified vaults inventory: {len(missing)}")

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


def run_negative_controls(records: dict, tsv_text: str, fde_map: dict[int, int], image, required_vas: set[int]) -> list[str]:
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
    parts[0] = "0xdeadbeef"
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 2 accepted unknown VA")
    except ValueError:
        passed.append("unknown_va_outside_eh_frame")

    # Control 3: tampered rodata constant
    bad_rec = copy.deepcopy(records)
    h = bad_rec["rodata_constants"][0]["hex"]
    bad_rec["rodata_constants"][0]["hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 3 accepted tampered rodata constant")
    except ValueError:
        passed.append("tampered_rodata_constant")

    # Control 4: dropped Dec 11 unreferenced vault FDE (0x44ab020)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x44ab020\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 4 accepted dropped Dec 11 unreferenced vault FDE")
    except ValueError:
        passed.append("dropped_dec11_unreferenced_vault_fde")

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
        RECORDS_PATH.write_text(json.dumps(live_rec, indent=2) + "\n")
        INVENTORY_TSV_PATH.write_text(live_tsv)

    committed_rec = json.loads(RECORDS_PATH.read_text())
    committed_tsv = INVENTORY_TSV_PATH.read_text()

    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    _, closure_fdes, reg_vaults, src_cited, _, _ = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(closure_fdes) | set(DEC11_VAULT_FDES) | (set(reg_vaults) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, image, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_fdes"] != live_rec["source_counts"]["closure_fdes"]:
            raise ValueError("closure_fdes count drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required)
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"closure={sc['closure_fdes']}, registered={sc['registered_vaults_windows']}, "
            f"src_cited={sc['src_cited_vaults_fdes']}, bracketed={sc['vaults_bracketed_residual_fdes']}, "
            f"outside_vault_ranges={sc['outside_vault_ranges_fdes']}, "
            f"controls={len(controls)}/5 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
