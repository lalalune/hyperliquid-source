#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-012-node115-node-runtime-mapped-inventory.

Unifies all binary-backed node-runtime inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-012-node115-node-runtime-closure (99 Location-referencing FDEs across all 21/21
     non-consensus node/src/*.rs files, 342/342 panic Locations, 14 instruction anchors,
     13 .rodata literals)
  2. All registered node115 node-runtime byte-windows (CLI validators, startup admission/
     output/path-join/sorted-admission, gossip config/reload, peer queue/response/sync,
     restart delay/threshold, serde/rmp visitors, Debug::fmt, listener bind polls)
  3. All non-panicking node-runtime FDEs cited by the 15 node-runtime Rust
     implementation crates (src/hl-node, src/node-runtime, src/node115-*) plus the
     authenticated ELF runtime-entry -> main -> CLI / startup / loop / gossip / stream /
     visor-handoff scope entrypoints (RE-001-runtime-entry-115, RE-012-node115-node-runtime-crate)
  4. All uncompared .eh_frame FDEs strictly bracketed between consecutive node-runtime
     FDEs (matching the readiness bracket method) and direct E8 call-graph xrefs.

Verifies every unified FDE directly against artifacts/node/115/hl-node .eh_frame,
checks all .rodata tables/literals/anchors and instruction anchors, and runs 5 negative controls.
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

CLOSURE_RECORDS = ROOT / "research/work-items/RE-012-node115-node-runtime-closure/records.json"
CRATE_RECORDS = ROOT / "research/work-items/RE-012-node115-node-runtime-crate/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

# Authenticated CLI / runtime-entry / startup / loop / gossip / stream / visor-handoff anchors
DEC11_SCOPE_ANCHORS: dict[int, str] = {
    0x2CEF8F0: "runtime_entry:hl_node_c_main",
    0x292E230: "runtime_entry:lang_start_callback_once",
    0x292C5C0: "runtime_entry:lang_start_callback_shared",
    0x2C7BB70: "runtime_entry:lang_start_callback_direct",
    0x2AC9C40: "cli:hl_node_rs_anchor",
    0x2A45950: "startup:startup_rs_anchor",
    0x2AE0920: "loop:node_rs_anchor",
    0x5A5E290: "node_port:seven_port_switch_gossip_rpc",
    0x2A64130: "node_port:listener_bind_poll_a",
    0x2B905A0: "node_port:listener_bind_poll_b",
    0x5656A20: "gossip:GossipConfigInner_debug_fmt",
    0x5AABD20: "gossip:GossipStatus_nonpanic",
    0x2C7C740: "gossip:GossipStatus_fmt_copy1",
    0x5A2E380: "gossip:GossipStatus_fmt_copy2",
    0x2ACCEE0: "connections:connections_rs_anchor",
    0x2ADCE40: "bootstrap:local_abci_state_rs_anchor",
    0x2AF45F0: "stream:nv_stream_rs_anchor",
    0x2B67E50: "stream:abci_stream_rs_anchor",
    0x2AD7140: "stream:evm_kvs_rs_anchor",
    0x4E09AB0: "stream:stream_msg_rs_anchor",
    0x4D56D10: "firewall:firewall_ips_rs_anchor",
    0x4E4CBB0: "visor_handoff:artifact_rs_updater",
    0x5961A30: "visor_handoff:visor_time_lock_rs",
}

RODATA_TABLES: list[dict[str, str]] = [
    {
        "name": "node_port_7_arm_jump_table",
        "va": "0x9394e8",
        "hex": "e8501205034f1205c1531205ca531205b8531205d3531205dc531205",
    },
    {
        "name": "node_port_u16_table_standalone_a",
        "va": "0x607018",
        "hex": "a10fa20fa30fa40fa50f9e0f9f0f",
    },
    {
        "name": "node_port_u16_table_standalone_b",
        "va": "0x60f8f2",
        "hex": "a10fa20fa30fa40fa50f9e0f9f0f",
    },
    {
        "name": "listener_timer_state_table",
        "va": "0x938f54",
        "hex": "1d660f05ba660f05ad660f0543660f05",
    },
]

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_rtmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_rtmap"] = mod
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
    cl = json.loads(CLOSURE_RECORDS.read_text())
    cr = json.loads(CRATE_RECORDS.read_text())
    closure_fdes: dict[int, dict] = {}
    for r in cl["node_runtime_src_fdes"]:
        va = int(r["start"], 16)
        closure_fdes[va] = {
            "source_files": r.get("source_files", []),
            "sites": r.get("sites", []),
        }

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_nr: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "node-runtime":
            reg_nr[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
                "comparison_mode": w.get("comparison_mode", "offset-aligned"),
            }

    comps = json.loads(COMPONENTS_JSON.read_text())
    nr_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "node-runtime")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in nr_paths:
        for f in (ROOT / p_rel).rglob("*.rs"):
            if "/vendor/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "node-runtime"):
                    src_cited[va].add(rel_f)
    for va, role in DEC11_SCOPE_ANCHORS.items():
        if va in fde_map:
            src_cited[va].add(f"scope_anchor:{role}")

    # Strictly node-runtime-bracketed uncompared FDEs (between consecutive node-runtime FDEs)
    sorted_fdes = sorted(fde_map.keys())
    known_nr = set(closure_fdes) | set(reg_nr) | set(src_cited)
    bracketed: set[int] = set()
    prev_owner = None
    run: list[int] = []
    for va in sorted_fdes:
        owner = "node-runtime" if va in known_nr else va_to_comp.get(va)
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "node-runtime" and owner == "node-runtime" and run:
                bracketed.update(run)
            run = []
            prev_owner = owner

    return cl, cr, closure_fdes, reg_nr, src_cited, bracketed, va_to_comp


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map)

    cl, cr, closure_fdes, reg_nr, src_cited, bracketed, va_to_comp = _collect_sources(fde_map)

    # Verify all .rodata literals (closure + crate), .rodata tables, and instruction anchors
    rodata_literals = []
    seen_lit: set[tuple[str, str]] = set()
    for lit in cl["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"closure rodata literal mismatch at {lit['va']}")
        key = (lit["va"], lit["ascii"])
        if key not in seen_lit:
            seen_lit.add(key)
            rodata_literals.append({"name": lit["name"], "va": lit["va"], "ascii": lit["ascii"]})
    for anc in cr["rodata_anchors"]:
        va = int(anc["va"], 16)
        want = anc["text"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"crate rodata anchor mismatch at {anc['va']}")
        key = (anc["va"], anc["text"])
        if key not in seen_lit:
            seen_lit.add(key)
            rodata_literals.append({"name": anc["name"], "va": anc["va"], "ascii": anc["text"]})

    rodata_tables = []
    for tbl in RODATA_TABLES:
        va = int(tbl["va"], 16)
        want = bytes.fromhex(tbl["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata table mismatch at {tbl['va']}")
        rodata_tables.append(dict(tbl))

    instruction_anchors = []
    for anc in cl["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")
        instruction_anchors.append({"name": anc["name"], "va": anc["va"], "hex": anc["hex"]})

    union_vas = sorted(set(closure_fdes) | set(reg_nr) | set(src_cited) | bracketed)
    union_set = set(union_vas)

    rows_tsv = [
        "start_va\tend_va\tsize\tin_closure\tin_registry\tin_src_cited\tin_bracket\tnon_closure\tcategories\tlabel"
    ]
    entries = []
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    non_closure_count = 0
    cross_comp_closure: list[dict] = []
    extent_mismatch_vas: list[str] = []

    for va in union_vas:
        end = fde_map[va]
        size = end - va
        in_c = va in closure_fdes
        in_r = va in reg_nr
        in_s = va in src_cited
        in_b = va in bracketed
        non_c = not in_c
        if non_c:
            non_closure_count += 1
        if in_r and reg_nr[va]["end"] != end:
            raise ValueError(f"registered window end mismatch at {hex(va)}")
        if in_r and reg_nr[va].get("comparison_mode") == "extent-mismatch":
            extent_mismatch_vas.append(hex(va))
        if in_c and va in va_to_comp and va_to_comp[va] != "node-runtime":
            cross_comp_closure.append({"va": hex(va), "registered_component": va_to_comp[va], "source_files": closure_fdes[va]["source_files"]})

        cats = []
        if in_c:
            cats.append("closure:" + ",".join(closure_fdes[va]["source_files"][:2]))
        if in_r:
            cats.append("registered_window")
        if in_s:
            cats.append("src_or_scope_anchor")
        if in_b:
            cats.append("node_runtime_bracketed_residual")

        if va in DEC11_SCOPE_ANCHORS:
            label = f"scope_anchor:{DEC11_SCOPE_ANCHORS[va]}"
        elif in_r:
            label = reg_nr[va]["label"]
        elif in_c:
            label = "closure:" + ",".join(closure_fdes[va]["source_files"])
        elif in_s:
            label = "src_cited:" + ",".join(sorted(src_cited[va]))[:100]
        else:
            label = "node_runtime_bracketed_uncompared_fde"
        label = label.replace("\t", " ").replace("\n", " ")

        for callee in _scan_e8_calls(image, va, end, fde_starts):
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_c)}\t{int(in_r)}\t{int(in_s)}\t{int(in_b)}\t{int(non_c)}\t{';'.join(cats)}\t{label}"
        )
        entries.append((va, end, size, in_c, in_r, in_s, in_b))

    scope_checks = {f"{name}_{hex(va)}": va in union_set for va, name in DEC11_SCOPE_ANCHORS.items()}
    if not all(scope_checks.values()):
        raise ValueError(f"Dec 11 scope anchor check failed: {scope_checks}")

    tsv_text = "\n".join(rows_tsv) + "\n"
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "node-runtime",
        "issue": 3927,
        "target_binary": {
            "path": TARGET_REL,
            "size": len(raw_bytes),
            "sha256": TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
        },
        "source_counts": {
            "closure_source_files": len(cl["observed_source_files"]),
            "closure_locations": cl["location_count"],
            "closure_fdes": len(closure_fdes),
            "registered_node_runtime_windows": len(reg_nr),
            "registered_extent_mismatch_windows": len(extent_mismatch_vas),
            "src_cited_and_scope_fdes": len(src_cited),
            "node_runtime_bracketed_residual_fdes": len(bracketed),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": sum(e[2] for e in entries),
            "non_closure_fdes": non_closure_count,
        },
        "extent_mismatch_windows_at_snapshot": extent_mismatch_vas,
        "cross_component_closure_fdes": cross_comp_closure,
        "dec11_scope_anchor_checks": scope_checks,
        "rodata_literals": rodata_literals,
        "rodata_tables": rodata_tables,
        "instruction_anchors": instruction_anchors,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "note": (
                "Unifies the 99-FDE non-consensus node/src closure (21/21 files, 342/342 Locations), "
                "all registered node-runtime byte-windows, all non-panicking FDEs cited across the "
                "15 node-runtime implementation crates plus authenticated runtime-entry/CLI/startup/"
                "loop/gossip/stream/visor-handoff entrypoints, and all strictly node-runtime-bracketed "
                "residual FDEs. total_function_windows for identity stays null pending uncompared "
                "outbound callee attribution."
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
        raise ValueError(f"required VAs missing from unified node-runtime inventory: {len(missing)}")

    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal corrupted at {lit['va']}")
    for tbl in records["rodata_tables"]:
        va = int(tbl["va"], 16)
        want = bytes.fromhex(tbl["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata table corrupted at {tbl['va']}")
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

    # Control 3: tampered rodata table (NodePort 7-arm jump table)
    bad_rec = copy.deepcopy(records)
    h = bad_rec["rodata_tables"][0]["hex"]
    bad_rec["rodata_tables"][0]["hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, required_vas)
        raise AssertionError("control 3 accepted tampered rodata table")
    except ValueError:
        passed.append("tampered_rodata_table")

    # Control 4: dropped non-panicking runtime entry main (0x2cef8f0)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x2cef8f0\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, required_vas)
        raise AssertionError("control 4 accepted dropped non-panicking main entrypoint")
    except ValueError:
        passed.append("dropped_nonpanic_runtime_entry_main")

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
    _, _, closure_fdes, reg_nr, _, _, _ = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = set(closure_fdes) | set(DEC11_SCOPE_ANCHORS) | (set(reg_nr) & committed_vas)

    validate_records(committed_rec, committed_tsv, fde_map, image, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_fdes"] != live_rec["source_counts"]["closure_fdes"]:
            raise ValueError("closure_fdes count drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required)
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"closure={sc['closure_fdes']}, registered={sc['registered_node_runtime_windows']}, "
            f"src_and_scope={sc['src_cited_and_scope_fdes']}, bracketed={sc['node_runtime_bracketed_residual_fdes']}, "
            f"non_closure={sc['non_closure_fdes']}, "
            f"controls={len(controls)}/5 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
