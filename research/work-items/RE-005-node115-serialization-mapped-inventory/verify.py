#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-005-node115-serialization-mapped-inventory.

Unifies all binary-backed `serialization` (z_forks/bincode-fork + wire codecs) inventories for
Linux x86-64 node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. the 19-FDE bincode_fork CGU 0x1607c70..0x1609aaa (7,575 B) and its data tables
     (13 IntegerType names, 18-arm DecodeError jump table, vtable and jemalloc sdallocx GOT),
  2. the 4 varint slow-path FDEs, the wave-2 varint_encode_u64 FDE and the 2 excluded
     <[u64; 4] as Decode>::decode FDEs,
  3. the 100 cross-CGU FDEs whose panic Locations point into z_forks/bincode-fork
     (11 serialization-owned standalone + 89 caller-crate composite monomorphizations),
  4. all registered `serialization` byte-windows,
  5. FDEs attributed only to `serialization` by RE-001 location ownership,
  6. FDEs cited by address in the serialization implementation crates, and
  7. uncompared FDEs strictly bracketed between consecutive serialization FDEs.

Every FDE is checked against artifacts/node/115/hl-node .eh_frame; negative controls are run.
The binary is parsed as data and never executed.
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

CROSS_CGU = ROOT / "research/work-items/RE-005-node115-bincode-fork-cross-cgu-identity/records.json"
OWNERSHIP_DIR = ROOT / "research/work-items/RE-001-node115-fde-component-ownership"
OWNERSHIP_PY = OWNERSHIP_DIR / "ownership.py"
LOCATION_TSV = OWNERSHIP_DIR / "location-functions.tsv"
COMPONENTS_JSON = ROOT / "research/components.json"

CGU_START, CGU_END = 0x1607C70, 0x1609AAA
CGU_FDES, CGU_BYTES = 19, 7575
VARINT_SLOW = {0x5822490: 293, 0x58225C0: 316, 0x5822700: 14, 0x5822710: 316}
VARINT_WAVE2 = {0x29360E0: 155}
U64X4_EXCLUDED = {0x2CD7D90: 540, 0x5821540: 479}
READINESS_RESIDUALS = (0x5821720, 0x5821940, 0x5821AA0)

INTEGER_TYPES = ["U8", "U16", "U32", "U64", "U128", "Usize", "I8", "I16", "I32", "I64", "I128", "Isize", "Reserved"]
INTEGER_TYPE_PTRS_VA, INTEGER_TYPE_LENS_VA = 0x6403308, 0x46AA30
DECODE_ERROR_TABLE_VA = 0x46A86C
DECODE_ERROR_ARMS = [
    0x16087C8, 0x1608B9E, 0x1608A2A, 0x1608ABA, 0x1608902, 0x1608C29,
    0x1608D13, 0x1608B37, 0x1608E22, 0x16089BD, 0x1608DBA, 0x16088B3,
    0x1608950, 0x1608CC7, 0x1608873, 0x1608A46, 0x1608817, 0x1608BC4,
]
VTABLE_RELOCS = {0x64032C8: 0x1609960, 0x64DF4A0: 0x635DE30}

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_sermap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_sermap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _va(x) -> int:
    if isinstance(x, (bool, float)):
        raise ValueError("_va address must be int or hex string")
    return int(x, 16) if isinstance(x, str) else int(x)


def _scan_e8_calls(image, start: int, end: int, fde_starts: set[int]) -> list[int]:
    off = image.offset(start)
    code = image.data[off : off + (end - start)]
    callees: set[int] = set()
    for i in range(len(code) - 4):
        if code[i] == 0xE8:
            rel = struct.unpack_from("<i", code, i + 1)[0]
            tgt = start + i + 5 + rel
            if tgt in fde_starts:
                callees.add(tgt)
    return sorted(callees)


def read_data_tables(image) -> dict:
    """Read the bincode_fork data tables from the target (observations, not expectations)."""
    d = image.data
    names = []
    for i in range(len(INTEGER_TYPES)):
        ptr = image.relative.get(INTEGER_TYPE_PTRS_VA + 8 * i)
        ln = struct.unpack_from("<Q", d, image.offset(INTEGER_TYPE_LENS_VA + 8 * i))[0]
        if ptr is None:
            raise ValueError(f"missing relative relocation for IntegerType[{i}]")
        o = image.offset(ptr)
        names.append(d[o : o + ln].decode("ascii"))
    arms = []
    for i in range(len(DECODE_ERROR_ARMS)):
        rel = struct.unpack_from("<i", d, image.offset(DECODE_ERROR_TABLE_VA + 4 * i))[0]
        arms.append(DECODE_ERROR_TABLE_VA + rel)
    relocs = {hex(k): hex(image.relative.get(k, 0)) for k in VTABLE_RELOCS}
    return {
        "integer_type_names": names,
        "integer_type_ptrs_va": hex(INTEGER_TYPE_PTRS_VA),
        "integer_type_lens_va": hex(INTEGER_TYPE_LENS_VA),
        "decode_error_jump_table_va": hex(DECODE_ERROR_TABLE_VA),
        "decode_error_arms": [hex(a) for a in arms],
        "relative_relocations": relocs,
    }


def check_data_tables(tables: dict, image) -> None:
    """Re-read the target and require equality with the record and with the expected constants."""
    live = read_data_tables(image)
    if live != tables:
        raise ValueError("data tables differ from the target")
    if tables["integer_type_names"] != INTEGER_TYPES:
        raise ValueError("IntegerType name table is not the 13 expected tags")
    if [int(a, 16) for a in tables["decode_error_arms"]] != DECODE_ERROR_ARMS:
        raise ValueError("DecodeError jump table is not the 18 expected arms")
    for k, v in VTABLE_RELOCS.items():
        if int(tables["relative_relocations"][hex(k)], 16) != v:
            raise ValueError(f"relocation {hex(k)} does not bind {hex(v)}")


def _collect_sources(fde_map: dict[int, int]):
    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_ser: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "serialization":
            reg_ser[w["start"]] = {"id": w["id"], "end": w["end"], "label": w.get("label", ""), "evidence": w.get("evidence", "")}

    cgu = {s: e for s, e in fde_map.items() if CGU_START <= s < CGU_END}

    cc = json.loads(CROSS_CGU.read_text())
    partition = {}
    for r in cc["cross_cgu_location_100_partition"]["fdes"]:
        partition[_va(r["start"])] = {"end": _va(r["end"]), "owner": r["owner"], "category": r["category"]}
    cross_matched = {_va(w["start"]): _va(w["end"]) for w in cc["windows"]}

    loc_only: dict[int, str] = {}
    with LOCATION_TSV.open() as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            if row["components"] == "serialization":
                loc_only[int(row["start_va"], 16)] = row["end_va"]

    comps = json.loads(COMPONENTS_JSON.read_text())
    paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "serialization")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in paths:
        base = ROOT / p_rel
        if not base.exists():
            continue
        for f in base.rglob("*.rs"):
            if "/vendor/" in f.as_posix() or "/target/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "serialization"):
                    src_cited[va].add(rel_f)

    sorted_fdes = sorted(fde_map)
    known = set(reg_ser) | set(cgu) | set(VARINT_SLOW) | set(VARINT_WAVE2) | set(U64X4_EXCLUDED)
    known |= {v for v, r in partition.items() if r["owner"] == "serialization"} | set(cross_matched) | set(loc_only) | set(src_cited)
    bracketed: set[int] = set()
    prev_owner = None
    run: list[int] = []
    for va in sorted_fdes:
        owner = "serialization" if va in known else va_to_comp.get(va)
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "serialization" and owner == "serialization" and run:
                bracketed.update(run)
            run = []
            prev_owner = owner
    return {
        "reg_ser": reg_ser, "cgu": cgu, "partition": partition, "cross_matched": cross_matched,
        "loc_only": loc_only, "src_cited": src_cited, "bracketed": bracketed, "va_to_comp": va_to_comp,
    }


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    if hashlib.sha256(raw_bytes).hexdigest() != TARGET_SHA256:
        raise ValueError("target sha256 mismatch")
    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map)
    s = _collect_sources(fde_map)
    reg_ser, cgu, partition = s["reg_ser"], s["cgu"], s["partition"]
    va_to_comp = s["va_to_comp"]

    if len(cgu) != CGU_FDES or sum(e - a for a, e in cgu.items()) != CGU_BYTES:
        raise ValueError("bincode_fork CGU is not 19 FDEs / 7,575 B")
    for group in (VARINT_SLOW, VARINT_WAVE2, U64X4_EXCLUDED):
        for va, n in group.items():
            if fde_map.get(va) != va + n:
                raise ValueError(f"fixed FDE extent mismatch at {hex(va)}")
    for va in READINESS_RESIDUALS:
        if va not in reg_ser:
            raise ValueError(f"readiness residual {hex(va)} not registered as serialization")
    for va, r in reg_ser.items():
        if fde_map.get(va) != r["end"]:
            raise ValueError(f"registered window extent mismatch at {hex(va)}")
    for va, r in partition.items():
        if fde_map.get(va) != r["end"]:
            raise ValueError(f"partition FDE extent mismatch at {hex(va)}")
    for va, e in s["cross_matched"].items():
        if fde_map.get(va) != e:
            raise ValueError(f"cross-CGU window extent mismatch at {hex(va)}")
    tables = read_data_tables(image)
    check_data_tables(tables, image)

    owned_partition = {v for v, r in partition.items() if r["owner"] == "serialization"}
    boundary_partition = {v for v, r in partition.items() if r["owner"] != "serialization"}
    owned = (set(reg_ser) | set(cgu) | set(VARINT_SLOW) | set(VARINT_WAVE2) | set(U64X4_EXCLUDED)
             | owned_partition | set(s["cross_matched"]) | set(s["loc_only"]) | set(s["src_cited"]) | s["bracketed"])
    union_vas = sorted(owned | boundary_partition)

    rows = ["start_va\tend_va\tsize\tscope\tin_registry\tin_cgu\tin_varint\tin_partition\tin_cross_matched\tin_loc_only\tin_src_cited\tin_bracket\tlabel"]
    entries = []
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    union_set = set(union_vas)
    for va in union_vas:
        end = fde_map[va]
        flags = {
            "reg": va in reg_ser,
            "cgu": va in cgu,
            "var": va in VARINT_SLOW or va in VARINT_WAVE2 or va in U64X4_EXCLUDED,
            "part": va in partition,
            "xm": va in s["cross_matched"],
            "loc": va in s["loc_only"],
            "src": va in s["src_cited"],
            "br": va in s["bracketed"],
        }
        other = va_to_comp.get(va)
        if other not in (None, "serialization"):
            scope = f"registered_elsewhere:{other}"
        elif va in boundary_partition and va not in owned:
            scope = "caller_crate_composite_boundary"
        else:
            scope = "serialization"
        if va in reg_ser:
            label = reg_ser[va]["label"]
        elif va in cgu:
            label = "bincode_fork CGU 0x1607c70..0x1609aaa"
        elif va in VARINT_SLOW:
            label = "bincode::varint slow path"
        elif va in VARINT_WAVE2:
            label = "bincode_fork::varint_encode_u64"
        elif va in U64X4_EXCLUDED:
            label = "<[u64; 4] as Decode>::decode (excluded from byte claims)"
        elif va in partition:
            label = f"cross-CGU {partition[va]['category']}"
        elif va in s["src_cited"]:
            label = "src_cited:" + ",".join(sorted(s["src_cited"][va]))[:100]
        elif va in s["loc_only"]:
            label = "RE-001 location-only serialization"
        else:
            label = "serialization_bracketed_uncompared_fde"
        label = label.replace("\t", " ").replace("\n", " ")
        for callee in _scan_e8_calls(image, va, end, fde_starts):
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)
        rows.append(
            f"{hex(va)}\t{hex(end)}\t{end - va}\t{scope}\t" + "\t".join(str(int(flags[k])) for k in ("reg", "cgu", "var", "part", "xm", "loc", "src", "br")) + f"\t{label}"
        )
        entries.append((va, end, end - va, scope))

    tsv = "\n".join(rows) + "\n"
    own_e = [e for e in entries if e[3] == "serialization"]
    bnd_e = [e for e in entries if e[3] == "caller_crate_composite_boundary"]
    other_e = [e for e in entries if e[3].startswith("registered_elsewhere:")]
    other_by_comp = collections.Counter(e[3].split(":", 1)[1] for e in other_e)
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "serialization",
        "issue": 3907,
        "target_binary": {"path": TARGET_REL, "size": len(raw_bytes), "sha256": TARGET_SHA256, "coordinate_system": "ELF virtual address"},
        "source_counts": {
            "registered_serialization_windows": len(reg_ser),
            "registered_serialization_bytes": sum(r["end"] - a for a, r in reg_ser.items()),
            "bincode_fork_cgu_fdes": len(cgu),
            "bincode_fork_cgu_bytes": sum(e - a for a, e in cgu.items()),
            "varint_slow_path_fdes": len(VARINT_SLOW),
            "varint_wave2_fdes": len(VARINT_WAVE2),
            "u64x4_excluded_fdes": len(U64X4_EXCLUDED),
            "cross_cgu_partition_fdes": len(partition),
            "cross_cgu_partition_serialization_owned": len(owned_partition),
            "cross_cgu_partition_caller_crate_composite": len(boundary_partition),
            "cross_cgu_matched_windows": len(s["cross_matched"]),
            "ownership_location_only_fdes": len(s["loc_only"]),
            "src_cited_fdes": len(s["src_cited"]),
            "bracketed_residual_fdes": len(s["bracketed"]),
            "serialization_owned_distinct_fdes": len(own_e),
            "serialization_owned_total_bytes": sum(e[2] for e in own_e),
            "caller_crate_composite_boundary_fdes": len(bnd_e),
            "caller_crate_composite_boundary_bytes": sum(e[2] for e in bnd_e),
            "registered_to_other_component_fdes": len(other_e),
            "registered_to_other_component_bytes": sum(e[2] for e in other_e),
            "registered_to_other_component_by_component": dict(sorted(other_by_comp.items())),
            "unified_distinct_fdes": len(entries),
            "unified_total_bytes": sum(e[2] for e in entries),
        },
        "readiness_residuals_registered": {hex(v): v in reg_ser for v in READINESS_RESIDUALS},
        "data_tables": tables,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "note": (
                "Unifies the 19-FDE bincode_fork CGU, the varint slow-path/wave-2/u64x4 FDEs, the 100 "
                "cross-CGU bincode_fork Location FDEs, all registered serialization windows, RE-001 "
                "location-only serialization FDEs, source-cited FDEs and strictly serialization-bracketed "
                "residual FDEs. The 89 caller-crate composite FDEs are listed as boundary rows. "
                "total_function_windows for identity stays null pending uncompared outbound callee attribution."
            ),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    return records, tsv


def validate_records(records: dict, tsv: str, fde_map: dict[int, int], image, required: set[int]) -> None:
    if records.get("target_binary", {}).get("sha256") != TARGET_SHA256:
        raise ValueError("target sha256 mismatch")
    if hashlib.sha256(tsv.encode()).hexdigest() != records.get("inventory_tsv_sha256"):
        raise ValueError("inventory.tsv sha256 drift")
    lines = tsv.splitlines()
    if len(lines) < 2:
        raise ValueError("empty inventory.tsv")
    seen: set[int] = set()
    for row in csv.DictReader(lines, delimiter="\t"):
        va, end, sz = int(row["start_va"], 16), int(row["end_va"], 16), int(row["size"])
        if va not in fde_map:
            raise ValueError(f"VA {hex(va)} not in #115 .eh_frame")
        if fde_map[va] != end or end - va != sz:
            raise ValueError(f"FDE extent mismatch at {hex(va)}")
        seen.add(va)
    if len(seen) != records["source_counts"]["unified_distinct_fdes"]:
        raise ValueError("unified_distinct_fdes count mismatch")
    missing = required - seen
    if missing:
        raise ValueError(f"required VAs missing from serialization inventory: {len(missing)}")
    check_data_tables(records["data_tables"], image)


def run_negative_controls(records: dict, tsv: str, fde_map: dict[int, int], image, required: set[int]) -> list[str]:
    passed = []
    lines = tsv.splitlines()

    def expect_reject(name, rec, text):
        try:
            validate_records(rec, text, fde_map, image, required)
        except ValueError:
            passed.append(name)
            return
        raise AssertionError(f"control {name} was accepted")

    def with_tsv(new_lines):
        text = "\n".join(new_lines) + "\n"
        rec = copy.deepcopy(records)
        rec["inventory_tsv_sha256"] = hashlib.sha256(text.encode()).hexdigest()
        return rec, text

    parts = lines[1].split("\t")
    parts[1] = hex(int(parts[1], 16) + 1)
    rec, text = with_tsv([lines[0], "\t".join(parts)] + lines[2:])
    expect_reject("corrupted_fde_end", rec, text)

    parts = lines[1].split("\t")
    parts[0] = "0xdeadbeef"
    rec, text = with_tsv([lines[0], "\t".join(parts)] + lines[2:])
    expect_reject("unknown_va_outside_eh_frame", rec, text)

    for name, va in (("dropped_varint_slow_path_fde", 0x5822490), ("dropped_cgu_fde", 0x1609960)):
        rec, text = with_tsv([lines[0]] + [ln for ln in lines[1:] if not ln.startswith(hex(va) + "\t")])
        rec["source_counts"]["unified_distinct_fdes"] -= 1
        expect_reject(name, rec, text)

    rec = copy.deepcopy(records)
    rec["data_tables"]["integer_type_names"][3] = "U65"
    expect_reject("tampered_integer_type_name", rec, tsv)

    rec = copy.deepcopy(records)
    rec["data_tables"]["decode_error_arms"][0] = hex(int(rec["data_tables"]["decode_error_arms"][0], 16) + 4)
    expect_reject("tampered_decode_error_arm", rec, tsv)

    rec = copy.deepcopy(records)
    rec["inventory_tsv_sha256"] = "0" * 64
    expect_reject("inventory_tsv_sha256_mismatch", rec, tsv)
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
    s = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = (set(s["cgu"]) | set(VARINT_SLOW) | set(VARINT_WAVE2) | set(U64X4_EXCLUDED) | set(READINESS_RESIDUALS)
                | {v for v, r in s["partition"].items() if r["owner"] == "serialization"} | (set(s["reg_ser"]) & committed_vas))
    validate_records(committed_rec, committed_tsv, fde_map, image, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["bincode_fork_cgu_fdes"] != live_rec["source_counts"]["bincode_fork_cgu_fdes"]:
            raise ValueError("CGU FDE count drift")
        controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required)
        sc = committed_rec["source_counts"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"serialization_owned={sc['serialization_owned_distinct_fdes']} ({sc['serialization_owned_total_bytes']:,} B), "
            f"caller_composite_boundary={sc['caller_crate_composite_boundary_fdes']} ({sc['caller_crate_composite_boundary_bytes']:,} B), "
            f"registered_elsewhere={sc['registered_to_other_component_fdes']} ({sc['registered_to_other_component_bytes']:,} B), "
            f"registered={sc['registered_serialization_windows']}, cgu={sc['bincode_fork_cgu_fdes']}, "
            f"bracketed={sc['bracketed_residual_fdes']}, data_tables=13 IntegerType+18 DecodeError arms, "
            f"controls={len(controls)}/7 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
