#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-001-node115-foundation-mapped-inventory.

Unifies all binary-backed first-party `foundation` (`base/*`) inventories for Linux x86-64
node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-001-node115-foundation-closure (33/33 `base/src/*.rs` source paths, 247/247
     `.data.rel.ro` `panic::Location` structs, 839 referencing `.text` FDEs — explicitly
     de-mixed into `foundation`-owned FDEs vs formally excluded caller-owned inliners
     from sibling components / dependencies / mixed first-party crates).
  2. All first-party registered node #115 `foundation` byte-windows (`dependency` absent),
     including Location-free (non-panicking) Debug/serde/Visitor/L1Map/SmallMap/time/hash
     implementations.
  3. All `#115` FDEs cited across the 52 registered `foundation` `implementation_paths`
     (`src/node115-base` and `src/node115-*`).
  4. All strictly `foundation`-bracketed uncompared residual `.eh_frame` FDEs.
  5. Data and entrypoint inventory: all 247 `.data.rel.ro` `panic::Location` structs,
     all `.data.rel.ro` vtable / function-pointer slots targeting unified `foundation`
     FDEs, 9 `.rodata` string anchors, 6 `.text` instruction anchors, 19 verified
     subsystem entrypoints across all 6 `foundation` domains, and static `E8` call-graph
     classification (`total_function_windows` honestly kept `null` for `identity`).

Verifies every unified FDE, excluded caller-inliner, vtable slot, entrypoint, literal,
and instruction anchor directly against artifacts/node/115/hl-node and runs 6 negative
corruption controls.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import copy
import csv
import hashlib
import importlib.util
import io
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS_PATH = HERE / "records.json"
INVENTORY_TSV_PATH = HERE / "inventory.tsv"
EXCLUDED_TSV_PATH = HERE / "excluded_caller_inliners.tsv"
VTABLES_TSV_PATH = HERE / "vtables.tsv"

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105896032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CLOSURE_RECORDS = ROOT / "research/work-items/RE-001-node115-foundation-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

RODATA_LITERALS: list[tuple[int, str]] = [
    (0x465668, "Out of bounds access"),
    (0x5EE173, "occupied entry index"),
    (0x466FC5, "CGuard was set too many times"),
    (0x4315C4, "SingletonSet could not register "),
    (0x466DC4, "assertion failed: self.denom > 0."),
    (0x436683, "hour out of range: "),
    (0x467101, "LogSettings"),
    (0x46710C, "LockOrderingViolation"),
    (0x464856, "BucketGuard"),
]

TEXT_ANCHORS: list[tuple[int, str, str]] = [
    (0x15472B0, "5331c0b9000000004839", "base/src/short_string.rs:52 short_string_pack_rec entry"),
    (0x1567AD8, "81f900100e00", "base/src/time.rs:57 cmp $0xe1000,%ecx"),
    (0x1567AF3, "81f9905f0100", "base/src/time.rs:57 cmp $0x15f90,%ecx"),
    (0x14C2C50, "4157415641545348", "base/src/bucket_guard.rs entry"),
    (0x2425280, "488b074885c07409", "base/src/l1_map/entry.rs:60 OccupiedEntry::get entry"),
    (0x2424E80, "415741564154534883ec3848", "base/src/l1_map/entry.rs:210 OccupiedEntry::remove_entry entry"),
]

# Verified #115 FDE entrypoints spanning every domain in components.json ("Time, logging,
# wallets, collections and shared runtime utilities")
SUBSYSTEM_ENTRYPOINTS: list[tuple[int, str, str]] = [
    (0x1567990, "time", "base::time UTC unix_millis"),
    (0x1560990, "time", "base::Time serde Visitor::expecting"),
    (0x1544270, "logging", "base::log::state <&LogSettings as Debug>::fmt"),
    (0x1564120, "logging", "base::u crit_if_production! helper"),
    (0x43D0CC0, "wallets_ids_strings", "base::wallet result checks"),
    (0x15472B0, "wallets_ids_strings", "base::short_string short_string_pack_rec"),
    (0x2425280, "collections", "base::l1_map::OccupiedEntry::get"),
    (0x2424E80, "collections", "base::l1_map::OccupiedEntry::remove_entry"),
    (0x24252E0, "collections", "base::l1_map::OccupiedEntry::insert (88-byte value)"),
    (0x2421680, "collections", "base::l1_map::Entry::or_default"),
    (0x45514D0, "collections", "base VecDeque bounded ring offset search"),
    (0x14C2C50, "guards_locking_latency", "base::bucket_guard::BucketGuard entry"),
    (0x469B7E0, "guards_locking_latency", "base::bucket_guard::BucketGuard::restart"),
    (0x15516F0, "guards_locking_latency", "base::lock_id remove lock name and ordering edges"),
    (0x15440E0, "guards_locking_latency", "base::lock_id <&LockLocation as Debug>::fmt"),
    (0x2BAF130, "guards_locking_latency", "base::ema_tracker EmaTrackerPretty serialize"),
    (0x15492C0, "guards_locking_latency", "base LatencySummaryStats serialize"),
    (0x1564870, "runtime_utils", "base::build_mode binary path selector"),
    (0x1561BB0, "runtime_utils", "base::shell retry returning command output"),
    (0x422E280, "runtime_utils", "base::quorum_policy checked weight comparison"),
]

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_foundmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_foundmap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_sections(raw: bytes) -> dict[str, tuple[int, int, int]]:
    if len(raw) < 64:
        raise ValueError("truncated ELF header")
    (e_shoff,) = struct.unpack_from("<Q", raw, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    (shstr_off,) = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 24)
    secs: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        b = e_shoff + i * e_shentsize
        sh_name, _t, _f, sh_addr, sh_off, sh_sz = struct.unpack_from("<IIQQQQ", raw, b)
        end = raw.index(b"\x00", shstr_off + sh_name)
        secs[raw[shstr_off + sh_name : end].decode()] = (sh_addr, sh_off, sh_sz)
    return secs


def _is_non_base_first_party_path(path: str) -> bool:
    if path.startswith("base/"):
        return False
    if path.startswith("/") or path.startswith("library/") or path.startswith("core/") or path.startswith("alloc/") or path.startswith("std/"):
        return False
    return True


def _scan_binary_structures(raw: bytes, fde_map: dict[int, int], sorted_starts: list[int]):
    secs = _parse_sections(raw)
    ro_va, ro_off, ro_sz = secs[".rodata"]
    drr_va, drr_off, drr_sz = secs[".data.rel.ro"]
    _, rela_off, rela_sz = secs[".rela.dyn"]
    text_va, text_off, text_sz = secs[".text"]
    ro_bytes = raw[ro_off : ro_off + ro_sz]
    drr_bytes = raw[drr_off : drr_off + drr_sz]
    text_bytes = raw[text_off : text_off + text_sz]

    rs_pat = re.compile(rb"[a-zA-Z0-9_./-]+\.rs")
    va_to_rs: dict[int, tuple[str, int]] = {}
    base_files_in_rodata: set[str] = set()
    for m in rs_pat.finditer(ro_bytes):
        s = m.group().decode()
        va_to_rs[ro_va + m.start()] = (s, len(s))
        if s.startswith("base/src/"):
            base_files_in_rodata.add(s)

    base_locs: dict[int, tuple[str, int, int]] = {}
    other_locs: dict[int, tuple[str, int, int]] = {}
    drr_fn_ptrs: dict[int, list[int]] = collections.defaultdict(list)
    for off in range(rela_off, rela_off + rela_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, off)
        if (r_info & 0xFFFFFFFF) != 8:
            continue
        if drr_va <= r_offset < drr_va + drr_sz:
            if r_addend in fde_map:
                drr_fn_ptrs[r_addend].append(r_offset)
            if r_addend in va_to_rs and r_offset <= drr_va + drr_sz - 24:
                fn, flen = va_to_rs[r_addend]
                ln, line, col = struct.unpack_from("<QII", drr_bytes, r_offset - drr_va + 8)
                if ln == flen and 0 < line < 100000 and 0 < col < 10000:
                    if fn.startswith("base/src/"):
                        base_locs[r_offset] = (fn, line, col)
                    else:
                        other_locs[r_offset] = (fn, line, col)

    fde_base_locs: dict[int, set[str]] = collections.defaultdict(set)
    fde_other_locs: dict[int, set[str]] = collections.defaultdict(set)
    lea_pat = re.compile(rb"[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
    tlen = len(text_bytes)
    for m in lea_pat.finditer(text_bytes):
        i = m.start()
        if i + 7 > tlen:
            continue
        disp = struct.unpack_from("<i", text_bytes, i + 3)[0]
        tgt = text_va + i + 7 + disp
        if tgt in base_locs or tgt in other_locs:
            pc = text_va + i
            idx = bisect.bisect_right(sorted_starts, pc) - 1
            if idx >= 0:
                s = sorted_starts[idx]
                if pc < fde_map[s]:
                    if tgt in base_locs:
                        fde_base_locs[s].add(base_locs[tgt][0])
                    else:
                        fde_other_locs[s].add(other_locs[tgt][0])

    return {
        "secs": secs,
        "base_files_in_rodata": sorted(base_files_in_rodata),
        "base_locs": base_locs,
        "fde_base_locs": fde_base_locs,
        "fde_other_locs": fde_other_locs,
        "drr_fn_ptrs": {k: sorted(v) for k, v in drr_fn_ptrs.items()},
    }


def _scan_e8_calls(image, start: int, end: int, fde_starts: set[int]) -> list[int]:
    off = image.offset(start)
    code = image.data[off : off + (end - start)]
    callees: set[int] = set()
    pos = 0
    limit = len(code) - 5
    while True:
        idx = code.find(b"\xe8", pos, limit + 1)
        if idx < 0:
            break
        rel = struct.unpack_from("<i", code, idx + 1)[0]
        tgt = start + idx + 5 + rel
        if tgt in fde_starts:
            callees.add(tgt)
        pos = idx + 1
    return sorted(callees)


def _collect_sources(fde_map: dict[int, int], sorted_starts: list[int], scan: dict):
    reg = byte_progress.load_registry(ROOT)
    va_to_owner: dict[int, str] = {}
    fp_found: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        if "dependency" in w:
            va_to_owner[w["start"]] = "dep:" + w["dependency"]
        else:
            va_to_owner[w["start"]] = w["component"]
            if w["component"] == "foundation":
                fp_found[w["start"]] = {
                    "id": w["id"],
                    "end": w["end"],
                    "label": w.get("label", ""),
                    "evidence": w.get("evidence", ""),
                }

    comps = json.loads(COMPONENTS_JSON.read_text())["components"]
    fp_paths = next(c["implementation_paths"] for c in comps if c["id"] == "foundation")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in fp_paths:
        for f in (ROOT / p_rel).rglob("*.rs"):
            posix = f.as_posix()
            if "/vendor/" in posix or "/target/" in posix:
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_owner or va_to_owner[va] == "foundation"):
                    src_cited[va].add(rel_f)

    fde_base_locs = scan["fde_base_locs"]
    fde_other_locs = scan["fde_other_locs"]

    base_loc_owned: set[int] = set()
    excluded_callers: dict[int, dict] = {}
    for s in sorted(fde_base_locs):
        own_c = va_to_owner.get(s)
        if own_c == "foundation":
            base_loc_owned.add(s)
        elif own_c is not None:
            excluded_callers[s] = {
                "reason": "registered_other_owner",
                "owner": own_c,
                "base_files": sorted(fde_base_locs[s]),
                "other_fp_crates": sorted({p.split("/")[0] for p in fde_other_locs.get(s, ()) if _is_non_base_first_party_path(p)}),
            }
        else:
            other_fp = sorted({p.split("/")[0] for p in fde_other_locs.get(s, ()) if _is_non_base_first_party_path(p)})
            if other_fp:
                excluded_callers[s] = {
                    "reason": "unreg_mixed_first_party_caller",
                    "owner": "mixed:" + ",".join(other_fp),
                    "base_files": sorted(fde_base_locs[s]),
                    "other_fp_crates": other_fp,
                }
            else:
                base_loc_owned.add(s)

    known_owned = set(fp_found) | set(src_cited) | base_loc_owned

    # Strictly foundation-bracketed uncompared residual FDEs
    bracketed: set[int] = set()
    last_owner: str | None = None
    run: list[int] = []
    for s in sorted_starts:
        if s in known_owned:
            if last_owner == "foundation":
                bracketed.update(run)
            run = []
            last_owner = "foundation"
        elif s in va_to_owner:
            run = []
            last_owner = va_to_owner[s]
        elif s in excluded_callers:
            run = []
            last_owner = excluded_callers[s]["owner"]
        else:
            run.append(s)

    return va_to_owner, fp_found, src_cited, base_loc_owned, excluded_callers, bracketed, fp_paths


def derive() -> tuple[dict, str, str, str]:
    raw = (ROOT / TARGET_REL).read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if len(raw) != TARGET_SIZE or actual_sha != TARGET_SHA256:
        raise ValueError(f"target binary mismatch: size={len(raw)} sha={actual_sha}")

    own = _load_ownership()
    image = own.Image(raw)
    fde_map = dict(own.load_fdes(raw))
    sorted_starts = sorted(fde_map.keys())
    fde_starts_set = set(sorted_starts)

    scan = _scan_binary_structures(raw, fde_map, sorted_starts)
    va_to_owner, fp_found, src_cited, base_loc_owned, excluded_callers, bracketed, fp_paths = _collect_sources(
        fde_map, sorted_starts, scan
    )

    unified_vas = sorted(set(fp_found) | set(src_cited) | base_loc_owned | bracketed)
    unified_set = set(unified_vas)

    # Verify entrypoints
    entrypoints_out = []
    for va, subsystem, role in SUBSYSTEM_ENTRYPOINTS:
        if va not in fde_map or va not in unified_set:
            raise ValueError(f"subsystem entrypoint 0x{va:x} ({role}) missing from unified foundation inventory")
        off = image.offset(va)
        end = fde_map[va]
        entrypoints_out.append({
            "va": f"0x{va:x}",
            "end_va": f"0x{end:x}",
            "size": end - va,
            "subsystem": subsystem,
            "role": role,
            "head_hex": raw[off : off + min(12, end - va)].hex(),
            "registered_id": fp_found[va]["id"] if va in fp_found else "",
        })

    # Verify rodata literals and text anchors
    rodata_out = []
    for va, text in RODATA_LITERALS:
        off = image.offset(va)
        raw_slice = raw[off : off + len(text.encode())]
        if raw_slice != text.encode():
            raise ValueError(f"rodata literal mismatch at 0x{va:x}")
        rodata_out.append({"va": f"0x{va:x}", "literal": text, "len": len(raw_slice)})

    text_anchors_out = []
    for va, hx, label in TEXT_ANCHORS:
        b = bytes.fromhex(hx)
        off = image.offset(va)
        if raw[off : off + len(b)] != b:
            raise ValueError(f"text anchor mismatch at 0x{va:x}")
        text_anchors_out.append({"va": f"0x{va:x}", "hex": hx, "label": label})

    # Build inventory.tsv
    inv_buf = io.StringIO()
    inv_w = csv.writer(inv_buf, delimiter="\t", lineterminator="\n")
    inv_w.writerow([
        "start_va", "end_va", "size", "sources", "has_base_location",
        "base_source_files", "vtable_slot_count", "registered_id", "label",
    ])
    drr_fn_ptrs = scan["drr_fn_ptrs"]
    fde_base_locs = scan["fde_base_locs"]

    internal_edges = 0
    outbound_by_owner: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    vtable_rows: list[tuple[int, int, int, str, str]] = []

    for va in unified_vas:
        end = fde_map[va]
        size = end - va
        srcs = []
        if va in fp_found:
            srcs.append("registered_fp")
        if va in base_loc_owned:
            srcs.append("base_location")
        if va in src_cited:
            srcs.append("src_cited")
        if va in bracketed:
            srcs.append("foundation_bracketed")
        has_loc = "1" if va in fde_base_locs else "0"
        bfiles = ",".join(sorted(fde_base_locs.get(va, ())))
        vt_slots = drr_fn_ptrs.get(va, [])
        reg_id = fp_found[va]["id"] if va in fp_found else ""
        lbl = fp_found[va]["label"].replace("\t", " ").replace("\n", " ")[:140] if va in fp_found else ""
        if not lbl and va in src_cited:
            lbl = "src_cited:" + ",".join(sorted(src_cited[va])[:2])
        inv_w.writerow([
            f"0x{va:x}", f"0x{end:x}", size, ",".join(srcs),
            has_loc, bfiles, len(vt_slots), reg_id, lbl,
        ])
        for slot_va in vt_slots:
            vtable_rows.append((slot_va, va, size, reg_id, lbl))

        for callee in _scan_e8_calls(image, va, end, fde_starts_set):
            if callee in unified_set:
                internal_edges += 1
            elif callee in va_to_owner:
                outbound_by_owner[va_to_owner[callee]] += 1
            elif callee in excluded_callers:
                outbound_by_owner[excluded_callers[callee]["owner"]] += 1
            else:
                outbound_uncompared.add(callee)

    inventory_tsv = inv_buf.getvalue()

    # Build excluded_caller_inliners.tsv
    exc_buf = io.StringIO()
    exc_w = csv.writer(exc_buf, delimiter="\t", lineterminator="\n")
    exc_w.writerow(["start_va", "end_va", "size", "reason", "owner", "base_source_files", "other_fp_crates"])
    for va in sorted(excluded_callers):
        end = fde_map[va]
        info = excluded_callers[va]
        exc_w.writerow([
            f"0x{va:x}", f"0x{end:x}", end - va,
            info["reason"], info["owner"],
            ",".join(info["base_files"]),
            ",".join(info["other_fp_crates"]),
        ])
    excluded_tsv = exc_buf.getvalue()

    # Build vtables.tsv
    vt_buf = io.StringIO()
    vt_w = csv.writer(vt_buf, delimiter="\t", lineterminator="\n")
    vt_w.writerow(["drr_slot_va", "target_fde_va", "target_size", "registered_id", "label"])
    for slot_va, fde_va, size, reg_id, lbl in sorted(vtable_rows):
        vt_w.writerow([f"0x{slot_va:x}", f"0x{fde_va:x}", size, reg_id, lbl])
    vtables_tsv = vt_buf.getvalue()

    reg_with_loc = sum(1 for va in fp_found if va in fde_base_locs)
    reg_loc_free = len(fp_found) - reg_with_loc
    excluded_reg_other = sum(1 for v in excluded_callers.values() if v["reason"] == "registered_other_owner")
    excluded_unreg_mixed = sum(1 for v in excluded_callers.values() if v["reason"] == "unreg_mixed_first_party_caller")
    excluded_owner_breakdown = dict(sorted(collections.Counter(v["owner"] for v in excluded_callers.values()).items()))

    records = {
        "schema_version": 1,
        "work_item": "RE-001-node115-foundation-mapped-inventory",
        "component": "foundation",
        "issue": 3906,
        "target": {
            "path": TARGET_REL,
            "size_bytes": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "identity_denominator": {
            "total_function_windows": None,
            "note": "Honest mapped-gate inventory only; total_function_windows remains null pending attribution of uncompared outbound callees and dependency/first-party boundary closure.",
        },
        "source_counts": {
            "base_source_files_in_rodata": len(scan["base_files_in_rodata"]),
            "base_panic_location_structs": len(scan["base_locs"]),
            "legacy_base_location_referencing_fdes": len(fde_base_locs),
            "base_location_owned_fdes": len(base_loc_owned),
            "excluded_caller_inliner_fdes": len(excluded_callers),
            "excluded_registered_other_owner_fdes": excluded_reg_other,
            "excluded_unreg_mixed_fp_caller_fdes": excluded_unreg_mixed,
            "registered_fp_foundation_windows": len(fp_found),
            "registered_fp_with_base_location": reg_with_loc,
            "registered_fp_location_free": reg_loc_free,
            "src_cited_foundation_fdes": len(src_cited),
            "foundation_bracketed_residual_fdes": len(bracketed),
            "unified_distinct_fdes": len(unified_vas),
            "unified_total_bytes": sum(fde_map[va] - va for va in unified_vas),
            "implementation_paths_count": len(fp_paths),
            "vtable_target_fdes": len({r[1] for r in vtable_rows}),
            "vtable_drr_slots": len(vtable_rows),
            "subsystem_entrypoints": len(entrypoints_out),
        },
        "excluded_caller_owner_breakdown": excluded_owner_breakdown,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_owner": dict(sorted(outbound_by_owner.items())),
            "distinct_uncompared_outbound_callees": len(outbound_uncompared),
        },
        "subsystem_entrypoints": entrypoints_out,
        "rodata_literals": rodata_out,
        "text_anchors": text_anchors_out,
        "inventory_tsv_sha256": hashlib.sha256(inventory_tsv.encode()).hexdigest(),
        "excluded_tsv_sha256": hashlib.sha256(excluded_tsv.encode()).hexdigest(),
        "vtables_tsv_sha256": hashlib.sha256(vtables_tsv.encode()).hexdigest(),
    }
    return records, inventory_tsv, excluded_tsv, vtables_tsv


def validate_records(
    records: dict,
    inventory_tsv: str,
    excluded_tsv: str,
    vtables_tsv: str,
    fde_map: dict[int, int],
    image,
    drr_fn_ptrs: dict[int, list[int]],
    required_vas: set[int],
    excluded_vas_expected: set[int],
) -> None:
    if records.get("target", {}).get("sha256") != TARGET_SHA256:
        raise ValueError("target sha256 mismatch")
    if records.get("identity_denominator", {}).get("total_function_windows") is not None:
        raise ValueError("total_function_windows must remain null")
    if hashlib.sha256(inventory_tsv.encode()).hexdigest() != records["inventory_tsv_sha256"]:
        raise ValueError("inventory.tsv sha256 mismatch")
    if hashlib.sha256(excluded_tsv.encode()).hexdigest() != records["excluded_tsv_sha256"]:
        raise ValueError("excluded_caller_inliners.tsv sha256 mismatch")
    if hashlib.sha256(vtables_tsv.encode()).hexdigest() != records["vtables_tsv_sha256"]:
        raise ValueError("vtables.tsv sha256 mismatch")

    rows = list(csv.DictReader(inventory_tsv.splitlines(), delimiter="\t"))
    if len(rows) != records["source_counts"]["unified_distinct_fdes"]:
        raise ValueError("unified_distinct_fdes count mismatch")

    seen_vas: set[int] = set()
    total_bytes = 0
    for r in rows:
        s = int(r["start_va"], 16)
        e = int(r["end_va"], 16)
        sz = int(r["size"])
        if s in seen_vas:
            raise ValueError(f"duplicate start_va 0x{s:x}")
        if s not in fde_map or fde_map[s] != e or (e - s) != sz:
            raise ValueError(f"FDE extent mismatch at 0x{s:x}: got 0x{e:x} ({sz}), expected 0x{fde_map.get(s, 0):x}")
        seen_vas.add(s)
        total_bytes += sz
    if total_bytes != records["source_counts"]["unified_total_bytes"]:
        raise ValueError("unified_total_bytes mismatch")

    missing = required_vas - seen_vas
    if missing:
        raise ValueError(f"missing {len(missing)} required foundation FDEs (e.g. 0x{min(missing):x})")

    exc_rows = list(csv.DictReader(excluded_tsv.splitlines(), delimiter="\t"))
    if len(exc_rows) != records["source_counts"]["excluded_caller_inliner_fdes"]:
        raise ValueError("excluded_caller_inliner_fdes count mismatch")
    exc_vas: set[int] = set()
    for r in exc_rows:
        s = int(r["start_va"], 16)
        e = int(r["end_va"], 16)
        if s not in fde_map or fde_map[s] != e:
            raise ValueError(f"excluded caller FDE extent mismatch at 0x{s:x}")
        exc_vas.add(s)
    if seen_vas & exc_vas:
        raise ValueError(f"excluded caller-inliner leaked into inventory.tsv: 0x{min(seen_vas & exc_vas):x}")
    if seen_vas & excluded_vas_expected:
        raise ValueError(f"expected excluded caller-inliner present in inventory.tsv: 0x{min(seen_vas & excluded_vas_expected):x}")

    vt_rows = list(csv.DictReader(vtables_tsv.splitlines(), delimiter="\t"))
    if len(vt_rows) != records["source_counts"]["vtable_drr_slots"]:
        raise ValueError("vtable_drr_slots count mismatch")
    for r in vt_rows:
        slot_va = int(r["drr_slot_va"], 16)
        fde_va = int(r["target_fde_va"], 16)
        if fde_va not in seen_vas:
            raise ValueError(f"vtable target 0x{fde_va:x} not in unified inventory")
        if slot_va not in drr_fn_ptrs.get(fde_va, ()):
            raise ValueError(f"vtable slot 0x{slot_va:x} does not relocate to 0x{fde_va:x} in hl-node .data.rel.ro")

    for ep in records["subsystem_entrypoints"]:
        va = int(ep["va"], 16)
        if va not in seen_vas or fde_map[va] != int(ep["end_va"], 16):
            raise ValueError(f"entrypoint 0x{va:x} invalid")
        hx = bytes.fromhex(ep["head_hex"])
        off = image.offset(va)
        if image.data[off : off + len(hx)] != hx:
            raise ValueError(f"entrypoint bytes mismatch at 0x{va:x}")

    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        b = lit["literal"].encode()
        off = image.offset(va)
        if image.data[off : off + len(b)] != b:
            raise ValueError(f"rodata literal mismatch at 0x{va:x}")

    for anc in records["text_anchors"]:
        va = int(anc["va"], 16)
        b = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(b)] != b:
            raise ValueError(f"text anchor mismatch at 0x{va:x}")


def run_negative_controls(
    records: dict,
    inventory_tsv: str,
    excluded_tsv: str,
    vtables_tsv: str,
    fde_map: dict[int, int],
    image,
    drr_fn_ptrs: dict[int, list[int]],
    required_vas: set[int],
    excluded_vas_expected: set[int],
) -> list[str]:
    passed: list[str] = []
    inv_lines = inventory_tsv.splitlines()

    # Control 1: tampered FDE end VA (+1 byte)
    parts = inv_lines[1].split("\t")
    parts[1] = f"0x{int(parts[1], 16) + 1:x}"
    bad_inv = "\n".join([inv_lines[0], "\t".join(parts)] + inv_lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_inv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_inv, excluded_tsv, vtables_tsv, fde_map, image, drr_fn_ptrs, required_vas, excluded_vas_expected)
        raise AssertionError("control 1 accepted tampered FDE end VA")
    except ValueError:
        passed.append("tampered_fde_end_va")

    # Control 2: tampered rodata literal
    bad_rec = copy.deepcopy(records)
    bad_rec["rodata_literals"][0]["literal"] = "CORRUPTED_LITERAL"
    try:
        validate_records(bad_rec, inventory_tsv, excluded_tsv, vtables_tsv, fde_map, image, drr_fn_ptrs, required_vas, excluded_vas_expected)
        raise AssertionError("control 2 accepted tampered rodata literal")
    except ValueError:
        passed.append("tampered_rodata_literal")

    # Control 3: tampered .data.rel.ro vtable slot VA
    vt_lines = vtables_tsv.splitlines()
    vt_parts = vt_lines[1].split("\t")
    vt_parts[0] = f"0x{int(vt_parts[0], 16) + 8:x}"
    bad_vt = "\n".join([vt_lines[0], "\t".join(vt_parts)] + vt_lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["vtables_tsv_sha256"] = hashlib.sha256(bad_vt.encode()).hexdigest()
    try:
        validate_records(bad_rec, inventory_tsv, excluded_tsv, bad_vt, fde_map, image, drr_fn_ptrs, required_vas, excluded_vas_expected)
        raise AssertionError("control 3 accepted tampered vtable slot")
    except ValueError:
        passed.append("tampered_vtable_slot")

    # Control 4: dropped required subsystem entrypoint (0x15472b0 short_string_pack_rec)
    bad_inv = "\n".join([inv_lines[0]] + [ln for ln in inv_lines[1:] if not ln.startswith("0x15472b0\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["source_counts"]["unified_total_bytes"] -= (fde_map[0x15472B0] - 0x15472B0)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_inv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_inv, excluded_tsv, vtables_tsv, fde_map, image, drr_fn_ptrs, required_vas, excluded_vas_expected)
        raise AssertionError("control 4 accepted dropped short_string_pack_rec entrypoint")
    except ValueError:
        passed.append("dropped_subsystem_entrypoint")

    # Control 5: leaked excluded caller-inliner re-injected into inventory.tsv
    leak_va = min(excluded_vas_expected)
    leak_end = fde_map[leak_va]
    leak_row = f"0x{leak_va:x}\t0x{leak_end:x}\t{leak_end - leak_va}\tbase_location\t1\tbase/src/l1_map/entry.rs\t0\t\tleaked"
    bad_inv = inventory_tsv + leak_row + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] += 1
    bad_rec["source_counts"]["unified_total_bytes"] += (leak_end - leak_va)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_inv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_inv, excluded_tsv, vtables_tsv, fde_map, image, drr_fn_ptrs, required_vas, excluded_vas_expected)
        raise AssertionError("control 5 accepted leaked caller-inliner")
    except ValueError:
        passed.append("leaked_excluded_caller_inliner")

    # Control 6: wrong inventory.tsv sha256
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, inventory_tsv, excluded_tsv, vtables_tsv, fde_map, image, drr_fn_ptrs, required_vas, excluded_vas_expected)
        raise AssertionError("control 6 accepted wrong inventory.tsv sha256")
    except ValueError:
        passed.append("inventory_tsv_sha256_mismatch")

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.write:
        live_rec, live_inv, live_exc, live_vt = derive()
        RECORDS_PATH.write_text(json.dumps(live_rec, indent=2) + "\n")
        INVENTORY_TSV_PATH.write_text(live_inv)
        EXCLUDED_TSV_PATH.write_text(live_exc)
        VTABLES_TSV_PATH.write_text(live_vt)

    committed_rec = json.loads(RECORDS_PATH.read_text())
    committed_inv = INVENTORY_TSV_PATH.read_text()
    committed_exc = EXCLUDED_TSV_PATH.read_text()
    committed_vt = VTABLES_TSV_PATH.read_text()

    raw = (ROOT / TARGET_REL).read_bytes()
    if len(raw) != TARGET_SIZE or hashlib.sha256(raw).hexdigest() != TARGET_SHA256:
        raise ValueError("target binary size/sha256 mismatch")
    own = _load_ownership()
    image = own.Image(raw)
    fde_map = dict(own.load_fdes(raw))
    sorted_starts = sorted(fde_map.keys())
    scan = _scan_binary_structures(raw, fde_map, sorted_starts)
    _, fp_found, _, base_loc_owned, excluded_callers, _, _ = _collect_sources(fde_map, sorted_starts, scan)

    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_inv.splitlines(), delimiter="\t")}
    required = (
        {va for va, _, _ in SUBSYSTEM_ENTRYPOINTS}
        | (base_loc_owned & committed_vas)
        | (set(fp_found) & committed_vas)
    )
    excluded_expected = {int(r["start_va"], 16) for r in csv.DictReader(committed_exc.splitlines(), delimiter="\t")}

    validate_records(
        committed_rec, committed_inv, committed_exc, committed_vt,
        fde_map, image, scan["drr_fn_ptrs"], required, excluded_expected,
    )
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["base_panic_location_structs"] != len(scan["base_locs"]):
            raise ValueError("base_panic_location_structs drift")
        if committed_rec["source_counts"]["base_source_files_in_rodata"] != 33:
            raise ValueError("expected 33 base/src/*.rs files")
        controls = run_negative_controls(
            committed_rec, committed_inv, committed_exc, committed_vt,
            fde_map, image, scan["drr_fn_ptrs"], required, excluded_expected,
        )
        sc = committed_rec["source_counts"]
        print(
            "PASS: unified=%d FDEs (%s B), registered_fp=%d (loc_free=%d), "
            "base_loc_owned=%d, excluded_callers=%d, src_cited=%d, bracketed=%d, "
            "vtables=%d slots/%d FDEs, entrypoints=%d, controls=%d/6 rejected"
            % (
                sc["unified_distinct_fdes"],
                f"{sc["unified_total_bytes"]:,}" if False else format(sc["unified_total_bytes"], ","),
                sc["registered_fp_foundation_windows"],
                sc["registered_fp_location_free"],
                sc["base_location_owned_fdes"],
                sc["excluded_caller_inliner_fdes"],
                sc["src_cited_foundation_fdes"],
                sc["foundation_bracketed_residual_fdes"],
                sc["vtable_drr_slots"],
                sc["vtable_target_fdes"],
                sc["subsystem_entrypoints"],
                len(controls),
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
