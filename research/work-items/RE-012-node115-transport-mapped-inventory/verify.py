#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-012-node115-transport-mapped-inventory.

Unifies and reconciles all binary-backed transport (net_utils / TCP framing / LZ4 /
IP admission / rate-limiting / ProfiledRwLock / channels / greeting & gossip wire codecs /
H2 & HTTP framing) inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):

  1. RE-012-node115-transport-net-utils-closure (all 12/12 net_utils/src/*.rs files,
     68/68 .data.rel.ro core::panic::Location structs verified directly via .rela.dyn,
     and all 62 referencing .eh_frame FDEs = 258,511 B), partitioned with ZERO inflation:
       - net_utils-owned Location FDEs (32 FDEs, 51,485 B)
       - formally excluded caller-inliners (30 FDEs, 207,026 B, including the 23,802 B
         node/src/evm_kvs.rs FDE at 0x2ad7140 cited in the Dec 11 review) recorded in
         excluded_caller_inliners.tsv.
  2. All live registered first-party transport byte-windows (147 matched FDEs, 69,463 B)
     plus all 7 registered transport extent-mismatch FDEs (26,899 B, explicitly tracked
     as unmatched-extent and never credited as matched bytes), covering non-panicking
     async polls, channel drops, LZ4/H2/HTTP kernels, serde Visitors/Debug, and codecs.
     Separately catalogs all 249 registered transport dependency-helper windows (61,529 B)
     in dependency_windows.tsv without inflating first-party counts.
  3. All non-panicking transport FDEs cited across all 19/19 transport implementation_paths
     crates (excluding sibling-registered and higher-level caller-crate FDEs), verifying
     Cargo.toml + Cargo.lock + zero crates.io registry entries for every crate.
  4. All strictly first-party transport-bracketed uncompared residual .eh_frame FDEs,
     plus .data.rel.ro vtable/fn-ptr slots (vtables.tsv), .rodata literals & f64 constants,
     .text instruction anchors, and static E8 call-graph edge classification.

Parses artifacts/node/115/hl-node directly (zero dependency on ignored work/index/),
keeps total_function_windows_for_identity strictly null for identity, and rejects 6/6
negative corruption controls in --self-test.
"""
from __future__ import annotations

import argparse
import bisect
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
EXCLUDED_TSV_PATH = HERE / "excluded_caller_inliners.tsv"
DEPENDENCY_TSV_PATH = HERE / "dependency_windows.tsv"
VTABLES_TSV_PATH = HERE / "vtables.tsv"

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CLOSURE_RECORDS = ROOT / "research/work-items/RE-012-node115-transport-net-utils-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

CALLER_PREFIXES = ("node/", "l1/", "visor/")
HEX_VA_RE = re.compile(r"0x([0-9a-fA-F]{6,8})\b")

# Key non-panicking and panicking domain anchors across all transport subsystems
DOMAIN_ANCHORS: dict[int, str] = {
    0x154CE40: "ip_admission:ip_registry_utc_cadence",
    0x4770F40: "ip_admission:ip_semaphore_permit_drop_or_acquire",
    0x47710E0: "ip_admission:ip_semaphore_periodic_report_60s",
    0x59DB700: "rate_limiter:rate_limiter_window_reset_a",
    0x59DB990: "rate_limiter:rate_limiter_window_reset_b",
    0x4772530: "rw_lock:profiled_rw_lock_action_factory_mm",
    0x4E44FD0: "rw_lock:maybe_block_in_place_0",
    0x4E47900: "rw_lock:maybe_block_in_place_base_u_inline",
    0x5649680: "rw_lock:profiled_rw_lock_write_thresholds_50ms_350ms",
    0x2CED6B0: "channel:bounded_channel_send_or_meter",
    0x5A35480: "channel:bounded_channel_unbounded_poll_a",
    0x5AB6DF0: "channel:bounded_channel_unbounded_poll_b",
    0x4781880: "tcp_telemetry:traffic_recorder_30s_report",
    0x4784E90: "tcp_telemetry:lz4_stats_300s_report",
    0x47855C0: "tcp_telemetry:lz4_stats_ratio_0_5_warn",
    0x4783180: "rate_limiter:alert_config_field_visitor",
    0x232B860: "wire_codec:abci_greeting_two_pass_encode",
    0x2B780D0: "tcp_stream:framed_stream_helper",
    0x2B782E0: "tcp_stream:framed_stream_connect",
    0x2B788E0: "tcp_read:listener_frame_read_poll_mm",
    0x2B7A290: "tcp_write:listener_greeting_write_poll_mm",
    0x5AB2680: "tcp_client:connect_poll_mm",
    0x5AB2E60: "tcp_client:write_poll_mm",
    0x5AB4390: "tcp_read:rpc_frame_read_poll_mm",
    0x5AB5BE0: "tcp_write:chunk_write_body_poll_mm",
    0x26FE940: "wire_codec:limited_decode_abci_greeting",
    0x26FF210: "wire_codec:limited_decode_gossip_response",
    0x26FF830: "wire_codec:limited_decode_evm_page",
    0x2700010: "wire_codec:limited_decode_tcp_greeting",
    0x27005E0: "wire_codec:limited_decode_consensus_msg",
    0x2700CC0: "wire_codec:shared_greeting_encode_wrapper",
    0x58619B0: "wire_codec:shared_write_encode_wrapper",
    0x4FC4E60: "tcp_admission:server_is_node_ip_predicate",
}

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_txmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_txmap"] = mod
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


def _scan_rip_locations(md, image, start: int, end: int, locs: dict[int, str]) -> list[str]:
    off = image.offset(start)
    code = image.data[off : off + (end - start)]
    refs: set[str] = set()
    import capstone

    for ins in md.disasm(code, start):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                tgt = ins.address + ins.size + op.mem.disp
                if tgt in locs:
                    refs.add(locs[tgt])
    return sorted(refs)


def _classify_domain(start: int, reg_win: dict | None, nu_files: list[str], cited_crates: list[str]) -> str:
    if start in DOMAIN_ANCHORS:
        return DOMAIN_ANCHORS[start].split(":", 1)[0]
    label = ((reg_win or {}).get("id", "") + " " + (reg_win or {}).get("label", "")).lower()
    joined_nu = " ".join(nu_files).lower()
    if "ip_semaphore" in joined_nu or "ip-config" in label or "-ip-" in label or "admission" in label:
        return "ip_admission"
    if "rate_limiter" in joined_nu or "-rate-" in label or "rate_config" in label:
        return "rate_limiter"
    if "rw_lock" in joined_nu or "rwlock" in label or "rw-observer" in label or "rw-tracking" in label:
        return "rw_lock"
    if "channel" in joined_nu or "channel" in label:
        return "channel"
    if "lz4" in joined_nu or "lz4" in label:
        return "lz4_codec"
    if "traffic_recorder" in joined_nu or "tcp-reports" in label or "tcp-timing" in label:
        return "tcp_telemetry"
    if "h2" in label or "hpack" in label or "http" in label or "header" in label:
        return "h2_http_framing"
    if "visitor" in label or "dbg" in label or "debug" in label or "ser3" in label or "wst" in label or "expecting" in label:
        return "serde_debug_visitor"
    if "greeting" in label or "gossip" in label or "limited-decode" in label or "encode" in label or "wire-sig" in label or "json-framing" in label:
        return "wire_codec"
    if "tcp" in joined_nu or "tcp" in label or "frame" in label or "chunk-write" in label or "stream" in label:
        return "tcp_framing_io"
    if "async_sleep_retry" in joined_nu:
        return "async_sleep_retry"
    if cited_crates:
        return "src_cited_transport"
    return "bracketed_residual"


def _verify_closure_data(image, closure: dict, locs: dict[int, str]) -> dict:
    live_nu_locs = {va: path for va, path in locs.items() if path.startswith("net_utils/src/")}
    expected_loc_count = int(closure["location_count"])
    if len(live_nu_locs) != expected_loc_count:
        raise ValueError(
            f"net_utils/src/* Location count mismatch: live={len(live_nu_locs)} expected={expected_loc_count}"
        )
    live_files = sorted(set(live_nu_locs.values()))
    expected_files = sorted(closure["observed_source_files"])
    if live_files != expected_files:
        raise ValueError(f"net_utils/src/* file set mismatch: live={live_files} expected={expected_files}")

    checked_locs = 0
    for src_file, entries in closure["locations_by_file"].items():
        for entry in entries:
            va = int(entry["va"], 16)
            if live_nu_locs.get(va) != src_file:
                raise ValueError(f"Location mismatch at {hex(va)}: got {live_nu_locs.get(va)} expected {src_file}")
            length, line, col = struct.unpack_from("<QII", image.data, image.offset(va) + 8)
            if length != len(src_file) or line != entry["line"] or col != entry["col"]:
                raise ValueError(
                    f"Location fields mismatch at {hex(va)}: ({length},{line},{col}) != ({len(src_file)},{entry['line']},{entry['col']})"
                )
            checked_locs += 1
    if checked_locs != expected_loc_count:
        raise ValueError(f"Checked Location count {checked_locs} != {expected_loc_count}")

    checked_lits = []
    for lit in closure["rodata_literals"]:
        va = int(lit["va"], 16)
        raw_bytes = lit["ascii"].encode("ascii")
        got = image.data[image.offset(va) : image.offset(va) + len(raw_bytes)]
        if got != raw_bytes:
            raise ValueError(f".rodata literal mismatch at {hex(va)}")
        checked_lits.append({"name": lit.get("name", ""), "va": hex(va), "ascii": lit["ascii"], "len": len(raw_bytes)})

    checked_f64 = []
    for c in closure["rodata_f64_constants"]:
        va = int(c["va"], 16)
        got_bits = struct.unpack_from("<Q", image.data, image.offset(va))[0]
        exp_bits = struct.unpack("<Q", struct.pack("<d", float(c["value"])))[0]
        if got_bits != exp_bits:
            raise ValueError(f".rodata f64 mismatch at {hex(va)}")
        checked_f64.append({"name": c.get("name", ""), "va": hex(va), "value": c["value"], "bits_hex": hex(got_bits)})

    checked_anchors = []
    for a in closure["instruction_anchors"]:
        va = int(a["va"], 16)
        exp_bytes = bytes.fromhex(a["hex"])
        got_bytes = image.data[image.offset(va) : image.offset(va) + len(exp_bytes)]
        if got_bytes != exp_bytes:
            raise ValueError(f".text anchor mismatch at {hex(va)}")
        checked_anchors.append({"name": a.get("name", ""), "va": hex(va), "hex": exp_bytes.hex(), "note": a.get("note", "")})

    return {
        "source_files_verified": len(live_files),
        "source_files": live_files,
        "locations_verified": checked_locs,
        "rodata_literals_verified": len(checked_lits),
        "rodata_literals": checked_lits,
        "rodata_f64_verified": len(checked_f64),
        "rodata_f64_constants": checked_f64,
        "instruction_anchors_verified": len(checked_anchors),
        "instruction_anchors": checked_anchors,
    }


def _check_implementation_crates(comp_entry: dict) -> list[dict]:
    results = []
    for rel in comp_entry["implementation_paths"]:
        cdir = ROOT / rel
        toml = cdir / "Cargo.toml"
        lock = cdir / "Cargo.lock"
        if not toml.is_file():
            raise ValueError(f"Missing Cargo.toml for transport implementation path: {rel}")
        if not lock.is_file():
            raise ValueError(f"Missing Cargo.lock for transport implementation path: {rel}")
        lock_txt = lock.read_text(encoding="utf-8")
        reg_hits = len(re.findall(r"registry\+https://github\.com/rust-lang/crates\.io-index", lock_txt))
        if reg_hits != 0:
            raise ValueError(f"Forbidden crates.io registry entry in {rel}/Cargo.lock ({reg_hits})")
        results.append({"path": rel, "has_cargo_toml": True, "has_cargo_lock": True, "crates_io_entries": 0})
    return results


def _format_tsv(rows: list[dict], fieldnames: list[str]) -> str:
    import io

    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fieldnames, delimiter="\t", lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def _parse_tsv(text: str) -> list[dict]:
    return list(csv.DictReader(text.splitlines(), delimiter="\t"))


def build_inventory() -> tuple[dict, str, str, str, str]:
    import capstone

    bin_path = ROOT / TARGET_REL
    raw = bin_path.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch: {actual_sha} != {TARGET_SHA256}")

    own = _load_ownership()
    image = own.Image(raw)
    fde_list = own.load_fdes(raw)
    fde_map = dict(fde_list)
    fde_starts = set(fde_map.keys())
    locs = image.locations()

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    comp_data = json.loads(COMPONENTS_JSON.read_text(encoding="utf-8"))
    comps_list = comp_data["components"]
    transport_comp = next(c for c in comps_list if c["id"] == "transport")
    crate_checks = _check_implementation_crates(transport_comp)

    closure = json.loads(CLOSURE_RECORDS.read_text(encoding="utf-8"))
    closure_data = _verify_closure_data(image, closure, locs)

    cov = byte_progress.load_coverage(ROOT, "research/byte-windows.json", comps_list)
    reg_by_start: dict[int, dict] = {}
    reg_fp_transport: dict[int, dict] = {}
    reg_dep_transport: dict[int, dict] = {}
    reg_mm_transport: dict[int, dict] = {}

    for w in cov["windows"]:
        if w.get("target") != "node115":
            continue
        reg_by_start[w["start"]] = w
        if w.get("component") == "transport":
            if fde_map.get(w["start"]) != w["end"]:
                raise ValueError(f"Registered transport window {w['id']} is not an exact .eh_frame FDE")
            if w.get("dependency"):
                reg_dep_transport[w["start"]] = w
            else:
                reg_fp_transport[w["start"]] = w

    for m in cov["extent_mismatches"]:
        if m.get("target") != "node115":
            continue
        reg_by_start[m["start"]] = m
        if m.get("component") == "transport":
            if fde_map.get(m["start"]) != m["end"]:
                raise ValueError(f"Extent-mismatch window {m['id']} is not an exact .eh_frame FDE")
            reg_mm_transport[m["start"]] = m

    # 1. Partition all 62 closure Location FDEs with zero inflation
    closure_owned: dict[int, list[str]] = {}
    excluded_callers: dict[int, dict] = {}

    for rec in closure["net_utils_src_fdes"]:
        s = int(rec["start"], 16)
        e = int(rec["end"], 16)
        if fde_map.get(s) != e:
            raise ValueError(f"Closure FDE mismatch at {hex(s)}")
        rw = reg_by_start.get(s)
        rc = rw["component"] if rw else None
        all_locs = _scan_rip_locations(md, image, s, e, locs)
        nu_locs = [p for p in all_locs if p.startswith("net_utils/")]
        caller_locs = [p for p in all_locs if p.startswith(CALLER_PREFIXES)]
        if not nu_locs:
            raise ValueError(f"Closure FDE {hex(s)} does not reference any net_utils/ Location")
        if rc and rc != "transport":
            excluded_callers[s] = {
                "start": hex(s),
                "end": hex(e),
                "size": e - s,
                "exclusion_reason": f"registered_sibling:{rc}",
                "sibling_window_id": rw["id"],
                "net_utils_locations": ";".join(nu_locs),
                "caller_locations": ";".join(caller_locs),
            }
        elif caller_locs and rc != "transport":
            excluded_callers[s] = {
                "start": hex(s),
                "end": hex(e),
                "size": e - s,
                "exclusion_reason": "caller_crate_inliner",
                "sibling_window_id": "",
                "net_utils_locations": ";".join(nu_locs),
                "caller_locations": ";".join(caller_locs),
            }
        else:
            closure_owned[s] = nu_locs

    # 2. Scan all 19 transport implementation_paths for cited #115 FDEs
    cited_map: dict[int, set[str]] = collections.defaultdict(set)
    for rel in transport_comp["implementation_paths"]:
        p = ROOT / rel
        for f in p.rglob("*"):
            if f.is_file() and f.suffix in (".rs", ".md", ".toml", ".tsv", ".json"):
                if "target" in f.parts:
                    continue
                txt = f.read_text(encoding="utf-8", errors="ignore")
                for m in HEX_VA_RE.finditer(txt):
                    va = int(m.group(1), 16)
                    if va in fde_map:
                        cited_map[va].add(rel)

    src_cited_owned: dict[int, list[str]] = {}
    src_cited_excluded_sibling = collections.Counter()
    src_cited_excluded_caller = 0
    for va, crates in sorted(cited_map.items()):
        rw = reg_by_start.get(va)
        if rw and rw.get("component") != "transport":
            src_cited_excluded_sibling[rw["component"]] += 1
            continue
        if rw and rw.get("component") == "transport" and rw.get("dependency"):
            continue
        if va in reg_fp_transport or va in reg_mm_transport or va in closure_owned:
            src_cited_owned[va] = sorted(crates)
            continue
        all_locs = _scan_rip_locations(md, image, va, fde_map[va], locs)
        if any(p.startswith(CALLER_PREFIXES) or p.startswith("base/") for p in all_locs):
            src_cited_excluded_caller += 1
            continue
        src_cited_owned[va] = sorted(crates)

    # 3. Strictly first-party transport-bracketed uncompared residual FDEs
    all_reg_starts = sorted(reg_by_start.keys())
    bracketed_fp: set[int] = set()
    for s, e in fde_list:
        if s in reg_by_start:
            continue
        idx = bisect.bisect_left(all_reg_starts, s)
        if 0 < idx < len(all_reg_starts):
            pr = reg_by_start[all_reg_starts[idx - 1]]
            nr = reg_by_start[all_reg_starts[idx]]
            if (
                pr.get("component") == "transport"
                and nr.get("component") == "transport"
                and not pr.get("dependency")
                and not nr.get("dependency")
            ):
                all_locs = _scan_rip_locations(md, image, s, e, locs)
                if not any(p.startswith(CALLER_PREFIXES) for p in all_locs):
                    bracketed_fp.add(s)

    # 4. Assemble unified first-party transport-owned FDE set
    unified_starts = sorted(
        set(reg_fp_transport.keys())
        | set(reg_mm_transport.keys())
        | set(closure_owned.keys())
        | set(src_cited_owned.keys())
        | bracketed_fp
    )
    unified_set = set(unified_starts)

    overlap = unified_set & set(excluded_callers.keys())
    if overlap:
        raise ValueError(f"Caller-inliner leaked into unified transport set: {[hex(x) for x in sorted(overlap)]}")
    missing_anchors = [hex(va) for va in sorted(DOMAIN_ANCHORS) if va not in unified_set]
    if missing_anchors:
        raise ValueError(f"Domain anchors missing from unified transport set: {missing_anchors}")

    # 5. Build inventory rows + E8 static call graph
    internal_edges = 0
    outbound_by_comp = collections.Counter()
    outbound_uncompared: set[int] = set()
    domain_counts = collections.Counter()
    inventory_rows: list[dict] = []

    for s in unified_starts:
        e = fde_map[s]
        sz = e - s
        off = image.offset(s)
        body_sha = hashlib.sha256(image.data[off : off + sz]).hexdigest()
        rw = reg_fp_transport.get(s) or reg_mm_transport.get(s)
        sources = []
        if s in closure_owned:
            sources.append("closure_location")
        if s in reg_fp_transport:
            sources.append("registered_fp")
        if s in reg_mm_transport:
            sources.append("registered_extent_mismatch")
        if s in src_cited_owned:
            sources.append("src_cited")
        if s in bracketed_fp:
            sources.append("bracketed_residual")

        if s in reg_fp_transport:
            reg_status = "raw_equal" if reg_fp_transport[s].get("raw_equal") else "relocation_qualified"
        elif s in reg_mm_transport:
            reg_status = "extent_mismatch"
        else:
            reg_status = "unregistered"

        nu_files = closure_owned.get(s, [])
        cited_crates = src_cited_owned.get(s, [])
        domain = _classify_domain(s, rw, nu_files, cited_crates)
        domain_counts[domain] += 1

        callees = _scan_e8_calls(image, s, e, fde_starts)
        for tgt in callees:
            if tgt in unified_set:
                internal_edges += 1
            elif tgt in reg_by_start:
                outbound_by_comp[reg_by_start[tgt]["component"]] += 1
            else:
                outbound_uncompared.add(tgt)

        inventory_rows.append(
            {
                "start": hex(s),
                "end": hex(e),
                "size": sz,
                "sha256": body_sha,
                "registration_status": reg_status,
                "window_id": rw["id"] if rw else "",
                "sources": ",".join(sources),
                "domain": domain,
                "anchor": DOMAIN_ANCHORS.get(s, ""),
                "net_utils_files": ";".join(nu_files),
                "cited_crates": ";".join(cited_crates),
                "e8_callees": len(callees),
            }
        )

    dep_rows = []
    dep_by_bucket = collections.Counter()
    for s in sorted(reg_dep_transport):
        w = reg_dep_transport[s]
        dep_by_bucket[w["dependency"]] += 1
        dep_rows.append(
            {
                "start": hex(s),
                "end": hex(w["end"]),
                "size": w["end"] - s,
                "dependency": w["dependency"],
                "window_id": w["id"],
                "raw_equal": str(bool(w.get("raw_equal"))).lower(),
            }
        )

    vtable_rows = []
    for place, tgt in sorted(image.relative.items()):
        if image.within(place, ".data.rel.ro") and tgt in unified_set:
            vtable_rows.append(
                {
                    "slot_va": hex(place),
                    "target_fde": hex(tgt),
                    "target_end": hex(fde_map[tgt]),
                    "window_id": (reg_fp_transport.get(tgt) or reg_mm_transport.get(tgt) or {}).get("id", ""),
                    "anchor": DOMAIN_ANCHORS.get(tgt, ""),
                }
            )

    excluded_rows = [excluded_callers[s] for s in sorted(excluded_callers)]

    inv_tsv = _format_tsv(
        inventory_rows,
        [
            "start",
            "end",
            "size",
            "sha256",
            "registration_status",
            "window_id",
            "sources",
            "domain",
            "anchor",
            "net_utils_files",
            "cited_crates",
            "e8_callees",
        ],
    )
    excl_tsv = _format_tsv(
        excluded_rows,
        ["start", "end", "size", "exclusion_reason", "sibling_window_id", "net_utils_locations", "caller_locations"],
    )
    dep_tsv = _format_tsv(dep_rows, ["start", "end", "size", "dependency", "window_id", "raw_equal"])
    vt_tsv = _format_tsv(vtable_rows, ["slot_va", "target_fde", "target_end", "window_id", "anchor"])

    summary = {
        "work_item": "RE-012-node115-transport-mapped-inventory",
        "component": "transport",
        "issue": 3911,
        "target_binary": {
            "path": TARGET_REL,
            "size_bytes": len(raw),
            "sha256": TARGET_SHA256,
        },
        "tsv_sha256": {
            "inventory.tsv": hashlib.sha256(inv_tsv.encode("utf-8")).hexdigest(),
            "excluded_caller_inliners.tsv": hashlib.sha256(excl_tsv.encode("utf-8")).hexdigest(),
            "dependency_windows.tsv": hashlib.sha256(dep_tsv.encode("utf-8")).hexdigest(),
            "vtables.tsv": hashlib.sha256(vt_tsv.encode("utf-8")).hexdigest(),
        },
        "total_elf_text_fdes": len(fde_list),
        "total_function_windows_for_identity": None,
        "unified_owned_fdes": len(inventory_rows),
        "unified_owned_bytes": sum(r["size"] for r in inventory_rows),
        "non_location_owned_fdes": sum(1 for r in inventory_rows if "closure_location" not in r["sources"]),
        "closure_reconciliation": {
            "total_closure_fdes": len(closure["net_utils_src_fdes"]),
            "total_closure_bytes": sum(int(r["end"], 16) - int(r["start"], 16) for r in closure["net_utils_src_fdes"]),
            "owned_location_fdes": len(closure_owned),
            "owned_location_bytes": sum(fde_map[s] - s for s in closure_owned),
            "excluded_caller_inliner_fdes": len(excluded_rows),
            "excluded_caller_inliner_bytes": sum(r["size"] for r in excluded_rows),
            "dec11_example_0x2ad7140_excluded": any(r["start"] == "0x2ad7140" for r in excluded_rows),
        },
        "registered_windows": {
            "first_party_matched_count": len(reg_fp_transport),
            "first_party_matched_bytes": sum(w["end"] - w["start"] for w in reg_fp_transport.values()),
            "first_party_raw_equal_count": sum(1 for w in reg_fp_transport.values() if w.get("raw_equal")),
            "first_party_extent_mismatch_count": len(reg_mm_transport),
            "first_party_extent_mismatch_bytes": sum(m["end"] - m["start"] for m in reg_mm_transport.values()),
            "extent_mismatch_ids": sorted(m["id"] for m in reg_mm_transport.values()),
            "dependency_helper_count": len(dep_rows),
            "dependency_helper_bytes": sum(r["size"] for r in dep_rows),
            "dependency_helper_by_bucket": dict(sorted(dep_by_bucket.items())),
        },
        "src_cited": {
            "implementation_crates_verified": len(crate_checks),
            "owned_cited_fdes": len(src_cited_owned),
            "excluded_sibling_registered": dict(sorted(src_cited_excluded_sibling.items())),
            "excluded_caller_inliners": src_cited_excluded_caller,
            "crates": crate_checks,
        },
        "bracketed_residuals": {
            "strict_fp_bracketed_count": len(bracketed_fp),
            "strict_fp_bracketed_bytes": sum(fde_map[s] - s for s in bracketed_fp),
        },
        "data_and_vtables": {
            **closure_data,
            "data_rel_ro_vtable_slots": len(vtable_rows),
            "data_rel_ro_vtable_unique_fdes": len({r["target_fde"] for r in vtable_rows}),
        },
        "domain_breakdown": dict(sorted(domain_counts.items())),
        "domain_anchors_verified": len(DOMAIN_ANCHORS),
        "call_graph_e8": {
            "internal_edges": internal_edges,
            "outbound_registered_edges_by_component": dict(sorted(outbound_by_comp.items())),
            "distinct_uncompared_outbound_callees": len(outbound_uncompared),
        },
    }
    return summary, inv_tsv, excl_tsv, dep_tsv, vt_tsv


def validate_committed(
    rec: dict,
    inv_tsv: str,
    excl_tsv: str,
    dep_tsv: str,
    vt_tsv: str,
    image,
    fde_map: dict[int, int],
    locs: dict[int, str],
    closure: dict,
) -> None:
    """Validate committed artifacts directly against immutable #115 ELF binary."""
    if rec.get("target_binary", {}).get("sha256") != TARGET_SHA256:
        raise ValueError("target_binary.sha256 mismatch")
    if rec.get("total_function_windows_for_identity") is not None:
        raise ValueError("total_function_windows_for_identity must remain null")

    # Verify TSV digests
    for name, txt in [
        ("inventory.tsv", inv_tsv),
        ("excluded_caller_inliners.tsv", excl_tsv),
        ("dependency_windows.tsv", dep_tsv),
        ("vtables.tsv", vt_tsv),
    ]:
        got = hashlib.sha256(txt.encode("utf-8")).hexdigest()
        if rec.get("tsv_sha256", {}).get(name) != got:
            raise ValueError(f"{name} sha256 mismatch: {got}")

    inv = _parse_tsv(inv_tsv)
    excl = _parse_tsv(excl_tsv)
    deps = _parse_tsv(dep_tsv)
    vtables = _parse_tsv(vt_tsv)

    # Verify every unified FDE against raw #115 .eh_frame & SHA-256
    inv_starts: set[int] = set()
    total_bytes = 0
    for r in inv:
        s = int(r["start"], 16)
        e = int(r["end"], 16)
        sz = int(r["size"])
        if s in inv_starts:
            raise ValueError(f"Duplicate FDE {hex(s)} in inventory.tsv")
        if fde_map.get(s) != e or (e - s) != sz:
            raise ValueError(f"FDE extent mismatch at {hex(s)}: recorded {hex(e)} ({sz}), live {hex(fde_map.get(s, 0))}")
        off = image.offset(s)
        live_sha = hashlib.sha256(image.data[off : off + sz]).hexdigest()
        if r["sha256"] != live_sha:
            raise ValueError(f"FDE body sha256 mismatch at {hex(s)}")
        inv_starts.add(s)
        total_bytes += sz

    if len(inv) != rec["unified_owned_fdes"] or total_bytes != rec["unified_owned_bytes"]:
        raise ValueError("Summary unified FDE count/bytes mismatch")

    # Verify every domain anchor is present
    for va in DOMAIN_ANCHORS:
        if va not in inv_starts:
            raise ValueError(f"Missing required transport domain anchor {hex(va)}")

    # Verify every excluded caller-inliner against raw .eh_frame & strict disjointness
    excl_starts: set[int] = set()
    for r in excl:
        s = int(r["start"], 16)
        e = int(r["end"], 16)
        if fde_map.get(s) != e:
            raise ValueError(f"Excluded FDE extent mismatch at {hex(s)}")
        if s in inv_starts:
            raise ValueError(f"Excluded caller-inliner {hex(s)} leaked into inventory.tsv")
        excl_starts.add(s)
    if 0x2AD7140 not in excl_starts:
        raise ValueError("Dec 11 caller-inliner 0x2ad7140 must be in excluded_caller_inliners.tsv")

    # Verify closure FDE partition completeness (62/62 = owned + excluded)
    cl_starts = {int(r["start"], 16) for r in closure["net_utils_src_fdes"]}
    if not cl_starts.issubset(inv_starts | excl_starts):
        raise ValueError("Not all 62 closure FDEs are accounted for in owned U excluded")

    # Verify every dependency window against raw .eh_frame
    for r in deps:
        s = int(r["start"], 16)
        e = int(r["end"], 16)
        if fde_map.get(s) != e:
            raise ValueError(f"Dependency window FDE extent mismatch at {hex(s)}")

    # Verify every vtable/fn-ptr slot against raw .rela.dyn in .data.rel.ro
    for r in vtables:
        slot = int(r["slot_va"], 16)
        tgt = int(r["target_fde"], 16)
        if not image.within(slot, ".data.rel.ro") or image.relative.get(slot) != tgt:
            raise ValueError(f"Vtable slot mismatch at {hex(slot)} -> {hex(tgt)}")
        if tgt not in inv_starts:
            raise ValueError(f"Vtable slot {hex(slot)} targets non-inventory FDE {hex(tgt)}")

    # Verify all 68 Locations, 11 .rodata literals, 5 .rodata f64 constants, 10 .text anchors
    _verify_closure_data(image, closure, locs)
    dv = rec["data_and_vtables"]
    for lit in dv["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        if image.data[image.offset(va) : image.offset(va) + len(want)] != want:
            raise ValueError(f"Committed .rodata literal corrupted at {lit['va']}")
    for c in dv["rodata_f64_constants"]:
        va = int(c["va"], 16)
        got = struct.unpack_from("<Q", image.data, image.offset(va))[0]
        if got != int(c["bits_hex"], 16):
            raise ValueError(f"Committed .rodata f64 corrupted at {c['va']}")
    for a in dv["instruction_anchors"]:
        va = int(a["va"], 16)
        want = bytes.fromhex(a["hex"])
        if image.data[image.offset(va) : image.offset(va) + len(want)] != want:
            raise ValueError(f"Committed .text anchor corrupted at {a['va']}")


def generate() -> None:
    summary, inv_tsv, excl_tsv, dep_tsv, vt_tsv = build_inventory()
    RECORDS_PATH.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    INVENTORY_TSV_PATH.write_text(inv_tsv, encoding="utf-8", newline="\n")
    EXCLUDED_TSV_PATH.write_text(excl_tsv, encoding="utf-8", newline="\n")
    DEPENDENCY_TSV_PATH.write_text(dep_tsv, encoding="utf-8", newline="\n")
    VTABLES_TSV_PATH.write_text(vt_tsv, encoding="utf-8", newline="\n")
    print(
        f"GENERATED: {summary['unified_owned_fdes']} unified transport FDEs ({summary['unified_owned_bytes']} B; "
        f"{summary['non_location_owned_fdes']} non-Location), "
        f"{summary['closure_reconciliation']['owned_location_fdes']} owned + "
        f"{summary['closure_reconciliation']['excluded_caller_inliner_fdes']} excluded caller-inliners "
        f"({summary['closure_reconciliation']['excluded_caller_inliner_bytes']} B), "
        f"{summary['registered_windows']['first_party_matched_count']} fp + "
        f"{summary['registered_windows']['first_party_extent_mismatch_count']} mm + "
        f"{summary['registered_windows']['dependency_helper_count']} dep helpers, "
        f"{summary['data_and_vtables']['data_rel_ro_vtable_slots']} vtable slots"
    )


def run_self_test() -> None:
    bin_path = ROOT / TARGET_REL
    raw = bin_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != TARGET_SHA256:
        raise ValueError("Target binary SHA-256 mismatch")

    own = _load_ownership()
    image = own.Image(raw)
    fde_map = dict(own.load_fdes(raw))
    locs = image.locations()
    closure = json.loads(CLOSURE_RECORDS.read_text(encoding="utf-8"))

    comp_data = json.loads(COMPONENTS_JSON.read_text(encoding="utf-8"))
    transport_comp = next(c for c in comp_data["components"] if c["id"] == "transport")
    _check_implementation_crates(transport_comp)

    rec = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    inv_tsv = INVENTORY_TSV_PATH.read_text(encoding="utf-8")
    excl_tsv = EXCLUDED_TSV_PATH.read_text(encoding="utf-8")
    dep_tsv = DEPENDENCY_TSV_PATH.read_text(encoding="utf-8")
    vt_tsv = VTABLES_TSV_PATH.read_text(encoding="utf-8")

    # Positive verification against immutable #115 ELF
    validate_committed(rec, inv_tsv, excl_tsv, dep_tsv, vt_tsv, image, fde_map, locs, closure)

    # 6 negative corruption controls
    controls = []

    # 1. Tampered target SHA-256
    c1 = copy.deepcopy(rec)
    c1["target_binary"]["sha256"] = "0" * 64
    controls.append(("tampered_target_sha256", c1, inv_tsv, excl_tsv, dep_tsv, vt_tsv))

    # 2. Tampered FDE end extent (with matching tsv sha256 so extent check itself catches it)
    inv_lines = inv_tsv.splitlines()
    p2 = inv_lines[1].split("\t")
    p2[1] = hex(int(p2[1], 16) + 1)
    bad_inv2 = "\n".join([inv_lines[0], "\t".join(p2)] + inv_lines[2:]) + "\n"
    c2 = copy.deepcopy(rec)
    c2["tsv_sha256"]["inventory.tsv"] = hashlib.sha256(bad_inv2.encode("utf-8")).hexdigest()
    controls.append(("tampered_fde_end_extent", c2, bad_inv2, excl_tsv, dep_tsv, vt_tsv))

    # 3. Tampered .rodata diagnostic literal
    c3 = copy.deepcopy(rec)
    c3["data_and_vtables"]["rodata_literals"][0]["ascii"] = "CORRUPTED_LITERAL"
    controls.append(("tampered_rodata_literal", c3, inv_tsv, excl_tsv, dep_tsv, vt_tsv))

    # 4. Tampered .data.rel.ro vtable slot target (with updated tsv sha256)
    vt_lines = vt_tsv.splitlines()
    p4 = vt_lines[1].split("\t")
    p4[1] = "0x1000000"
    bad_vt4 = "\n".join([vt_lines[0], "\t".join(p4)] + vt_lines[2:]) + "\n"
    c4 = copy.deepcopy(rec)
    c4["tsv_sha256"]["vtables.tsv"] = hashlib.sha256(bad_vt4.encode("utf-8")).hexdigest()
    controls.append(("tampered_vtable_slot_target", c4, inv_tsv, excl_tsv, dep_tsv, bad_vt4))

    # 5. Leaked caller-inliner 0x2ad7140 injected into owned inventory
    off_2ad = image.offset(0x2AD7140)
    sha_2ad = hashlib.sha256(image.data[off_2ad : off_2ad + 23802]).hexdigest()
    leaked_row = f"0x2ad7140\t0x2adce3a\t23802\t{sha_2ad}\tunregistered\t\tclosure_location\ttcp_framing_io\t\tnet_utils/src/tcp/read.rs\t\t0"
    bad_inv5 = inv_tsv + leaked_row + "\n"
    c5 = copy.deepcopy(rec)
    c5["unified_owned_fdes"] += 1
    c5["unified_owned_bytes"] += 23802
    c5["tsv_sha256"]["inventory.tsv"] = hashlib.sha256(bad_inv5.encode("utf-8")).hexdigest()
    controls.append(("leaked_caller_inliner_0x2ad7140", c5, bad_inv5, excl_tsv, dep_tsv, vt_tsv))

    # 6. Fabricated identity denominator inflation
    c6 = copy.deepcopy(rec)
    c6["total_function_windows_for_identity"] = rec["unified_owned_fdes"]
    controls.append(("fabricated_identity_denominator", c6, inv_tsv, excl_tsv, dep_tsv, vt_tsv))

    rejected = 0
    for name, r_mut, i_mut, e_mut, d_mut, v_mut in controls:
        try:
            validate_committed(r_mut, i_mut, e_mut, d_mut, v_mut, image, fde_map, locs, closure)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"Negative control {name} was NOT rejected!")

    print(
        f"PASS: transport mapped inventory verified directly against #115 ({TARGET_SHA256[:12]}): "
        f"{rec['unified_owned_fdes']} unified owned FDEs ({rec['unified_owned_bytes']:,} B; "
        f"{rec['non_location_owned_fdes']} non-Location), "
        f"{rec['closure_reconciliation']['owned_location_fdes']} owned + "
        f"{rec['closure_reconciliation']['excluded_caller_inliner_fdes']} excluded caller-inliners "
        f"({rec['closure_reconciliation']['excluded_caller_inliner_bytes']:,} B, incl. 0x2ad7140), "
        f"{rec['registered_windows']['first_party_matched_count']} fp + "
        f"{rec['registered_windows']['first_party_extent_mismatch_count']} mm + "
        f"{rec['registered_windows']['dependency_helper_count']} dep helpers, "
        f"{rec['data_and_vtables']['locations_verified']}/68 Locations, "
        f"{rec['data_and_vtables']['data_rel_ro_vtable_slots']} vtable slots, "
        f"{rejected}/{len(controls)} negative controls rejected."
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.generate:
        generate()
    elif args.self_test:
        run_self_test()
    else:
        run_self_test()


if __name__ == "__main__":
    main()
