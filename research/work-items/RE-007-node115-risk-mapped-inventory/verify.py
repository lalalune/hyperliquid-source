#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-007-node115-risk-mapped-inventory.

Unifies and reconciles every binary-backed `risk` (clearinghouse + spot_clearinghouse +
margin/oracle/liquidation) inventory for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. All 14 observed `l1/src/clearinghouse/*` & `l1/src/spot_clearinghouse/*` source files
     and all 82 `.data.rel.ro` panic `Location` structs verified directly via `.rela.dyn`
     + `.rodata` (no dependency on ignored `work/index/node-115-fde.tsv`).
  2. All 124 `RE-007-node115-risk-closure` FDEs (117 Location-referencing + 7 disjoint
     core business FDEs), cleanly separating owned `risk` FDEs from cross-component
     caller-inliners (e.g. `exchange`, `dex-registry`, `info-api`, `orderbook`, `evm`,
     `assets`, `abci`, `vaults`).
  3. All registered node #115 `risk` byte-windows from `byte_progress.load_registry(ROOT)`
     (including all non-panicking `risk` FDEs absent from the panic-Location census, with
     explicit honest accounting of any `extent-mismatch` windows).
  4. All strictly `risk`-bracketed residual `.eh_frame` FDEs (filtering out any residual
     carrying higher-level caller panic `Location`s) and all `#115` `.eh_frame` FDEs cited
     across the 59 `risk` crates in `research/components.json`.
  5. Explicit resolution of December 11 `review.json` open items:
     - `impl_outcome.rs` `0x3bf2be0` (`6,222 B`) verified and mapped in owned `risk` set.
     - `0x46ef710` (`14,879 B`, `<L1Error as Display>::fmt`) formally attributed to
       `action-wire` (`node115-fp-action-wire-display-46ef710`), not an unmapped
       `spot_dusting` function.
     - 3 `src/clearinghouse` dependency crates (`node115-oracle-named-admission`,
       `node115-outcome-account-projection`, `node115-outcome-fraction-scale`) verified
       under their owning components (`action-dispatch`, `exchange`) in `components.json`.
  6. Static `E8` call-graph review (internal edges, inbound caller components, outbound
     callees to sibling components + uncompared callees) and 6 negative corruption controls.
"""
from __future__ import annotations

import argparse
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
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CLOSURE_RECORDS = ROOT / "research/work-items/RE-007-node115-risk-closure/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress

# Higher-level caller source prefixes: functions referencing panic Locations in these
# files while inlining a risk check (e.g., oracle.rs bounds check) are caller-owned
# inliners belonging to sibling components, not risk-owned bodies.
CALLER_LOCATION_PREFIXES = (
    "l1/src/exchange/",
    "l1/src/dex_registry/",
    "info_server/",
    "l1/src/books.rs",
    "base/src/bucket_guard.rs",
    "l1/src/abci",
    "l1/src/evm",
    "l1/src/vault",
    "l1/src/bridge",
    "l1/src/staking",
    "l1/src/fees",
)

# Core non-panicking / key risk FDEs that MUST remain present in the unified owned inventory.
CORE_REQUIRED_RISK_FDES = {
    0x38B4E20: "MarginTable::first_tier",
    0x38B5300: "MarginTable::backstop_margin",
    0x38B54B0: "MarginTable::maintenance_margin",
    0x3C43150: "MarginTableStore::resolve",
    0x3BEB390: "UserState::margin_deficits",
    0x3BEB700: "UserState::available_margin",
    0x3BEB980: "UserState::cross_margin_totals",
    0x3BEBD70: "UserState::initial_shortfall",
    0x3BF2BE0: "SpotClearinghouse::impl_outcome",
    0x3BF5120: "SpotClearinghouse::validate_genesis_supply_and_hyperliquidity",
    0x3BFA400: "SpotClearinghouse::validate_token_genesis_update",
    0x3BFA810: "SpotClearinghouse::validate_hyperliquidity_genesis",
    0x3BFB650: "SpotClearinghouse::distribute_pro_rata",
    0x3BFD3C0: "SpotClearinghouse::apply_distribution_deltas",
    0x3D4E560: "SpotFillDeltaAccumulator::record_fill",
    0x3D5E540: "SpotClearinghouse::existing_token_balances",
    0x3DB4E40: "OracleKind::classify",
    0x366F900: "ReferenceOracle::evaluate",
    0x446B840: "Clearinghouse::position_rank",
    0x447C7D0: "Clearinghouse::update_leverage_gate",
    0x447E810: "Clearinghouse::isolated_margin_add",
    0x44831A0: "Clearinghouse::leverage_aggregate_update",
    0x448B800: "Position::margin_summary",
    0x44DCF80: "Clearinghouse::backstop_liquidation_allocation",
    0x469B990: "Position::margin_test",
}

CLEARINGHOUSE_DEP_CRATES = {
    "src/node115-oracle-named-admission": "action-dispatch",
    "src/node115-outcome-account-projection": "exchange",
    "src/node115-outcome-fraction-scale": "exchange",
}

HEX_ADDR_RE = re.compile(r"0x([0-9a-fA-F]{6,7})\b")


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_riskmap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_riskmap"] = mod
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


def _scan_location_refs(image, start: int, end: int, locs: dict[int, str], md) -> list[str]:
    off = image.offset(start)
    code = image.data[off : off + (end - start)]
    paths: set[str] = set()
    for ins in md.disasm(code, start):
        for op in ins.operands:
            if op.type == 3 and op.mem.base == 41:  # X86_OP_MEM, X86_REG_RIP
                tgt = ins.address + ins.size + op.mem.disp
                if tgt in locs:
                    paths.add(locs[tgt])
    return sorted(paths)


def _classify_subdomain(label: str, risk_loc_files: list[str]) -> str:
    low = (label + " " + " ".join(risk_loc_files)).lower()
    if "debug::fmt" in low or "display" in low or "_fmt_" in low:
        return "debug_display_fmt"
    if any(k in low for k in ("visit_str", "deserialize", "serialize", "rmp", "msgpack", "codec", "newtype-de", "question-json", "question-rmp")):
        return "serde_rmp_wire"
    if any(k in low for k in ("spot_clearinghouse", "spot-", "spot_", "genesis", "hyperliquidity", "hold-release", "hold-reserve", "try-hold", "keyed-refresh", "impl_outcome", "outcome")):
        return "spot_clearinghouse_and_outcomes"
    if any(k in low for k in ("oracle", "mark-collect", "price-list", "average-samples")):
        return "oracle_and_pricing"
    if any(k in low for k in ("margin", "deficit", "shortfall", "first-tier", "tier")):
        return "margin_tables_and_folds"
    if any(k in low for k in ("borrow", "lend", "question-template", "question-add", "question-entry")):
        return "borrow_lend_and_questions"
    if any(k in low for k in ("liquidat", "leverage", "position", "open-interest", "ntl", "notional", "clearinghouse", "rank", "portfolio", "scale-zero", "finite-ratio", "impl_first_dex", "cl_trait")):
        return "clearinghouse_positions_and_liquidation"
    if any(k in low for k in ("book-", "indexmap", "btree", "vecdeque")):
        return "book_and_collection_helpers"
    return "other_risk"


def _verify_all_82_locations(image, closure_locs: list[dict]) -> list[dict]:
    """Verify every one of the 82 .data.rel.ro panic Location structs against .rela.dyn + .rodata."""
    verified = []
    for loc in closure_locs:
        va = int(loc["va"], 16)
        if not image.within(va, ".data.rel.ro"):
            raise ValueError(f"Location {loc['va']} outside .data.rel.ro")
        if va not in image.relative:
            raise ValueError(f"Location {loc['va']} missing R_X86_64_RELATIVE entry")
        text_va = image.relative[va]
        if not image.within(text_va, ".rodata"):
            raise ValueError(f"Location {loc['va']} text {text_va:#x} outside .rodata")
        length, line, col = struct.unpack_from("<QII", image.data, image.offset(va) + 8)
        at = image.offset(text_va)
        path = image.data[at : at + length].decode("ascii")
        if (path, line, col) != (loc["file"], loc["line"], loc["col"]):
            raise ValueError(
                f"Location mismatch at {loc['va']}: got {(path, line, col)}, expected {(loc['file'], loc['line'], loc['col'])}"
            )
        verified.append({"va": loc["va"], "file": path, "line": line, "col": col})
    return verified


def _collect_sources(image, fdes: list[tuple[int, int]], fde_map: dict[int, int]):
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    locs = image.locations()

    closure = json.loads(CLOSURE_RECORDS.read_text())
    reg = byte_progress.load_registry(ROOT)
    reg_by_start: dict[int, dict] = {}
    reg_risk: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        s = w["start"]
        reg_by_start[s] = w
        if w.get("component") == "risk":
            reg_risk[s] = w

    # 1. Reconcile all 124 closure FDEs (117 location-referencing + 7 disjoint business FDEs).
    closure_loc_vas = {int(f["start"], 16) for f in closure["risk_location_fdes"]}
    closure_biz_by_va = {int(f["start"], 16): f for f in closure["risk_business_fdes"]}

    closure_owned: dict[int, dict] = {}
    excluded: dict[int, dict] = {}
    sibling_inliner_counts: collections.Counter[str] = collections.Counter()
    loc_census_owned = 0
    loc_census_sib = 0
    loc_census_unassigned = 0

    for va in sorted(closure_loc_vas | set(closure_biz_by_va)):
        if va not in fde_map:
            raise ValueError(f"closure FDE {va:#x} not in .eh_frame")
        end = fde_map[va]
        in_loc = va in closure_loc_vas
        in_biz = va in closure_biz_by_va
        rc = reg_by_start[va]["component"] if va in reg_by_start else None
        lpaths = _scan_location_refs(image, va, end, locs, md)
        caller_paths = [p for p in lpaths if p.startswith(CALLER_LOCATION_PREFIXES)]
        risk_paths = [p for p in lpaths if "clearinghouse/" in p or "spot_clearinghouse/" in p]

        if rc == "risk":
            closure_owned[va] = {
                "in_loc": in_loc,
                "in_biz": in_biz,
                "risk_paths": risk_paths,
                "role": closure_biz_by_va[va]["role"] if in_biz else "",
            }
            if in_loc:
                loc_census_owned += 1
        elif rc is not None:
            sibling_inliner_counts[rc] += 1
            if in_loc:
                loc_census_sib += 1
            excluded[va] = {
                "end": end,
                "size": end - va,
                "source": "closure_biz" if in_biz else "closure_loc",
                "reason": f"registered_sibling:{rc}",
                "sibling_component": rc,
                "window_id": reg_by_start[va]["id"],
                "caller_locations": caller_paths,
                "risk_locations": risk_paths,
            }
        elif caller_paths:
            if in_loc:
                loc_census_unassigned += 1
            excluded[va] = {
                "end": end,
                "size": end - va,
                "source": "closure_biz" if in_biz else "closure_loc",
                "reason": "unregistered_caller_inliner",
                "sibling_component": "unregistered_caller",
                "window_id": "",
                "caller_locations": caller_paths,
                "risk_locations": risk_paths,
            }
        else:
            closure_owned[va] = {
                "in_loc": in_loc,
                "in_biz": in_biz,
                "risk_paths": risk_paths,
                "role": closure_biz_by_va[va]["role"] if in_biz else "",
            }
            if in_loc:
                loc_census_owned += 1

    # 2. Strictly risk-bracketed residual FDEs (between consecutive registered risk windows).
    reg_indices = [(i, reg_by_start[s]["component"]) for i, (s, _) in enumerate(fdes) if s in reg_by_start]
    bracketed_owned: set[int] = set()
    bracketed_excluded = 0
    for k in range(len(reg_indices) - 1):
        i1, c1 = reg_indices[k]
        i2, c2 = reg_indices[k + 1]
        if c1 == "risk" and c2 == "risk" and i2 > i1 + 1:
            for j in range(i1 + 1, i2):
                s, e = fdes[j]
                lpaths = _scan_location_refs(image, s, e, locs, md)
                caller_paths = [p for p in lpaths if p.startswith(CALLER_LOCATION_PREFIXES)]
                if caller_paths:
                    bracketed_excluded += 1
                    excluded.setdefault(
                        s,
                        {
                            "end": e,
                            "size": e - s,
                            "source": "risk_bracketed_residual",
                            "reason": "bracketed_caller_inliner",
                            "sibling_component": "unregistered_caller",
                            "window_id": "",
                            "caller_locations": caller_paths,
                            "risk_locations": [p for p in lpaths if "clearinghouse/" in p or "spot_clearinghouse/" in p],
                        },
                    )
                else:
                    bracketed_owned.add(s)

    # 3. Cited #115 FDEs across all 59 risk implementation_paths in components.json.
    comps = json.loads(COMPONENTS_JSON.read_text())["components"]
    risk_comp = next(c for c in comps if c["id"] == "risk")
    dep_crate_owners = {}
    for c in comps:
        for rel in c.get("implementation_paths", []):
            if rel in CLEARINGHOUSE_DEP_CRATES:
                dep_crate_owners[rel] = c["id"]

    cited_owned: dict[int, list[str]] = {}
    cited_excluded = 0
    for rel in risk_comp["implementation_paths"]:
        base = ROOT / rel
        if not base.exists():
            continue
        files = list(base.rglob("*.rs")) + list(base.glob("README.md"))
        for fpath in files:
            if "target" in fpath.parts or "vendor" in fpath.parts:
                continue
            text = fpath.read_text(errors="ignore")
            for m in HEX_ADDR_RE.finditer(text):
                va = int(m.group(1), 16)
                if va not in fde_map:
                    continue
                rc = reg_by_start[va]["component"] if va in reg_by_start else None
                if rc is not None and rc != "risk":
                    continue
                if va in excluded:
                    continue
                if rc is None:
                    e = fde_map[va]
                    lpaths = _scan_location_refs(image, va, e, locs, md)
                    caller_paths = [p for p in lpaths if p.startswith(CALLER_LOCATION_PREFIXES)]
                    if caller_paths:
                        cited_excluded += 1
                        excluded[va] = {
                            "end": e,
                            "size": e - va,
                            "source": "src_cited",
                            "reason": "src_cited_caller_inliner",
                            "sibling_component": "unregistered_caller",
                            "window_id": "",
                            "caller_locations": caller_paths,
                            "risk_locations": [p for p in lpaths if "clearinghouse/" in p or "spot_clearinghouse/" in p],
                        }
                        continue
                cited_owned.setdefault(va, [])
                if rel not in cited_owned[va]:
                    cited_owned[va].append(rel)

    return {
        "closure": closure,
        "reg_by_start": reg_by_start,
        "reg_risk": reg_risk,
        "closure_loc_vas": closure_loc_vas,
        "closure_biz_by_va": closure_biz_by_va,
        "closure_owned": closure_owned,
        "excluded": excluded,
        "sibling_inliner_counts": dict(sorted(sibling_inliner_counts.items())),
        "loc_census_reconciliation": {
            "total_closure_location_fdes": len(closure_loc_vas),
            "owned_in_unified_risk": loc_census_owned,
            "registered_sibling_inliners_total": loc_census_sib,
            "registered_sibling_inliners_by_component": {
                k: v for k, v in sorted(sibling_inliner_counts.items())
                if any(
                    va in closure_loc_vas and info["sibling_component"] == k
                    for va, info in excluded.items()
                )
            },
            "unassigned_caller_inliners_excluded": loc_census_unassigned,
        },
        "bracketed_owned": bracketed_owned,
        "bracketed_excluded": bracketed_excluded,
        "cited_owned": cited_owned,
        "cited_excluded": cited_excluded,
        "risk_impl_paths_count": len(risk_comp["implementation_paths"]),
        "dep_crate_owners": dep_crate_owners,
    }


def derive() -> tuple[dict, str, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    image = own.Image(raw_bytes)
    fdes = own.load_fdes(raw_bytes)
    fde_map = dict(fdes)
    fde_starts = set(fde_map)

    src = _collect_sources(image, fdes, fde_map)
    closure = src["closure"]
    reg_by_start = src["reg_by_start"]
    reg_risk = src["reg_risk"]
    closure_owned = src["closure_owned"]
    bracketed_owned = src["bracketed_owned"]
    cited_owned = src["cited_owned"]
    excluded = src["excluded"]

    verified_locs = _verify_all_82_locations(image, closure["locations"])

    # Verify all 18 rodata literals, 7 rodata constants, 7 instruction anchors directly.
    for lit in closure["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")
    for cst in closure["rodata_constants"]:
        va = int(cst["va"], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant mismatch at {cst['va']}")
    for anc in closure["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")

    # Unified distinct owned risk FDEs.
    unified_vas = sorted(set(reg_risk) | set(closure_owned) | set(bracketed_owned) | set(cited_owned))
    unified_set = set(unified_vas)

    # Check 0x46ef710 resolution (Dec 11 open unknown).
    w_46ef710 = reg_by_start.get(0x46EF710)
    if not w_46ef710 or w_46ef710.get("component") != "action-wire":
        raise ValueError("0x46ef710 expected registered under action-wire")

    # Build inventory.tsv and static E8 call graph.
    subdomain_counts: collections.Counter[str] = collections.Counter()
    status_counts: collections.Counter[str] = collections.Counter()
    internal_edges = 0
    outbound_comp_edges: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    non_panicking_count = 0

    tsv_buf = io.StringIO()
    tw = csv.writer(tsv_buf, delimiter="\t", lineterminator="\n")
    tw.writerow([
        "start_va",
        "end_va",
        "size",
        "sources",
        "subdomain",
        "byte_window_status",
        "in_loc_census",
        "window_id",
        "e8_internal",
        "e8_outbound",
        "label_or_role",
    ])

    for va in unified_vas:
        end = fde_map[va]
        size = end - va
        srcs = []
        if va in reg_risk:
            srcs.append("registered_risk")
        if va in closure_owned:
            srcs.append("closure_biz" if closure_owned[va]["in_biz"] else "closure_loc")
        if va in cited_owned:
            srcs.append("src_cited")
        if va in bracketed_owned:
            srcs.append("risk_bracketed")

        in_loc = va in src["closure_loc_vas"]
        if not in_loc:
            non_panicking_count += 1

        w = reg_risk.get(va)
        if w is not None:
            wid = w["id"]
            cmode = w.get("comparison_mode", "offset-aligned")
            bstatus = "extent-mismatch" if cmode == "extent-mismatch" else "registered"
            label = w.get("label", "")
        else:
            wid = ""
            bstatus = "uncompared"
            label = (
                CORE_REQUIRED_RISK_FDES.get(va)
                or (closure_owned[va]["role"] if va in closure_owned and closure_owned[va]["role"] else "")
                or (",".join(cited_owned[va][:2]) if va in cited_owned else "")
            )

        risk_paths = closure_owned[va]["risk_paths"] if va in closure_owned else []
        sub = _classify_subdomain(label + " " + wid, risk_paths)
        subdomain_counts[sub] += 1
        status_counts[bstatus] += 1

        callees = _scan_e8_calls(image, va, end, fde_starts)
        n_int, n_out = 0, 0
        for c in callees:
            if c in unified_set:
                n_int += 1
                internal_edges += 1
            else:
                n_out += 1
                cw = reg_by_start.get(c)
                if cw is not None:
                    outbound_comp_edges[cw["component"]] += 1
                else:
                    outbound_uncompared.add(c)

        tw.writerow([
            hex(va),
            hex(end),
            size,
            ",".join(srcs),
            sub,
            bstatus,
            "1" if in_loc else "0",
            wid,
            n_int,
            n_out,
            label.replace("\t", " ").replace("\n", " "),
        ])

    # Inbound E8 call-graph scan from registered sibling component windows into unified risk set.
    inbound_comp_edges: collections.Counter[str] = collections.Counter()
    inbound_entry_targets: set[int] = set()
    for va, w in reg_by_start.items():
        comp = w.get("component")
        if comp == "risk" or va not in fde_map:
            continue
        end = fde_map[va]
        for c in _scan_e8_calls(image, va, end, unified_set):
            inbound_comp_edges[comp] += 1
            inbound_entry_targets.add(c)

    # Build excluded_caller_inliners.tsv.
    excl_buf = io.StringIO()
    ew = csv.writer(excl_buf, delimiter="\t", lineterminator="\n")
    ew.writerow([
        "start_va",
        "end_va",
        "size",
        "source",
        "reason",
        "sibling_component",
        "window_id",
        "caller_locations",
        "risk_locations",
    ])
    for va in sorted(excluded):
        info = excluded[va]
        ew.writerow([
            hex(va),
            hex(info["end"]),
            info["size"],
            info["source"],
            info["reason"],
            info["sibling_component"],
            info["window_id"],
            ";".join(info["caller_locations"]),
            ";".join(info["risk_locations"]),
        ])

    tsv_text = tsv_buf.getvalue()
    excl_text = excl_buf.getvalue()

    extent_mismatches = sorted(
        [
            {"id": w["id"], "start": hex(s), "end": hex(w["end"]), "bytes": w["end"] - s}
            for s, w in reg_risk.items()
            if w.get("comparison_mode") == "extent-mismatch"
        ],
        key=lambda r: int(r["start"], 16),
    )

    core_checks = {
        f"{hex(va)}_{name}": (va in unified_set and fde_map[va] > va)
        for va, name in sorted(CORE_REQUIRED_RISK_FDES.items())
    }

    records = {
        "work_item": HERE.name,
        "task": "RE-007",
        "component": "risk",
        "issue": 3916,
        "target_binary": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size_bytes": len(raw_bytes),
        },
        "claim_scope": (
            "Unified binary-verified .eh_frame FDE, .data.rel.ro Location, .rodata literal/constant, "
            "and static E8 call-graph mapped inventory for component `risk`. Supports the `mapped` "
            "gate only; `total_function_windows` for `identity` remains null pending outbound "
            "uncompared callee attribution and closure of remaining unmatched FDEs."
        ),
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
        "excluded_caller_inliners_tsv_sha256": hashlib.sha256(excl_text.encode()).hexdigest(),
        "source_counts": {
            "closure_observed_source_files": len(closure["observed_source_files"]),
            "closure_verified_locations": len(verified_locs),
            "closure_total_fdes": len(src["closure_loc_vas"] | set(src["closure_biz_by_va"])),
            "closure_owned_risk_fdes": len(closure_owned),
            "closure_business_fdes_total": len(src["closure_biz_by_va"]),
            "closure_business_fdes_owned": sum(1 for v in src["closure_biz_by_va"] if v in closure_owned),
            "closure_business_fdes_cross_component": sum(1 for v in src["closure_biz_by_va"] if v in excluded),
            "registered_risk_windows": len(reg_risk),
            "registered_risk_bytes": sum(fde_map[s] - s for s in reg_risk if s in fde_map),
            "registered_risk_extent_mismatches": len(extent_mismatches),
            "risk_implementation_paths": src["risk_impl_paths_count"],
            "src_cited_owned_risk_fdes": len(cited_owned),
            "src_cited_caller_inliners_excluded": src["cited_excluded"],
            "risk_bracketed_residual_fdes": len(bracketed_owned),
            "risk_bracketed_residual_bytes": sum(fde_map[s] - s for s in bracketed_owned),
            "risk_bracketed_caller_inliners_excluded": src["bracketed_excluded"],
            "excluded_caller_inliners_total": len(excluded),
            "excluded_caller_inliners_bytes": sum(info["size"] for info in excluded.values()),
            "unified_distinct_fdes": len(unified_vas),
            "unified_total_bytes": sum(fde_map[va] - va for va in unified_vas),
            "unified_non_panicking_fdes": non_panicking_count,
        },
        "location_census_reconciliation": src["loc_census_reconciliation"],
        "dec11_open_items_resolution": {
            "impl_outcome_0x3bf2be0": {
                "start": "0x3bf2be0",
                "end": hex(fde_map[0x3BF2BE0]),
                "bytes": fde_map[0x3BF2BE0] - 0x3BF2BE0,
                "status": "mapped_in_unified_risk",
                "location_va": "0x6476648",
                "file": "l1/src/spot_clearinghouse/impl_outcome.rs",
                "e8_callees": len(_scan_e8_calls(image, 0x3BF2BE0, fde_map[0x3BF2BE0], fde_starts)),
            },
            "spot_dusting_ref_0x46ef710": {
                "start": "0x46ef710",
                "end": hex(fde_map[0x46EF710]),
                "bytes": fde_map[0x46EF710] - 0x46EF710,
                "status": "attributed_cross_component_L1Error_Display_fmt",
                "owning_component": w_46ef710["component"],
                "window_id": w_46ef710["id"],
            },
            "clearinghouse_dependency_crates": src["dep_crate_owners"],
            "no_work_index_dependency": True,
        },
        "subdomain_breakdown": dict(sorted(subdomain_counts.items())),
        "byte_window_status_breakdown": dict(sorted(status_counts.items())),
        "extent_mismatches_tracked": extent_mismatches,
        "call_graph": {
            "internal_e8_edges": internal_edges,
            "inbound_registered_caller_edges_by_component": dict(sorted(inbound_comp_edges.items())),
            "distinct_inbound_risk_entrypoints": len(inbound_entry_targets),
            "outbound_registered_callee_edges_by_component": dict(sorted(outbound_comp_edges.items())),
            "distinct_outbound_uncompared_callees": len(outbound_uncompared),
        },
        "core_required_checks": core_checks,
        "observed_source_files": closure["observed_source_files"],
        "verified_locations": verified_locs,
        "rodata_literals": closure["rodata_literals"],
        "rodata_constants": closure["rodata_constants"],
        "instruction_anchors": closure["instruction_anchors"],
    }
    return records, tsv_text, excl_text


def validate_records(
    records: dict,
    tsv_text: str,
    excl_text: str,
    fde_map: dict[int, int],
    image,
    required_vas: set[int],
) -> None:
    if records["target_binary"]["sha256"] != TARGET_SHA256:
        raise ValueError("target binary SHA-256 mismatch")
    if hashlib.sha256(tsv_text.encode()).hexdigest() != records["inventory_tsv_sha256"]:
        raise ValueError("inventory.tsv SHA-256 mismatch")
    if hashlib.sha256(excl_text.encode()).hexdigest() != records["excluded_caller_inliners_tsv_sha256"]:
        raise ValueError("excluded_caller_inliners.tsv SHA-256 mismatch")

    rows = list(csv.DictReader(tsv_text.splitlines(), delimiter="\t"))
    seen: set[int] = set()
    total_bytes = 0
    for r in rows:
        s = int(r["start_va"], 16)
        e = int(r["end_va"], 16)
        sz = int(r["size"])
        if s in seen:
            raise ValueError(f"duplicate start_va {hex(s)}")
        seen.add(s)
        if s not in fde_map:
            raise ValueError(f"start_va {hex(s)} not in #115 .eh_frame")
        if fde_map[s] != e or e - s != sz:
            raise ValueError(f"FDE extent mismatch for {hex(s)}: got {hex(e)} ({sz}), expected {hex(fde_map[s])}")
        total_bytes += sz

    sc = records["source_counts"]
    if len(rows) != sc["unified_distinct_fdes"] or total_bytes != sc["unified_total_bytes"]:
        raise ValueError("inventory.tsv count/bytes disagree with records.json")

    missing = required_vas - seen
    if missing:
        raise ValueError(f"required risk VAs missing from unified inventory: {[hex(x) for x in sorted(missing)[:5]]}")

    excl_rows = list(csv.DictReader(excl_text.splitlines(), delimiter="\t"))
    excl_seen: set[int] = set()
    for r in excl_rows:
        s = int(r["start_va"], 16)
        e = int(r["end_va"], 16)
        if s not in fde_map or fde_map[s] != e:
            raise ValueError(f"excluded FDE extent mismatch at {hex(s)}")
        if s in seen:
            raise ValueError(f"FDE {hex(s)} present in both owned inventory and excluded caller-inliners")
        excl_seen.add(s)
    if len(excl_rows) != sc["excluded_caller_inliners_total"]:
        raise ValueError("excluded_caller_inliners count mismatch")

    lcr = records["location_census_reconciliation"]
    if (
        lcr["owned_in_unified_risk"]
        + lcr["registered_sibling_inliners_total"]
        + lcr["unassigned_caller_inliners_excluded"]
        != lcr["total_closure_location_fdes"]
    ):
        raise ValueError("location_census_reconciliation sum mismatch")

    if records["dec11_open_items_resolution"]["clearinghouse_dependency_crates"] != CLEARINGHOUSE_DEP_CRATES:
        raise ValueError("clearinghouse dependency crate attribution mismatch")

    _verify_all_82_locations(image, records["verified_locations"])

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
    records: dict,
    tsv_text: str,
    excl_text: str,
    fde_map: dict[int, int],
    image,
    required_vas: set[int],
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
        validate_records(bad_rec, bad_tsv, excl_text, fde_map, image, required_vas)
        raise AssertionError("control 1 accepted corrupted FDE end")
    except ValueError:
        passed.append("corrupted_fde_end")

    # Control 2: unknown VA outside .eh_frame
    parts = lines[1].split("\t")
    parts[0] = "0xdeadbeef"
    bad_tsv = "\n".join([lines[0], "\t".join(parts)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, excl_text, fde_map, image, required_vas)
        raise AssertionError("control 2 accepted unknown VA")
    except ValueError:
        passed.append("unknown_va_outside_eh_frame")

    # Control 3: tampered .data.rel.ro panic Location line number
    bad_rec = copy.deepcopy(records)
    bad_rec["verified_locations"][0]["line"] += 1
    try:
        validate_records(bad_rec, tsv_text, excl_text, fde_map, image, required_vas)
        raise AssertionError("control 3 accepted tampered Location line")
    except ValueError:
        passed.append("tampered_panic_location")

    # Control 4: tampered .rodata constant (ref_oracle_minus_1_0)
    bad_rec = copy.deepcopy(records)
    h = bad_rec["rodata_constants"][0]["hex"]
    bad_rec["rodata_constants"][0]["hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, excl_text, fde_map, image, required_vas)
        raise AssertionError("control 4 accepted tampered rodata constant")
    except ValueError:
        passed.append("tampered_rodata_constant")

    # Control 5: dropped required core FDE (0x3bf2be0 impl_outcome.rs)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x3bf2be0\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["source_counts"]["unified_total_bytes"] -= (fde_map[0x3BF2BE0] - 0x3BF2BE0)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, excl_text, fde_map, image, required_vas)
        raise AssertionError("control 5 accepted dropped impl_outcome FDE 0x3bf2be0")
    except ValueError:
        passed.append("dropped_core_impl_outcome_fde")

    # Control 6: tampered location_census_reconciliation sum
    bad_rec = copy.deepcopy(records)
    bad_rec["location_census_reconciliation"]["unassigned_caller_inliners_excluded"] -= 1
    try:
        validate_records(bad_rec, tsv_text, excl_text, fde_map, image, required_vas)
        raise AssertionError("control 6 accepted inconsistent location census reconciliation")
    except ValueError:
        passed.append("tampered_location_reconciliation")

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    live_rec, live_tsv, live_excl = derive()
    if args.write:
        RECORDS_PATH.write_text(json.dumps(live_rec, indent=2, sort_keys=True) + "\n")
        INVENTORY_TSV_PATH.write_text(live_tsv)
        EXCLUDED_TSV_PATH.write_text(live_excl)

    committed_rec = json.loads(RECORDS_PATH.read_text())
    committed_tsv = INVENTORY_TSV_PATH.read_text()
    committed_excl = EXCLUDED_TSV_PATH.read_text()

    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    reg = byte_progress.load_registry(ROOT)
    reg_risk_vas = {w["start"] for w in reg["windows"] if w.get("target") == "node115" and w.get("component") == "risk"}
    required = set(CORE_REQUIRED_RISK_FDES) | (reg_risk_vas & committed_vas)

    validate_records(committed_rec, committed_tsv, committed_excl, fde_map, image, required)
    if args.self_test or not args.write:
        if (
            committed_rec["source_counts"]["closure_verified_locations"]
            != live_rec["source_counts"]["closure_verified_locations"]
        ):
            raise ValueError("closure_verified_locations count drift")
        controls = run_negative_controls(
            committed_rec, committed_tsv, committed_excl, fde_map, image, required
        )
        sc = committed_rec["source_counts"]
        lcr = committed_rec["location_census_reconciliation"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"registered={sc['registered_risk_windows']} ({sc['registered_risk_bytes']:,} B, {sc['registered_risk_extent_mismatches']} mm), "
            f"closure_owned={sc['closure_owned_risk_fdes']}/{sc['closure_total_fdes']}, "
            f"src_cited={sc['src_cited_owned_risk_fdes']}, bracketed={sc['risk_bracketed_residual_fdes']}, "
            f"non_panicking={sc['unified_non_panicking_fdes']}, "
            f"excluded_inliners={sc['excluded_caller_inliners_total']} ({sc['excluded_caller_inliners_bytes']:,} B), "
            f"loc117={lcr['owned_in_unified_risk']}owned/{lcr['registered_sibling_inliners_total']}sib/{lcr['unassigned_caller_inliners_excluded']}unassigned, "
            f"controls={len(controls)}/6 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
