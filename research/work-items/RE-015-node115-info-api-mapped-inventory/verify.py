#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-015-node115-info-api-mapped-inventory.

Unifies all binary-backed `info-api` (`info_server/*`, Issue #3921) inventories for
Linux x86-64 node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-015-node115-info-api-closure (7/7 `info_server/src/*.rs` files, 43/43 `.data.rel.ro`
     `Location` structs verified via `.rela.dyn`, 131 Location-referencing FDEs, 55/55
     `InfoRequest` variants at `0x643a9e0`, 14 `.rodata` literals, 4 instruction anchors)
  2. All live registered node115 `info-api` byte-windows (`fp-info-api.json` + inline)
  3. Non-panicking `info_server` future/dispatcher/query/serializer FDEs:
     - `RE-015-node115-info-api-dispatcher-map` (`0x29738e0` poll, `0x29ebca0` drop, all 53
       vtables/polls/drops, jump tables `0x5fff80`/`0x600060`/`0x600a70`)
     - `RE-015-node115-info-api-query-map` (all 44 inner boxed polls, 44 locked wrappers,
       44 timed closures, and 22 state-pointer readers)
     - `InfoResponse::serialize` master dispatcher `0x2f00c30` + jump table `0x642598`
       (55 entries) + all 55 `serde_json` wrapper FDEs (`0x2ef*`) + inner response serializers
     - HTTP `/info` handler/router entrypoint `0x2e3ed10` (`handle_request_rate_limiter`, `user_ip`)
  4. All `#115` FDEs cited across the 4 declared `info-api` `implementation_paths` plus the
     3 path-dependency crates (`node115-replica-response-json`, `node115-json-string-scanner`,
     `node115-json-error-position`)
  5. All strictly `info-api`-bracketed residual `.eh_frame` FDEs that an info-api E8 chain reaches + static `E8` call-graph xrefs.

Cleanly separates any FDEs already owned by sibling components into `registered_elsewhere`
(zero-inflation ownership split). `total_function_windows_for_identity` = owned + callee-only FDEs
(unregistered FDEs that only this set calls; see _callee_only).
Verifies every FDE extent, Location, variant table, jump table, literal, and anchor directly
against `artifacts/node/115/hl-node`, and runs 7 negative corruption controls.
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

INFO_CLOSURE = ROOT / "research/work-items/RE-015-node115-info-api-closure/records.json"
DISPATCHER_MAP = ROOT / "research/work-items/RE-015-node115-info-api-dispatcher-map/dispatcher-map.json"
QUERY_MAP = ROOT / "research/work-items/RE-015-node115-info-api-query-map/query-map.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERS_TSV = ROOT / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

EXTRA_PATH_DEP_CRATES = [
    "src/node115-replica-response-json",
    "src/node115-json-string-scanner",
    "src/node115-json-error-position",
]

# 5 binary-verified relative-offset jump tables spanning request, dispatcher, and response layers
JUMP_TABLES: list[dict] = [
    {"name": "info_request_serialize_jt", "table_va": 0x5F45D0, "count": 55, "owner_fde": 0x273BF30},
    {"name": "dispatcher_poll_state_jt", "table_va": 0x5FFF80, "count": 56, "owner_fde": 0x29738E0},
    {"name": "dispatcher_arm_variant_jt", "table_va": 0x600060, "count": 55, "owner_fde": 0x29738E0},
    {"name": "dispatcher_drop_state_jt", "table_va": 0x600A70, "count": 56, "owner_fde": 0x29EBCA0},
    {"name": "info_response_serialize_jt", "table_va": 0x642598, "count": 55, "owner_fde": 0x2F00C30},
]

# Key named entrypoints spanning all 7 info_server/*.rs files + request/response/router layers
# Owner decisions in RE-015-node115-info-api-core-owners (README, Inferences): these FDEs carry inlined
# info_server Locations but are another component's functions, so no source here may make them owned.
OWNER_MOVED: dict[int, str] = {
    0x2AEAEF0: "node-runtime",  # node start-up; info Locations inlined from abci_state_info_handler.rs
    0x2CB6500: "node-runtime",  # twin instantiation of the same start-up code
    0x29837A0: "evm",  # revm inspector/frame code, revm Locations only
}

# Reviewed vtable slots (README, Vtable check): unregistered FDEs reached only through one .data.rel.ro
# vtable pointer that belongs to the info request handler. FDE -> (vtable, byte offset of the slot).
# 0x2e4c680 (poll_ready of 0x64513f8, 16 B) is left out: two vtables share it.
VTABLE_SLOTS: dict[int, tuple[int, int]] = {
    0x2E04BC0: (0x6452F58, 0x00),  # drop of the request-handler future; poll slot +0x18 is 0x2e3ed10
    0x2E4C860: (0x64513F8, 0x20),  # tower BoxCloneService call for the info route: boxes that future
    0x2E33360: (0x64513F8, 0x28),  # clone_box of the same service (re-boxes with vtable 0x64513f8)
    0x2CFE100: (0x6450450, 0x18),  # poll of the JSON body extractor future (drop slot 0x2dee600, info-api)
}

KEY_ENTRYPOINTS: dict[int, str] = {
    0x273BF30: "InfoRequest_serialize",
    0x2744200: "InfoRequest_deserialize_visit_str",
    0x29738E0: "info_service_dispatcher_poll_55_arms",
    0x29EBCA0: "info_service_dispatcher_drop_56_states",
    0x2E3ED10: "http_info_router_handler_rate_limiter_user_ip",
    0x2F00C30: "InfoResponse_serialize_dispatch_55_variants",
    0x2969340: "vaultSummaries_inline_future_poll",
    0x29691A0: "deploy_auction_status_inline_future_poll",
    0x2969E50: "userRole_inline_future_poll",
    0x29698D0: "settledOutcome_inline_future_poll",
    0x22B6490: "save_l4_snapshots_worker_1",
}

INFO_REQUEST_TABLE_VA = 0x643A9E0

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from elf_index import sections as elf_sections
from fde_extents import eh_frame_records


class ElfImage:
    def __init__(self, path: Path) -> None:
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.sections = elf_sections(self.data)

    def offset(self, va: int) -> int:
        for s in self.sections:
            if s["address"] and s["address"] <= va < s["address"] + s["size"]:
                return s["offset"] + (va - s["address"])
        raise KeyError(f"VA {va:#x} not in any ELF section")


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


def _scan_got_calls(image, start: int, end: int, fde_starts: set[int], rela: dict[int, int]) -> list[int]:
    """FDE starts called through `call/jmp [rip+disp32]` (FF 15 / FF 25) whose slot holds an R_X86_64_RELATIVE pointer."""
    off = image.offset(start)
    code = image.data[off : off + (end - start)]
    callees: set[int] = set()
    for i in range(len(code) - 5):
        if code[i] == 0xFF and code[i + 1] in (0x15, 0x25):
            slot = start + i + 6 + struct.unpack_from("<i", code, i + 2)[0]
            tgt = rela.get(slot)
            if tgt in fde_starts:
                callees.add(tgt)
    return sorted(callees)


def _reach_from(image, strong, pending, fde_map, va_to_comp, rela=None):
    """FDEs in pending that a direct E8 call chain from strong reaches; one foundation hop allowed.

    With rela, calls through a GOT/data slot (FF 15 / FF 25 with a RELATIVE relocation) count as calls too."""
    fde_starts_all = set(fde_map)
    reached = set()
    passed = set()
    hop = {va: 0 for va in strong}
    frontier = set(strong)
    while frontier:
        nxt = set()
        for va in frontier:
            calls = _scan_e8_calls(image, va, fde_map[va], fde_starts_all)
            if rela is not None:
                calls = sorted(set(calls) | set(_scan_got_calls(image, va, fde_map[va], fde_starts_all, rela)))
            for c in calls:
                if c in pending and c not in reached:
                    reached.add(c)
                    hop[c] = 0
                    nxt.add(c)
                elif (va_to_comp.get(c) == "foundation" and hop.get(va, 0) == 0
                      and c not in passed and c not in strong):
                    passed.add(c)
                    hop[c] = 1
                    nxt.add(c)
        frontier = nxt
    return reached


def _global_callers(image, fde_map: dict[int, int], rela: dict[int, int]) -> dict[int, set[int]]:
    "Every .text E8 call and FF 15 / FF 25 GOT call whose target is an .eh_frame FDE start: target -> caller FDE starts."
    import bisect
    import numpy as np

    text = next(x for x in image.sections if x["name"] == ".text")
    b = np.frombuffer(image.data, dtype=np.uint8, offset=text["offset"], count=text["size"])
    n = len(b) - 6

    def r32(o):
        x = (b[o : o + n].astype(np.int64) | (b[o + 1 : o + 1 + n].astype(np.int64) << 8)
             | (b[o + 2 : o + 2 + n].astype(np.int64) << 16) | (b[o + 3 : o + 3 + n].astype(np.int64) << 24))
        return np.where(x >= 1 << 31, x - (1 << 32), x)

    va = np.arange(n, dtype=np.int64) + text["address"]
    starts = sorted(fde_map)
    fsa = np.array(starts, dtype=np.int64)
    out: dict[int, set[int]] = collections.defaultdict(set)

    def owner(site: int) -> int:
        return starts[bisect.bisect_right(starts, site) - 1]

    t8 = va + 5 + r32(1)
    for i in np.nonzero((b[:n] == 0xE8) & np.isin(t8, fsa))[0]:
        out[int(t8[i])].add(owner(int(va[i])))
    slot = va + 6 + r32(2)
    for i in np.nonzero((b[:n] == 0xFF) & ((b[1 : n + 1] == 0x15) | (b[1 : n + 1] == 0x25)))[0]:
        tgt = rela.get(int(slot[i]))
        if tgt in fde_map:
            out[tgt].add(owner(int(va[i])))
    return out


def _owner_leads() -> dict[int, str]:
    "RE-001 function-owners table: FDE start -> named owner (empty when the class is unknown)."
    import gzip

    leads: dict[int, str] = {}
    with gzip.open(OWNERS_TSV, "rt") as fh:
        for line in fh:
            f = line.rstrip("\n").split("\t")
            if f[0].startswith("0x"):
                leads[int(f[0], 16)] = f[5]
    return leads


def _callee_only(owned: set[int], va_to_comp: dict[int, str], callers, leads) -> list[int]:
    (
        "Unregistered FDEs that the info-api set calls and that nothing else calls (identity scope, not ownership). "
        "Fixed point over direct E8 and GOT calls: a callee is kept when it starts no registered window, every "
        "caller FDE is already in the scope, and the RE-001 owners table names no owner other than info-api "
        "(unknown is allowed). Generic monomorphs (collect, drop glue, serde_json Value writers) pass: they are "
        "compiled into info-api code, so they stay in the denominator and get a dependency tag when registered."
    )
    calls: dict[int, set[int]] = collections.defaultdict(set)
    for tgt, cs in callers.items():
        for c in cs:
            calls[c].add(tgt)
    scope = set(owned)
    added: set[int] = set()
    changed = True
    while changed:
        changed = False
        # One pass-through hop over a foundation-registered window (lock-scope wrappers, generic field writers),
        # the same allowance as the reach rule: such a window counts as in scope for this test when it has callers
        # and every caller is already in the scope. It is not added to the scope itself.
        through = {f for f, comp in va_to_comp.items()
                   if comp == "foundation" and f not in scope and callers.get(f) and callers[f] <= scope}
        for va in sorted(scope | through):
            for c in sorted(calls.get(va, ())):
                if c in scope or c in va_to_comp:
                    continue
                if leads.get(c, "") not in ("", "component:info-api"):
                    continue
                if not callers[c] <= scope | through:
                    continue
                scope.add(c)
                added.add(c)
                changed = True
    return sorted(added)


def _vtable_slots(image, fde_map: dict[int, int], scope: set[int], va_to_comp: dict[int, str]) -> list[int]:
    "Reviewed VTABLE_SLOTS that are still unregistered: each must be an FDE start whose only R_X86_64_RELATIVE pointer is its slot."
    rel = _read_rela_dyn(image)
    sites: dict[int, list[int]] = collections.defaultdict(list)
    for slot, addend in rel.items():
        if addend in VTABLE_SLOTS:
            sites[addend].append(slot)
    out = []
    for va, (vt, off) in sorted(VTABLE_SLOTS.items()):
        if va not in fde_map:
            raise AssertionError("vtable slot %s is not an .eh_frame FDE start" % hex(va))
        if sites[va] != [vt + off]:
            raise AssertionError("vtable slot %s: pointer sites %s, expected only %s" % (hex(va), [hex(x) for x in sites[va]], hex(vt + off)))
        if va in scope or va in va_to_comp:
            continue
        out.append(va)
    return out


def _read_rela_dyn(image) -> dict[int, int]:
    rela_sec = next(s for s in image.sections if s["name"] == ".rela.dyn")
    off = rela_sec["offset"]
    size = rela_sec["size"]
    rel = {}
    for slot, r_info, addend in struct.iter_unpack("<QQq", image.data[off : off + size]):
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            rel[slot] = addend
    return rel


def _extract_info_response_serializers(image, fde_map: dict[int, int]) -> tuple[set[int], set[int], list[dict]]:
    """Derive InfoResponse::serialize (0x2f00c30) jump table targets -> wrapper FDEs -> inner serializer FDEs."""
    fn = 0x2F00C30
    fn_end = fde_map[fn]
    jt_va = 0x642598
    fde_starts = set(fde_map.keys())
    wrappers: set[int] = set()
    inner_sers: set[int] = set()
    entries: list[dict] = []

    fn_off = image.offset(fn)
    fn_code = image.data[fn_off : fn_off + (fn_end - fn)]

    for idx in range(55):
        jt_off = image.offset(jt_va + idx * 4)
        (rel,) = struct.unpack_from("<i", image.data, jt_off)
        tgt = jt_va + rel
        if not (fn <= tgt < fn_end):
            raise AssertionError(f"InfoResponse jump table entry {idx} out of bounds: {tgt:#x}")
        # Scan up to 110 bytes from tgt for first E8 call into an FDE (the serde_json::to_vec wrapper)
        pos = tgt - fn
        w_va = None
        for j in range(pos, min(pos + 110, len(fn_code) - 5)):
            if fn_code[j] == 0xE8:
                (c_rel,) = struct.unpack_from("<i", fn_code, j + 1)
                c_tgt = fn + j + 5 + c_rel
                if c_tgt in fde_starts:
                    w_va = c_tgt
                    break
        if w_va is None:
            raise AssertionError(f"No wrapper call found for InfoResponse jt[{idx}] at {tgt:#x}")
        wrappers.add(w_va)
        # Scan wrapper for inner serializer calls in 0x2ea0000..0x2f30000 (excluding shared error/vec helpers)
        w_callees = [
            c
            for c in _scan_e8_calls(image, w_va, fde_map[w_va], fde_starts)
            if 0x2EA0000 <= c < 0x2F30000 and c not in (0x2EF3770, 0x2EE9E50, 0x2F043F0, 0x2F00C30)
        ]
        for c in w_callees:
            inner_sers.add(c)
        entries.append(
            {
                "jt_index": idx,
                "response_tag": idx + 2,
                "target": hex(tgt),
                "wrapper_fde": hex(w_va),
                "inner_serializers": [hex(c) for c in w_callees[:4]],
            }
        )
    return wrappers, inner_sers, entries


def _collect_sources(image, fde_map: dict[int, int]):
    fc = json.loads(INFO_CLOSURE.read_text())
    closure_fdes: dict[int, dict] = {}
    for r in fc["referencing_fdes"]:
        va = int(r["start"], 16)
        closure_fdes[va] = {"location_vas": r.get("location_vas", [])}

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_info: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == "info-api":
            reg_info[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    # Dispatcher map FDEs (0x29738e0, 0x29ebca0, arm calls, vtable polls/drops, drop actions)
    dm = json.loads(DISPATCHER_MAP.read_text())
    dispatcher_fdes: set[int] = {int(dm["poll"][0], 16), int(dm["drop"][0], 16)}
    for arm in dm["arms"]:
        for c in arm["calls"]:
            va = int(c, 16)
            if va in fde_map:
                dispatcher_fdes.add(va)
        for v in arm["vtables"]:
            for k in ("drop", "poll"):
                va = int(v[k], 16)
                if va in fde_map:
                    dispatcher_fdes.add(va)
    for ds in dm["drop_states"]:
        for act in ds["actions"]:
            if act.startswith(("jmp 0x", "call 0x")):
                va = int(act.split()[1], 16)
                if va in fde_map:
                    dispatcher_fdes.add(va)

    # Query map FDEs (outer_poll, inner poll, locked wrapper, timed closure, state readers)
    qm = json.loads(QUERY_MAP.read_text())
    query_chain_fdes: set[int] = set()
    state_reader_fdes: set[int] = set()
    for arm in qm["arms"]:
        if arm.get("outer_poll"):
            va = int(arm["outer_poll"], 16)
            if va in fde_map:
                query_chain_fdes.add(va)
        for inn in arm.get("inner", []):
            va = int(inn["poll"], 16)
            if va in fde_map:
                query_chain_fdes.add(va)
            for wr in inn["wrappers"]:
                wva = int(wr["fde"], 16)
                if wva in fde_map:
                    query_chain_fdes.add(wva)
                for cl in wr["closures"]:
                    cva = int(cl["fde"], 16)
                    if cva in fde_map:
                        query_chain_fdes.add(cva)
                    for sr in cl["state_readers"]:
                        sva = int(sr["fde"], 16)
                        if sva in fde_map:
                            state_reader_fdes.add(sva)

    # InfoResponse::serialize dispatcher (0x2f00c30) + 55 wrappers + inner serializers
    resp_wrappers, resp_inners, resp_entries = _extract_info_response_serializers(image, fde_map)
    resp_all: set[int] = {0x2F00C30} | resp_wrappers | resp_inners

    # src-cited FDEs across all implementation_paths + the 3 path-dep crates
    comps = json.loads(COMPONENTS_JSON.read_text())
    info_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "info-api")
    all_crate_paths = list(dict.fromkeys(info_paths + EXTRA_PATH_DEP_CRATES))
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in all_crate_paths:
        p = ROOT / p_rel
        if not p.exists():
            continue
        for f in p.rglob("*.rs"):
            if "/vendor/" in f.as_posix() or "/target/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "info-api"):
                    src_cited[va].add(rel_f)
    for va, role in KEY_ENTRYPOINTS.items():
        if va in fde_map:
            src_cited[va].add(f"key_entrypoint:{role}")

    # A source-comment citation is not owner evidence on its own (lead review 2026-12-22): keep a
    # src-cited FDE only when a direct E8 call from the binary-backed info-api set (closure, registered,
    # dispatcher, query chain, state readers, response serializers, key entrypoints) reaches it,
    # directly or through other kept src-cited FDEs. The rest are reported as src_cited_unreached.
    moved = {va for va in OWNER_MOVED if va in fde_map and va not in reg_info}
    for va in moved:
        closure_fdes.pop(va, None)
        src_cited.pop(va, None)
    dispatcher_fdes = set(dispatcher_fdes) - moved
    query_chain_fdes = set(query_chain_fdes) - moved
    state_reader_fdes = set(state_reader_fdes) - moved
    resp_all = set(resp_all) - moved
    strong = (set(closure_fdes) | set(reg_info) | dispatcher_fdes | query_chain_fdes
              | state_reader_fdes | resp_all | {va for va in KEY_ENTRYPOINTS if va in fde_map})
    strong = {va for va in strong if va in fde_map}
    pending = {va for va in src_cited if va not in strong}
    # One pass-through hop over a foundation-registered window is allowed: generic serde_json field
    # writers are registered under foundation and sit between an info serializer and its inner type.
    # Calls through a GOT slot (FF 15 / FF 25 with an R_X86_64_RELATIVE relocation) count as calls.
    rela_all = _read_rela_dyn(image)
    reached = _reach_from(image, strong, pending, fde_map, va_to_comp, rela_all)
    src_unreached = {va: src_cited.pop(va) for va in sorted(pending - reached)}

    # Combine candidate universe and cleanly partition owned vs registered_elsewhere
    candidate_vas = (
        set(closure_fdes.keys())
        | set(reg_info.keys())
        | dispatcher_fdes
        | query_chain_fdes
        | state_reader_fdes
        | resp_all
        | set(src_cited.keys())
    )

    # Strictly info-api-bracketed residual FDEs (between consecutive info-api-owned FDEs)
    owned_seed = {
        va for va in candidate_vas if va not in va_to_comp or va_to_comp[va] == "info-api"
    }
    sorted_fdes = sorted(fde_map.keys())
    bracketed: set[int] = set()
    i = 0
    while i < len(sorted_fdes):
        va = sorted_fdes[i]
        if va in owned_seed or va in va_to_comp:
            i += 1
            continue
        j = i
        while j < len(sorted_fdes) and sorted_fdes[j] not in owned_seed and sorted_fdes[j] not in va_to_comp:
            j += 1
        left_owned = i > 0 and sorted_fdes[i - 1] in owned_seed
        right_owned = j < len(sorted_fdes) and sorted_fdes[j] in owned_seed
        if left_owned and right_owned:
            for k in range(i, j):
                bracketed.add(sorted_fdes[k])
        i = j

    # Address adjacency is not owner evidence on its own (lead review 2026-12-22): 10 of 22 bracketed
    # FDEs were evm-rpc, consensus and node-runtime lock-scope closures. Keep a bracketed FDE only when
    # a direct E8 call chain from the other info-api-owned FDEs reaches it (one foundation hop allowed,
    # the same rule as for src-cited FDEs). The rest are reported as bracketed_unreached.
    base_owned = {va for va in owned_seed if va in fde_map}
    bracketed -= moved
    bracketed_kept = _reach_from(image, base_owned, bracketed, fde_map, va_to_comp, rela_all)
    bracketed_unreached = sorted(bracketed - bracketed_kept)
    bracketed = bracketed_kept

    unified_all = sorted(candidate_vas | bracketed)
    owned_vas = sorted(va for va in unified_all if va not in va_to_comp or va_to_comp[va] == "info-api")
    elsewhere_vas = sorted(va for va in unified_all if va in va_to_comp and va_to_comp[va] != "info-api")

    return {
        "fc": fc,
        "closure_fdes": closure_fdes,
        "reg_info": reg_info,
        "va_to_comp": va_to_comp,
        "dispatcher_fdes": dispatcher_fdes,
        "query_chain_fdes": query_chain_fdes,
        "state_reader_fdes": state_reader_fdes,
        "resp_wrappers": resp_wrappers,
        "resp_inners": resp_inners,
        "resp_entries": resp_entries,
        "src_cited": src_cited,
        "src_unreached": src_unreached,
        "bracketed": bracketed,
        "bracketed_unreached": bracketed_unreached,
        "owner_moved": sorted(moved),
        "owned_vas": owned_vas,
        "elsewhere_vas": elsewhere_vas,
        "all_crate_paths": all_crate_paths,
    }


def _verify_binary_anchors(image, fc: dict, fde_map: dict[int, int]) -> dict:
    rela = _read_rela_dyn(image)

    # 1. Verify all 43 .data.rel.ro Location structs via .rela.dyn
    loc_ok = 0
    files_seen: set[str] = set()
    for loc in fc["locations"]:
        va = int(loc["va"], 16)
        off = image.offset(va)
        file_len, line, col = struct.unpack_from("<QII", image.data, off + 8)
        str_va = rela.get(va)
        if str_va is None:
            raise AssertionError(f"Location {va:#x} missing .rela.dyn string pointer")
        str_off = image.offset(str_va)
        file_str = image.data[str_off : str_off + file_len].decode("utf-8")
        if file_str != loc["file"] or line != loc["line"] or col != loc["column"]:
            raise AssertionError(
                f"Location mismatch at {va:#x}: got {(file_str, line, col)}, expected {(loc['file'], loc['line'], loc['column'])}"
            )
        files_seen.add(file_str)
        loc_ok += 1

    # 2. Verify all 55 InfoRequest wire variant names at .data.rel.ro 0x643a9e0
    var_ok = 0
    for item in fc["info_request_variants"]:
        idx = item["index"]
        slot_va = INFO_REQUEST_TABLE_VA + idx * 16
        str_va = rela.get(slot_va)
        off = image.offset(slot_va)
        (slen,) = struct.unpack_from("<Q", image.data, off + 8)
        if str_va != int(item["rodata_va"], 16):
            raise AssertionError(f"InfoRequest variant {idx} ptr mismatch: {str_va:#x} != {item['rodata_va']}")
        raw = image.data[image.offset(str_va) : image.offset(str_va) + slen].decode("utf-8")
        if raw != item["name"]:
            raise AssertionError(f"InfoRequest variant {idx} name mismatch: {raw!r} != {item['name']!r}")
        var_ok += 1

    # 3. Verify all 14 .rodata literals
    lit_ok = 0
    for lit in fc["rodata_literals"]:
        va = int(lit["va"], 16)
        expected = lit["text"].encode("utf-8")
        off = image.offset(va)
        actual = image.data[off : off + len(expected)]
        if actual != expected:
            raise AssertionError(f".rodata literal {lit['name']} mismatch at {va:#x}")
        lit_ok += 1

    # 4. Verify all 4 instruction anchors
    anc_ok = 0
    for anc in fc["instruction_anchors"]:
        va = int(anc["va"], 16)
        expected = bytes.fromhex(anc["bytes_hex"])
        off = image.offset(va)
        actual = image.data[off : off + len(expected)]
        if actual != expected:
            raise AssertionError(f"instruction anchor {anc['name']} mismatch at {va:#x}")
        anc_ok += 1

    # 5. Verify all 5 .rodata jump tables
    jt_checks = []
    for jt in JUMP_TABLES:
        tva = jt["table_va"]
        owner = jt["owner_fde"]
        owner_end = fde_map[owner]
        cnt = jt["count"]
        targets: set[int] = set()
        for k in range(cnt):
            (rel,) = struct.unpack_from("<i", image.data, image.offset(tva + k * 4))
            dst = tva + rel
            if not (owner <= dst < owner_end):
                raise AssertionError(
                    f"Jump table {jt['name']} entry {k} out of owner FDE {owner:#x}..{owner_end:#x}: {dst:#x}"
                )
            targets.add(dst)
        jt_checks.append(
            {
                "name": jt["name"],
                "table_va": hex(tva),
                "owner_fde": hex(owner),
                "entries": cnt,
                "distinct_targets": len(targets),
            }
        )

    return {
        "source_files": sorted(files_seen),
        "locations_verified": loc_ok,
        "info_request_variants_verified": var_ok,
        "rodata_literals_verified": lit_ok,
        "instruction_anchors_verified": anc_ok,
        "jump_tables": jt_checks,
    }


def _build_inventory():
    image = ElfImage(ROOT / TARGET_REL)
    if image.sha256 != TARGET_SHA256:
        raise AssertionError(f"target sha256 mismatch: {image.sha256}")
    _, fde_recs = eh_frame_records(image.data)
    fde_map: dict[int, int] = {r["start"]: r["end"] for r in fde_recs}
    fde_starts = set(fde_map.keys())

    src = _collect_sources(image, fde_map)
    anchors = _verify_binary_anchors(image, src["fc"], fde_map)

    owned_set = set(src["owned_vas"])
    elsewhere_set = set(src["elsewhere_vas"])
    va_to_comp = src["va_to_comp"]
    callers = _global_callers(image, fde_map, _read_rela_dyn(image))
    leads = _owner_leads()
    vtable_slot = set(_vtable_slots(image, fde_map, owned_set, va_to_comp))
    callee_only = set(_callee_only(owned_set | vtable_slot, va_to_comp, callers, leads)) - vtable_slot
    scope = owned_set | callee_only | vtable_slot

    # Check every registered info-api window against .eh_frame exact extent
    extent_mismatches = 0
    for va, info in src["reg_info"].items():
        if va not in fde_map or fde_map[va] != info["end"]:
            extent_mismatches += 1
    if extent_mismatches != 0:
        raise AssertionError(f"info-api registered window extent mismatches: {extent_mismatches}")

    # Build TSV rows for both owned and registered_elsewhere (explicitly tagged in ownership_class)
    rows: list[dict] = []
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()

    for va in sorted(owned_set | elsewhere_set | callee_only | vtable_slot):
        end = fde_map[va]
        size = end - va
        is_owned = va in scope
        if va in callee_only:
            ownership_class = "info_api_callee_only"
        elif va in vtable_slot:
            ownership_class = "info_api_vtable_slot"
        else:
            ownership_class = "info_api_owned" if va in owned_set else f"registered_elsewhere:{va_to_comp[va]}"
        sources: list[str] = []
        if va in src["closure_fdes"]:
            sources.append("closure")
        if va in src["reg_info"]:
            sources.append("registered")
        if va in src["dispatcher_fdes"]:
            sources.append("dispatcher_map")
        if va in src["query_chain_fdes"]:
            sources.append("query_chain")
        if va in src["state_reader_fdes"]:
            sources.append("state_reader")
        if va == 0x2F00C30:
            sources.append("response_dispatch")
        if va in src["resp_wrappers"]:
            sources.append("response_wrapper")
        if va in src["resp_inners"]:
            sources.append("response_serializer")
        if va in src["src_cited"]:
            sources.append("src_cited")
        if va in src["bracketed"]:
            sources.append("bracketed_residual")
        if va in callee_only:
            sources.append("callee_only:" + (leads.get(va) or "unknown"))
        if va in vtable_slot:
            sources.append("vtable_slot:%s+%s" % (hex(VTABLE_SLOTS[va][0]), hex(VTABLE_SLOTS[va][1])))

        callees = _scan_e8_calls(image, va, end, fde_starts) if is_owned else []
        int_c = 0
        ext_c = 0
        if is_owned:
            for c in callees:
                if c in scope:
                    int_c += 1
                    internal_edges += 1
                else:
                    ext_c += 1
                    comp = va_to_comp.get(c)
                    if comp:
                        outbound_by_comp[comp] += 1
                    else:
                        outbound_uncompared.add(c)

        reg_id = src["reg_info"][va]["id"] if va in src["reg_info"] else ""
        rows.append(
            {
                "start": hex(va),
                "end": hex(end),
                "size": size,
                "ownership_class": ownership_class,
                "sources": ",".join(sources),
                "registered_window_id": reg_id,
                "internal_callees": int_c,
                "outbound_callees": ext_c,
            }
        )

    elsewhere_by_comp = collections.Counter(va_to_comp[va] for va in elsewhere_set)
    owned_bytes = sum(fde_map[va] - va for va in owned_set)
    elsewhere_bytes = sum(fde_map[va] - va for va in elsewhere_set)
    reg_bytes = sum(fde_map[va] - va for va in src["reg_info"])
    nonpanic_owned = sum(1 for va in owned_set if va not in src["closure_fdes"])
    callee_only_bytes = sum(fde_map[va] - va for va in callee_only)
    vtable_slot_bytes = sum(fde_map[va] - va for va in vtable_slot)

    summary = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "info-api",
        "issue": 3921,
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "total_function_windows_for_identity": len(scope),
        "source_counts": {
            "closure_location_fdes": len(src["closure_fdes"]),
            "registered_info_api_windows": len(src["reg_info"]),
            "registered_info_api_bytes": reg_bytes,
            "registered_extent_mismatches": extent_mismatches,
            "dispatcher_map_fdes": len(src["dispatcher_fdes"]),
            "query_chain_fdes": len(src["query_chain_fdes"]),
            "state_reader_fdes": len(src["state_reader_fdes"]),
            "response_wrapper_fdes": len(src["resp_wrappers"]),
            "response_serializer_fdes": len(src["resp_inners"]),
            "src_cited_fdes": len(src["src_cited"]),
            "src_cited_unreached_fdes": len(src["src_unreached"]),
            "src_cited_unreached": [hex(va) for va in src["src_unreached"]],
            "bracketed_residual_fdes": len(src["bracketed"]),
            "bracketed_unreached_fdes": len(src["bracketed_unreached"]),
            "bracketed_unreached": [hex(va) for va in src["bracketed_unreached"]],
            "owner_moved_fdes": len(src["owner_moved"]),
            "owner_moved": {hex(va): OWNER_MOVED[va] for va in src["owner_moved"]},
            "unified_owned_fdes": len(owned_set),
            "unified_owned_bytes": owned_bytes,
            "owned_nonpanic_fdes": nonpanic_owned,
            "callee_only_fdes": len(callee_only),
            "callee_only_bytes": callee_only_bytes,
            "callee_only_by_owner_lead": dict(sorted(collections.Counter(leads.get(va) or "unknown" for va in callee_only).items())),
            "identity_scope_fdes": len(scope),
            "vtable_slot_fdes": len(vtable_slot),
            "vtable_slot_bytes": vtable_slot_bytes,
            "identity_scope_bytes": owned_bytes + callee_only_bytes + vtable_slot_bytes,
            "registered_elsewhere_fdes": len(elsewhere_set),
            "registered_elsewhere_bytes": elsewhere_bytes,
            "registered_elsewhere_by_component": dict(sorted(elsewhere_by_comp.items())),
            "total_inventory_rows": len(rows),
        },
        "implementation_paths_checked": src["all_crate_paths"],
        "key_entrypoints_verified": {
            name: {"va": hex(va), "end": hex(fde_map[va]), "size": fde_map[va] - va, "in_owned_set": va in owned_set}
            for va, name in KEY_ENTRYPOINTS.items()
        },
        "binary_anchors": anchors,
        "info_response_dispatch_entries": len(src["resp_entries"]),
        "call_graph": {
            "internal_e8_edges": internal_edges,
            "outbound_to_registered_components": dict(sorted(outbound_by_comp.items())),
            "distinct_uncompared_outbound_callees": len(outbound_uncompared),
        },
    }
    return summary, rows, image, fde_map


def _write_outputs(summary: dict, rows: list[dict]) -> None:
    RECORDS_PATH.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    fieldnames = [
        "start",
        "end",
        "size",
        "ownership_class",
        "sources",
        "registered_window_id",
        "internal_callees",
        "outbound_callees",
    ]
    with INVENTORY_TSV_PATH.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames, delimiter="\t", lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def _verify_committed(rec: dict, tsv_rows: list[dict], live_summary: dict, live_rows: list[dict], fde_map: dict[int, int]):
    if rec.get("target", {}).get("sha256") != TARGET_SHA256:
        raise AssertionError("target sha256 mismatch in records.json")
    sc0 = rec["source_counts"]
    if rec.get("total_function_windows_for_identity") != sc0["unified_owned_fdes"] + sc0["callee_only_fdes"] + sc0["vtable_slot_fdes"]:
        raise AssertionError("total_function_windows_for_identity must equal owned + callee-only + vtable-slot FDEs")
    if sc0["identity_scope_fdes"] != rec["total_function_windows_for_identity"]:
        raise AssertionError("identity_scope_fdes mismatch")
    # Every committed TSV row must match an exact .eh_frame FDE extent
    seen: set[int] = set()
    owned_count = 0
    for r in tsv_rows:
        s = int(r["start"], 16)
        e = int(r["end"], 16)
        sz = int(r["size"])
        if s not in fde_map or fde_map[s] != e or e - s != sz:
            raise AssertionError(f"FDE extent mismatch for {r['start']}..{r['end']}")
        if s in seen:
            raise AssertionError(f"duplicate FDE {r['start']}")
        seen.add(s)
        if r["ownership_class"] == "info_api_owned":
            owned_count += 1
    if owned_count != rec["source_counts"]["unified_owned_fdes"]:
        raise AssertionError("owned FDE count mismatch between records.json and inventory.tsv")
    if sum(r["ownership_class"] == "info_api_callee_only" for r in tsv_rows) != rec["source_counts"]["callee_only_fdes"]:
        raise AssertionError("callee-only FDE count mismatch between records.json and inventory.tsv")
    if sum(r["ownership_class"] == "info_api_vtable_slot" for r in tsv_rows) != rec["source_counts"]["vtable_slot_fdes"]:
        raise AssertionError("vtable-slot FDE count mismatch between records.json and inventory.tsv")
    if sum(r["ownership_class"].startswith("registered_elsewhere:") for r in tsv_rows) != rec["source_counts"]["registered_elsewhere_fdes"]:
        raise AssertionError("registered-elsewhere FDE count mismatch between records.json and inventory.tsv")
    if len(tsv_rows) != rec["source_counts"]["total_inventory_rows"]:
        raise AssertionError("row count mismatch between records.json and inventory.tsv")
    # Every registered info-api window at snapshot must be present in owned set
    owned_vas = {int(r["start"], 16) for r in tsv_rows if r["ownership_class"] == "info_api_owned"}
    for name, info in rec["key_entrypoints_verified"].items():
        if not info["in_owned_set"] or int(info["va"], 16) not in owned_vas:
            raise AssertionError(f"key entrypoint missing from owned set: {name}")
    # Check jump tables & anchors match live re-derivation
    if rec["binary_anchors"] != live_summary["binary_anchors"]:
        raise AssertionError("binary_anchors diverge from live binary")
    # Check all live registered info-api windows are covered (monotone check across concurrent pushes)
    live_owned = {int(r["start"], 16) for r in live_rows if r["ownership_class"] == "info_api_owned"}
    live_reg_only = {
        int(r["start"], 16)
        for r in live_rows
        if r["ownership_class"] == "info_api_owned" and "registered" in r["sources"].split(",")
    }
    missing_from_committed = live_reg_only - owned_vas
    # The inventory is a dated snapshot. Windows registered under info-api after it (the hourly copy job
    # adds some) are reported, not fatal, but each must still start an exact .eh_frame FDE. --generate folds
    # them in, and their owner is reviewed then.
    for x in missing_from_committed:
        if x not in fde_map:
            raise AssertionError("registered info-api window %s is not an .eh_frame FDE start" % hex(x))
    live_elsewhere = {int(r["start"], 16) for r in live_rows if r["ownership_class"].startswith("registered_elsewhere:")}
    committed_callee_only = {int(r["start"], 16) for r in tsv_rows if r["ownership_class"] in ("info_api_callee_only", "info_api_vtable_slot")}
    # A snapshot row that another component registers later (parts register generic callee-only monomorphs
    # under rust-alloc and other owners) is reported as moved_after_snapshot, not fatal: the committed
    # partition stays internally consistent (count checks above), and --generate re-partitions it.
    moved = (owned_vas | committed_callee_only) & live_elsewhere
    return sorted(missing_from_committed), sorted(moved)


def _run_negative_controls(rec: dict, tsv_rows: list[dict], live_summary: dict, live_rows: list[dict], fde_map: dict[int, int]) -> int:
    def must_reject(label: str, mut_rec, mut_rows) -> int:
        try:
            _verify_committed(mut_rec, mut_rows, live_summary, live_rows, fde_map)
        except (AssertionError, KeyError, ValueError):
            return 1
        raise AssertionError(f"negative control NOT rejected: {label}")

    passed = 0
    # 1. Tampered target SHA-256
    r1 = copy.deepcopy(rec)
    r1["target"]["sha256"] = "0" * 64
    passed += must_reject("tampered_target_sha256", r1, tsv_rows)

    # 2. Tampered FDE end extent in inventory.tsv
    t2 = copy.deepcopy(tsv_rows)
    t2[0]["end"] = hex(int(t2[0]["end"], 16) + 1)
    t2[0]["size"] = str(int(t2[0]["size"]) + 1)
    passed += must_reject("tampered_fde_extent", rec, t2)

    # 3. Dropped InfoResponse::serialize entrypoint 0x2f00c30
    t3 = [r for r in tsv_rows if int(r["start"], 16) != 0x2F00C30]
    r3 = copy.deepcopy(rec)
    r3["source_counts"]["unified_owned_fdes"] -= 1
    r3["source_counts"]["total_inventory_rows"] -= 1
    passed += must_reject("dropped_info_response_dispatcher", r3, t3)

    # 4. Inflated identity denominator (non-null total_function_windows_for_identity)
    r4 = copy.deepcopy(rec)
    r4["total_function_windows_for_identity"] += 1
    passed += must_reject("inflated_identity_denominator", r4, tsv_rows)

    # 5. Tampered jump table count
    r5 = copy.deepcopy(rec)
    r5["binary_anchors"]["jump_tables"][0]["entries"] = 54
    passed += must_reject("tampered_jump_table_entries", r5, tsv_rows)

    # 6. Leaked sibling-owned FDE into info_api_owned (caught by the registered-elsewhere count)
    t6 = copy.deepcopy(tsv_rows)
    leaked_idx = next(i for i, r in enumerate(t6) if r["ownership_class"].startswith("registered_elsewhere:"))
    t6[leaked_idx]["ownership_class"] = "info_api_owned"
    r6 = copy.deepcopy(rec)
    r6["source_counts"]["unified_owned_fdes"] += 1
    passed += must_reject("leaked_sibling_fde_as_owned", r6, t6)

    # 7. Duplicate FDE row
    t7 = copy.deepcopy(tsv_rows) + [copy.deepcopy(tsv_rows[0])]
    r7 = copy.deepcopy(rec)
    r7["source_counts"]["total_inventory_rows"] += 1
    if t7[0]["ownership_class"] == "info_api_owned":
        r7["source_counts"]["unified_owned_fdes"] += 1
    passed += must_reject("duplicate_fde_row", r7, t7)

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    live_summary, live_rows, _, fde_map = _build_inventory()
    if args.generate:
        _write_outputs(live_summary, live_rows)

    rec = json.loads(RECORDS_PATH.read_text())
    with INVENTORY_TSV_PATH.open("r", newline="") as fh:
        tsv_rows = list(csv.DictReader(fh, delimiter="\t"))

    late, moved = _verify_committed(rec, tsv_rows, live_summary, live_rows, fde_map)

    ctrl_str = ""
    if args.self_test:
        n_ctrl = _run_negative_controls(rec, tsv_rows, live_summary, live_rows, fde_map)
        ctrl_str = f" controls={n_ctrl}/7 rejected"

    sc = rec["source_counts"]
    ba = rec["binary_anchors"]
    print(
        f"PASS: owned={sc['unified_owned_fdes']} FDEs ({sc['unified_owned_bytes']} B, "
        f"nonpanic={sc['owned_nonpanic_fdes']}), elsewhere={sc['registered_elsewhere_fdes']} FDEs "
        f"({sc['registered_elsewhere_bytes']} B), registered={sc['registered_info_api_windows']}, "
        f"locs={ba['locations_verified']}/43, variants={ba['info_request_variants_verified']}/55, "
        f"jts={len(ba['jump_tables'])}/5{ctrl_str}"
        f" callee_only={sc['callee_only_fdes']} ({sc['callee_only_bytes']} B)"
        f" vtable_slot={sc['vtable_slot_fdes']} ({sc['vtable_slot_bytes']} B)"
        f" total_function_windows_for_identity={rec['total_function_windows_for_identity']}" + " registered_after_snapshot=%d" % len(late)
        + " moved_after_snapshot=%d" % len(moved)
    )
    for x in moved:
        print("moved_after_snapshot %s (now registered outside info-api; rerun --generate)" % hex(x))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
