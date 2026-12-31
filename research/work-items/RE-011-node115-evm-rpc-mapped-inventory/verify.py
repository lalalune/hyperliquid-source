#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-011-node115-evm-rpc-mapped-inventory.

Unifies the binary-backed evm-rpc inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-011-node115-evm-rpc-closure: 48 FDEs that reference the 57 evm_rpc/*.rs panic Locations.
  2. Every registered evm-rpc byte-window (research/byte-windows.json shards).
  3. The five evm-rpc-bracketed residual FDEs of RE-001-node115-fde-residual-ledger.
  4. Every FDE that loads the address of one of the 29 JSON-RPC method-name literals.

Each unified FDE boundary is checked directly against .eh_frame of artifacts/node/115/hl-node.
Method-name literals, Location records, .rodata literals/constants and instruction anchors are
re-read from the ELF. Direct E8/E9 edges and relocated data pointers give a reachability census
from the three method-registration roots. Six negative controls must reject.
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
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CLOSURE_RECORDS = ROOT / "research/work-items/RE-011-node115-evm-rpc-closure/records.json"
RESIDUAL_TSV = ROOT / "research/work-items/RE-001-node115-fde-residual-ledger/residual.tsv"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"
COMPONENT = "evm-rpc"
# Method registration roots (FDE starts); the closure packet places 26 methods in the core
# registration function and 2 in the extra registration function; the write-forwarder method
# is registered by the FDE that contains 0x17512f3.
ROOT_FDES = {
    "core_registration_0x2a05f60": 0x2A05F60,
    "extra_registration_0x2e375a0": 0x2E375A0,
    "write_forwarder_registration_0x17512c0": 0x17512C0,
}

LOCK_HELPER_FILE = b"base/src/lock_id.rs"
LOCK_NAME = b"abci_state"
LOCK_SCOPED_CHAINS = (
    {"caller": 0x2B29F80, "lock_helper": 0x29C87B0, "std_shim": 0x2A52D40, "closure": 0x2A07040},
    {"caller": 0x2B215D0, "lock_helper": 0x29C1EE0, "std_shim": 0x2A4DC20, "closure": 0x2A098B0},
)

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

LEA_RIP = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", re.S)


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_evmrpc", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_evmrpc"] = mod
    spec.loader.exec_module(mod)
    return mod


def _fde_containing(starts: list[int], fdes: list[tuple[int, int]], va: int) -> int | None:
    i = bisect.bisect_right(starts, va) - 1
    if i >= 0 and fdes[i][0] <= va < fdes[i][1]:
        return fdes[i][0]
    return None


def _scan_branches(code: bytes, start: int, own_end: int, fde_starts: set[int]) -> tuple[list[int], list[int]]:
    """Direct near calls (E8) and near jumps (E9) landing on another FDE start."""
    calls: set[int] = set()
    jmps: set[int] = set()
    n = len(code) - 5
    i = 0
    while i <= n:
        op = code[i]
        if op == 0xE8 or op == 0xE9:
            tgt = start + i + 5 + struct.unpack_from("<i", code, i + 1)[0]
            if tgt in fde_starts and tgt != start:
                (calls if op == 0xE8 else jmps).add(tgt)
        i += 1
    return sorted(calls), sorted(jmps)


def _method_xrefs(image, text_base: int, text: bytes, wanted: dict[int, str], starts, fdes) -> dict[int, list[int]]:
    hits: dict[int, set[int]] = collections.defaultdict(set)
    for m in LEA_RIP.finditer(text):
        p = m.start() + 3
        tgt = text_base + p + 4 + struct.unpack_from("<i", text, p)[0]
        if tgt in wanted:
            f = _fde_containing(starts, fdes, text_base + m.start())
            if f is not None:
                hits[tgt].add(f)
    return {va: sorted(v) for va, v in hits.items()}


def _lea_targets(raw: bytes, image, start: int, end: int) -> set[int]:
    off = image.offset(start)
    code = raw[off : off + (end - start)]
    out = set()
    for m in LEA_RIP.finditer(code):
        i = m.start()
        if i + 7 <= len(code):
            out.add(start + i + 7 + struct.unpack_from("<i", code, i + 3)[0])
    return out


def _references_literal(raw: bytes, image, start: int, end: int, needle: bytes) -> bool:
    for t in _lea_targets(raw, image, start, end):
        for k in range(0, 48, 8):
            a = image.relative.get(t + k)
            if a is None:
                continue
            try:
                o = image.offset(a)
            except Exception:
                continue
            if raw[o : o + len(needle)] == needle:
                return True
    return False


def _lock_scoped_closures(raw: bytes, image, fde_map, fde_starts, closure_fdes) -> dict[int, dict]:
    out = {}
    for ch in LOCK_SCOPED_CHAINS:
        hops = [ch["caller"], ch["lock_helper"], ch["std_shim"], ch["closure"]]
        if any(v not in fde_map for v in hops):
            raise ValueError("lock-scoped chain VA not an FDE start")
        if ch["caller"] not in closure_fdes:
            raise ValueError("lock-scoped caller is not an evm_rpc Location closure")
        for a, b in zip(hops, hops[1:]):
            off = image.offset(a)
            c, j = _scan_branches(raw[off : off + (fde_map[a] - a)], a, fde_map[a], fde_starts)
            if b not in c + j:
                raise ValueError(f"lock-scoped edge {hex(a)} -> {hex(b)} not a direct branch")
        if not _references_literal(raw, image, ch["lock_helper"], fde_map[ch["lock_helper"]], LOCK_HELPER_FILE):
            raise ValueError("lock helper does not reference base/src/lock_id.rs")
        if not _references_literal(raw, image, ch["closure"], fde_map[ch["closure"]], LOCK_NAME):
            raise ValueError("lock-scoped closure does not reference abci_state")
        out[ch["closure"]] = {k: hex(v) for k, v in ch.items()}
    return out


def _check_method_string(image, va: int, name: str) -> None:
    off = image.offset(va)
    if image.data[off : off + len(name)] != name.encode():
        raise ValueError(f"method literal mismatch at {hex(va)}: {name}")


def _check_xref_in_fde(image, fde_start: int, fde_end: int, va: int) -> bool:
    off = image.offset(fde_start)
    code = image.data[off : off + (fde_end - fde_start)]
    for m in LEA_RIP.finditer(code):
        p = m.start() + 3
        if p + 4 <= len(code) and fde_start + p + 4 + struct.unpack_from("<i", code, p)[0] == va:
            return True
    return False


def _verify_data_items(image, closure: dict) -> dict:
    """Re-read every .rodata literal/constant/instruction anchor and Location from the ELF."""
    for lit in closure["rodata_literals"]:
        off = image.offset(int(lit["va"], 16))
        want = lit["text"].encode()
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch {lit['name']}")
    for c in closure["rodata_constants"]:
        off = image.offset(int(c["va"], 16))
        if c["type"] == "f64":
            got = struct.unpack_from("<d", image.data, off)[0]
        elif c["type"] == "u64":
            got = struct.unpack_from("<Q", image.data, off)[0]
        else:
            raise ValueError("unknown constant type")
        if got != c["value"]:
            raise ValueError(f"rodata constant mismatch {c['name']}")
    for a in closure["instruction_anchors"]:
        off = image.offset(int(a["va"], 16))
        want = bytes.fromhex(a["bytes_hex"])
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch {a['name']}")
    live = image.locations()
    for loc in closure["locations"]:
        va = int(loc["va"], 16)
        if live.get(va) != loc["file"]:
            raise ValueError(f"Location {hex(va)} file mismatch")
        _, line, col = struct.unpack_from("<QII", image.data, image.offset(va) + 8)
        if (line, col) != (loc["line"], loc["column"]):
            raise ValueError(f"Location {hex(va)} line/column mismatch")
    return {
        "rodata_literals": len(closure["rodata_literals"]),
        "rodata_constants": len(closure["rodata_constants"]),
        "instruction_anchors": len(closure["instruction_anchors"]),
        "location_records": len(closure["locations"]),
        "location_files": sorted({loc["file"] for loc in closure["locations"]}),
    }


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    raw = (ROOT / TARGET_REL).read_bytes()
    if hashlib.sha256(raw).hexdigest() != TARGET_SHA256:
        raise ValueError("target sha256 mismatch")
    image = own.Image(raw)
    fdes = own.load_fdes(raw)
    fde_map = dict(fdes)
    starts = [a for a, _ in fdes]
    fde_starts = set(fde_map)

    closure = json.loads(CLOSURE_RECORDS.read_text())
    data_items = _verify_data_items(image, closure)

    closure_fdes: dict[int, dict] = {}
    loc_by_va = {int(loc["va"], 16): loc for loc in closure["locations"]}
    for r in closure["referencing_fdes"]:
        va = int(r["start"], 16)
        locs = sorted({f"{loc_by_va[int(v, 16)]['file']}:{loc_by_va[int(v, 16)]['line']}" for v in r["location_vas"]})
        closure_fdes[va] = {"size": r["size"], "locations": locs}

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_evm: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        if w["component"] == COMPONENT:
            reg_evm[w["start"]] = {"end": w["end"], "label": w.get("label", ""), "id": w["id"]}

    residual: dict[int, int] = {}
    with RESIDUAL_TSV.open() as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            if row["same_neighbour_attribution_inference"] == "first-party:" + COMPONENT:
                residual[int(row["start_va"], 16)] = int(row["end_va"], 16)
    still_unregistered = {va for va in residual if va not in va_to_comp}

    tb, toff, tsize = image.sections[".text"]
    text = raw[toff : toff + tsize]
    methods = {int(m["rodata_va"], 16): m["method"] for m in closure["rpc_methods"]}
    for va, name in methods.items():
        _check_method_string(image, va, name)
    xrefs = _method_xrefs(image, tb, text, methods, starts, fdes)
    method_rows = []
    for va, name in sorted(methods.items(), key=lambda kv: kv[1]):
        method_rows.append({"method": name, "rodata_va": hex(va), "xref_fdes": [hex(f) for f in xrefs.get(va, [])]})
    method_fdes: dict[int, set[str]] = collections.defaultdict(set)
    for va, fl in xrefs.items():
        for f in fl:
            method_fdes[f].add(methods[va])

    lock_scoped = _lock_scoped_closures(raw, image, fde_map, fde_starts, closure_fdes)
    union_vas = sorted(set(closure_fdes) | set(reg_evm) | set(residual) | set(method_fdes) | set(lock_scoped) | set(ROOT_FDES.values()))
    union_set = set(union_vas)
    missing = [hex(v) for v in union_vas if v not in fde_map]
    if missing:
        raise ValueError(f"unified VAs missing from .eh_frame FDE index: {missing[:10]}")
    for va, w in reg_evm.items():
        if fde_map[va] != w["end"]:
            raise ValueError(f"registered window end mismatch at {hex(va)}")
    for va, end in residual.items():
        if fde_map[va] != end:
            raise ValueError(f"residual extent mismatch at {hex(va)}")
    for va, r in closure_fdes.items():
        if fde_map[va] - va != r["size"]:
            raise ValueError(f"closure size mismatch at {hex(va)}")
    for va, ms in method_fdes.items():
        for va_m, name in methods.items():
            if name in ms and not _check_xref_in_fde(image, va, fde_map[va], va_m):
                raise ValueError("method xref not reproducible")

    # Branch graph inside the union plus data-pointer references.
    calls: dict[int, list[int]] = {}
    jmps: dict[int, list[int]] = {}
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()
    internal_edges = 0
    for va in union_vas:
        end = fde_map[va]
        off = image.offset(va)
        c, j = _scan_branches(raw[off : off + (end - va)], va, end, fde_starts)
        calls[va], jmps[va] = c, j
        for t in c + j:
            if t in union_set:
                internal_edges += 1
            elif t in va_to_comp:
                outbound_by_comp[va_to_comp[t]] += 1
            else:
                outbound_uncompared.add(t)
    data_ptr: set[int] = set()
    for place, addend in image.relative.items():
        if addend in union_set and (image.within(place, ".data.rel.ro") or image.within(place, ".data")):
            data_ptr.add(addend)

    def bfs(seeds: set[int]) -> set[int]:
        seen = set(seeds)
        todo = list(seeds)
        while todo:
            v = todo.pop()
            for t in calls[v] + jmps[v]:
                if t in union_set and t not in seen:
                    seen.add(t)
                    todo.append(t)
        return seen

    roots = set(ROOT_FDES.values())
    reach_direct = bfs(roots)
    reach_with_vtables = bfs(roots | data_ptr)

    rows = ["start_va\tend_va\tsize\tin_closure\tin_registered\tin_bracketed_residual\tin_method_xref\tin_lock_scoped\treach\tlabel"]
    cat_counts: collections.Counter[str] = collections.Counter()
    tot_bytes = reg_bytes = 0
    unregistered = []
    for va in union_vas:
        end = fde_map[va]
        size = end - va
        in_c, in_r, in_b, in_m = va in closure_fdes, va in reg_evm, va in residual, va in method_fdes
        in_l = va in lock_scoped
        reach = "root" if va in roots else "direct_call" if va in reach_direct else "data_pointer" if va in reach_with_vtables else "unreached"
        for name, flag in (("closure_location", in_c), ("registered_window", in_r), ("bracketed_residual", in_b), ("method_xref", in_m), ("lock_scoped_closure", in_l)):
            if flag:
                cat_counts[name] += 1
        cat_counts["reach_" + reach] += 1
        tot_bytes += size
        if in_r:
            reg_bytes += size
        else:
            unregistered.append(va)
        if in_r:
            label = reg_evm[va]["label"]
        elif in_c:
            label = "closure: " + ",".join(closure_fdes[va]["locations"])
        elif in_b:
            label = "bracketed residual" + (": " + ",".join(sorted(method_fdes[va])) if in_m else "")
        elif in_l:
            label = "lock-scoped closure: evm_rpc.rs closure " + lock_scoped[va]["caller"] + " -> base lock_id helper " + lock_scoped[va]["lock_helper"] + " (abci_state) -> std shim " + lock_scoped[va]["std_shim"]
        else:
            label = "method xref: " + ",".join(sorted(method_fdes[va]))
        label = label.replace("\t", " ").replace("\n", " ")
        rows.append(f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_c)}\t{int(in_r)}\t{int(in_b)}\t{int(in_m)}\t{int(in_l)}\t{reach}\t{label}")
    tsv_text = "\n".join(rows) + "\n"

    unmatched = [{"start": hex(v), "end": hex(fde_map[v]), "size": fde_map[v] - v} for v in unregistered]
    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": COMPONENT,
        "issue": 3922,
        "target_binary": {"path": TARGET_REL, "size": len(raw), "sha256": TARGET_SHA256, "coordinate_system": "ELF virtual address"},
        "source_counts": {
            "closure_location_fdes": len(closure_fdes),
            "registered_evm_rpc_windows": len(reg_evm),
            "bracketed_residual_fdes": len(residual),
            "bracketed_residual_fdes_still_unregistered": len(still_unregistered),
            "method_xref_fdes": len(method_fdes),
            "lock_scoped_closure_fdes": len(lock_scoped),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": tot_bytes,
            "registered_bytes_in_unified_set": reg_bytes,
            "unified_fdes_without_registered_window": len(unregistered),
            "unified_bytes_without_registered_window": tot_bytes - reg_bytes,
        },
        "category_counts": dict(sorted(cat_counts.items())),
        "bracketed_residual_extents": [{"start": hex(v), "end": hex(e), "size": e - v, "registered_now": v in va_to_comp} for v, e in sorted(residual.items())],
        "lock_scoped_closures": [lock_scoped[v] for v in sorted(lock_scoped)],
        "rpc_methods": method_rows,
        "rpc_method_roots": {k: {"va": hex(v), "end": hex(fde_map[v])} for k, v in ROOT_FDES.items()},
        "data_items_verified": data_items,
        "call_graph_summary": {
            "roots": len(roots),
            "internal_e8_e9_edges": internal_edges,
            "reachable_from_roots_by_direct_branches": len(reach_direct),
            "relocated_data_pointers_to_unified_fdes": len(data_ptr),
            "reachable_with_data_pointer_seeds": len(reach_with_vtables),
            "unified_fdes_not_reached": len(union_set) - len(reach_with_vtables),
            "outbound_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_distinct_uncompared_callees": len(outbound_uncompared),
            "note": (
                "Edges are direct E8/E9 landings on .eh_frame FDE starts; indirect calls through "
                "vtables or dyn dispatch are not resolved. Callees outside the unified set belong to "
                "dependency or sibling components, so total_function_windows stays null for identity."
            ),
        },
        "unregistered_unified_fdes": unmatched,
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(records: dict, tsv_text: str, fde_map: dict[int, int], image, required: set[int]) -> None:
    if records.get("target_binary", {}).get("sha256") != TARGET_SHA256:
        raise ValueError("target sha256 mismatch")
    if hashlib.sha256(tsv_text.encode()).hexdigest() != records.get("inventory_tsv_sha256"):
        raise ValueError("inventory.tsv sha256 drift")
    lines = tsv_text.splitlines()
    if len(lines) < 2:
        raise ValueError("empty inventory.tsv")
    seen: set[int] = set()
    n_reg = n_res = 0
    for row in csv.DictReader(lines, delimiter="\t"):
        va, end, size = int(row["start_va"], 16), int(row["end_va"], 16), int(row["size"])
        if va not in fde_map:
            raise ValueError(f"VA {hex(va)} not in #115 .eh_frame")
        if fde_map[va] != end or end - va != size:
            raise ValueError(f"FDE extent mismatch at {hex(va)}")
        seen.add(va)
        n_reg += int(row["in_registered"])
        n_res += int(row["in_bracketed_residual"])
    sc = records["source_counts"]
    if len(seen) != sc["unified_distinct_fdes"]:
        raise ValueError("unified_distinct_fdes count mismatch")
    if n_reg != sc["registered_evm_rpc_windows"] or n_res != sc["bracketed_residual_fdes"]:
        raise ValueError("registered/residual row count mismatch")
    if required - seen:
        raise ValueError(f"required VAs missing from unified inventory: {len(required - seen)}")
    for m in records["rpc_methods"]:
        va = int(m["rodata_va"], 16)
        off = image.offset(va)
        if image.data[off : off + len(m["method"])] != m["method"].encode():
            raise ValueError(f"method literal corrupted: {m['method']}")
        if not m["xref_fdes"]:
            raise ValueError(f"method without handler xref: {m['method']}")
        for f in m["xref_fdes"]:
            fv = int(f, 16)
            if fv not in seen or not _check_xref_in_fde(image, fv, fde_map[fv], va):
                raise ValueError(f"method xref invalid: {m['method']} {f}")
    if len(records["rpc_methods"]) != 29:
        raise ValueError("rpc method count != 29")


def run_negative_controls(records: dict, tsv_text: str, fde_map, image, required: set[int]) -> list[str]:
    lines = tsv_text.splitlines()
    out = []

    def rehash(rec, tsv):
        r = copy.deepcopy(rec)
        r["inventory_tsv_sha256"] = hashlib.sha256(tsv.encode()).hexdigest()
        return r

    def expect_reject(name, rec, tsv):
        try:
            validate_records(rec, tsv, fde_map, image, required)
        except ValueError:
            out.append(name)
            return
        raise AssertionError(f"control {name} accepted corrupted input")

    p = lines[1].split("\t")
    p[1] = hex(int(p[1], 16) + 1)
    bad = "\n".join([lines[0], "\t".join(p)] + lines[2:]) + "\n"
    expect_reject("corrupted_fde_end", rehash(records, bad), bad)

    p = lines[1].split("\t")
    p[0] = "0xdeadbeef"
    bad = "\n".join([lines[0], "\t".join(p)] + lines[2:]) + "\n"
    expect_reject("unknown_va_outside_eh_frame", rehash(records, bad), bad)

    rec = copy.deepcopy(records)
    m = rec["rpc_methods"][0]
    m["method"] = "x" + m["method"][1:]
    expect_reject("tampered_method_literal", rec, tsv_text)

    reg_rows = [ln for ln in lines[1:] if ln.split("\t")[4] == "1"]
    drop = reg_rows[0].split("\t")[0]
    bad = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith(drop + "\t")]) + "\n"
    rec = rehash(records, bad)
    rec["source_counts"]["unified_distinct_fdes"] -= 1
    rec["source_counts"]["registered_evm_rpc_windows"] -= 1
    expect_reject("dropped_registered_window", rec, bad)

    res_rows = [ln for ln in lines[1:] if ln.split("\t")[5] == "1"]
    drop = res_rows[0].split("\t")[0]
    bad = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith(drop + "\t")]) + "\n"
    rec = rehash(records, bad)
    rec["source_counts"]["unified_distinct_fdes"] -= 1
    rec["source_counts"]["bracketed_residual_fdes"] -= 1
    expect_reject("dropped_bracketed_residual", rec, bad)

    rec = copy.deepcopy(records)
    rec["rpc_methods"][0]["xref_fdes"] = [lines[1].split("\t")[0]]
    if records["rpc_methods"][0]["xref_fdes"] == rec["rpc_methods"][0]["xref_fdes"]:
        rec["rpc_methods"][0]["xref_fdes"] = [lines[2].split("\t")[0]]
    expect_reject("wrong_method_xref_fde", rec, tsv_text)

    rec = copy.deepcopy(records)
    rec["inventory_tsv_sha256"] = "0" * 64
    expect_reject("inventory_tsv_sha256_mismatch", rec, tsv_text)
    return out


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
    raw = (ROOT / TARGET_REL).read_bytes()
    image = own.Image(raw)
    fde_map = dict(own.load_fdes(raw))
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    live_vas = {int(r["start_va"], 16) for r in csv.DictReader(live_tsv.splitlines(), delimiter="\t")}
    # The registry may legitimately grow after this packet; committed rows must stay a subset.
    if not committed_vas <= live_vas:
        raise ValueError("committed inventory contains FDEs no longer derived")
    required = committed_vas
    validate_records(committed_rec, committed_tsv, fde_map, image, required)
    controls = run_negative_controls(committed_rec, committed_tsv, fde_map, image, required)
    sc = committed_rec["source_counts"]
    print(
        f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
        f"closure={sc['closure_location_fdes']}, registered={sc['registered_evm_rpc_windows']}, "
        f"bracketed={sc['bracketed_residual_fdes']}, method_xref={sc['method_xref_fdes']}, "
        f"methods={len(committed_rec['rpc_methods'])}, controls={len(controls)}/7 rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
