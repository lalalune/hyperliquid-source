#!/usr/bin/env python3
"""Independent zero-peeking relocation placement (Wave 4) for node #115 first-party
`storage` (#3910) windows using ELF dynamic tables and strictly disjoint non-target
registered symbol witnesses (`0` mismatches).

Zero-peeking discipline:
  - Target `.text` bytes inside the upgraded `storage` windows are NEVER read or passed
    to the placement function.
  - Only compiled ELF relocation symbol names recorded in each upstream packet's
    `bindings`/`references` metadata (ignoring all target/destination/callee/slot address
    fields) are used as relocation keys.
  - Relocations are resolved exclusively from:
      1. `#115` ELF `.plt` stubs (parsed from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`)
      2. `#115` ELF `.rela.dyn` `R_X86_64_GLOB_DAT` / `R_X86_64_64` GOT slots
      3. Disjoint registered witness windows (`witness_ids & target_ids == empty set`,
         `witness_vas & target_vas == empty set`) whose exact symbol name maps uniquely
         to one `#115` VA (`kind in (2, 4)` direct calls, or `kind in (9, 41, 42)` via a
         unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slot).
  - Relocations with a `relaxation` field or unresolved symbols remain untouched at their
    original compiled bytes and stay in `remaining_relocations`.
  - Pre-promotion upstream source/relocation inputs and witness metadata are pinned in
    `inputs.json` so `--rebuild` and `--check` remain bit-identical before and after
    sharded registry promotion.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
INPUTS_PATH = PACKET_DIR / "inputs.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
OFFLINE_LOG_PATH = PACKET_DIR / "offline.log"
WAVE3_COMPARISON_PATH = (
    REPO_ROOT / "research" / "work-items" / "RE-009-i3910-storage-relocations-wave3" / "comparison.json"
)
REL_DIR = "research/work-items/RE-009-i3910-storage-relocations-wave4"
REL_PLACED = f"{REL_DIR}/placed.bin"
REL_COMPARISON = f"{REL_DIR}/comparison.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
sys.path.append(str(REPO_ROOT / 'research/work-items/RE-001-node115-function-owners'))
from moved import restore  # noqa: E402  (windows moved to other components since this packet was built)

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105_896_032
TEXT_PREFIX_RE = re.compile(r"^\.text\.(?:unlikely\.)?")
MANIFEST_FILES = ("inputs.json", "placed.bin", "comparison.json", "rebuild.py", "README.md")


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise RuntimeError(f"binary size mismatch: {len(data)} != {EXPECTED_BINARY_SIZE}")
    digest = sha256_bytes(data)
    if digest != EXPECTED_BINARY_SHA256:
        raise RuntimeError(f"binary SHA-256 mismatch: {digest} != {EXPECTED_BINARY_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


def va_to_off(secs: dict, va: int) -> int:
    for sec in secs.values():
        if sec["address"] <= va < sec["address"] + sec["size"]:
            return sec["offset"] + (va - sec["address"])
    raise RuntimeError(f"VA {hex(va)} not mapped")


class ElfSymbolTables:
    """Pure ELF dynamic/PLT/GOT metadata parsed strictly without reading `.text`."""

    def __init__(self, bin_data: bytes, secs: dict):
        dynsym_s = secs[".dynsym"]
        dynstr_s = secs[".dynstr"]
        dynstr = bin_data[dynstr_s["offset"] : dynstr_s["offset"] + dynstr_s["size"]]

        def get_dynstr(off: int) -> str:
            end = dynstr.index(b"\x00", off)
            return dynstr[off:end].decode("utf-8", "replace")

        dynsym_names = [
            get_dynstr(struct.unpack_from("<I", bin_data, pos)[0])
            for pos in range(dynsym_s["offset"], dynsym_s["offset"] + dynsym_s["size"], 24)
        ]

        self.got_by_sym: dict[str, int] = {}
        self.got_by_target: dict[int, list[int]] = {}
        rd = secs[".rela.dyn"]
        for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", bin_data, pos)
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            if r_type == 8:  # R_X86_64_RELATIVE
                self.got_by_target.setdefault(r_add, []).append(r_off)
            elif r_type in (6, 1):  # R_X86_64_GLOB_DAT / R_X86_64_64
                name = dynsym_names[r_sym]
                if name:
                    self.got_by_sym[name] = r_off

        rp = secs[".rela.plt"]
        plt_got_to_sym: dict[int, str] = {}
        for pos in range(rp["offset"], rp["offset"] + rp["size"], 24):
            r_off, r_info, _ = struct.unpack_from("<QQq", bin_data, pos)
            if (r_info & 0xFFFFFFFF) == 7:  # R_X86_64_JUMP_SLOT
                plt_got_to_sym[r_off] = dynsym_names[r_info >> 32]

        plt_s = secs[".plt"]
        plt_va = plt_s["address"]
        plt_bytes = bin_data[plt_s["offset"] : plt_s["offset"] + plt_s["size"]]
        self.plt_stub_by_sym: dict[str, int] = {}
        for off in range(0, len(plt_bytes), 16):
            if plt_bytes[off : off + 2] == b"\xff\x25":
                disp = struct.unpack_from("<i", plt_bytes, off + 2)[0]
                got_va = plt_va + off + 6 + disp
                if got_va in plt_got_to_sym:
                    self.plt_stub_by_sym[plt_got_to_sym[got_va]] = plt_va + off


def _parse_addr(val: object) -> int | None:
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        try:
            return int(val, 16) if val.startswith("0x") else int(val)
        except ValueError:
            return None
    return None


def resolve_pointer(
    data: object, pointer: list, start_va: int | None = None, end_va: int | None = None
) -> tuple[dict, list]:
    if start_va is not None and len(pointer) >= 3 and isinstance(pointer[-2], int) and isinstance(pointer[-1], str):
        container = data
        for key in pointer[:-2]:
            container = container[key]
        if isinstance(container, list):
            idx = pointer[-2]
            field = pointer[-1]
            if 0 <= idx < len(container) and isinstance(container[idx], dict):
                cand = container[idx]
                cst = _parse_addr(cand.get("start"))
                cend = _parse_addr(cand.get("end"))
                if cst == start_va and (end_va is None or cend is None or cend == end_va):
                    return cand, cand[field]
            matches = [
                it
                for it in container
                if isinstance(it, dict)
                and _parse_addr(it.get("start")) == start_va
                and (end_va is None or _parse_addr(it.get("end")) in (None, end_va))
                and isinstance(it.get(field), list)
            ]
            if len(matches) == 1:
                return matches[0], matches[0][field]

    parent = data
    for key in pointer[:-1]:
        parent = parent[key]
    return parent, parent[pointer[-1]]


def extract_compiled_reloc_symbols(parent: dict, relocs: list[dict], start_va: int) -> dict[int, str]:
    """Extract ONLY compiled ELF relocation symbol names (never any `#115` target addresses)."""
    rel_offs = sorted(int(r["offset"]) for r in relocs)
    sym_by_off: dict[int, str] = {}
    for list_key in ("bindings", "references"):
        items = parent.get(list_key) or []
        for entry in items:
            if not isinstance(entry, dict):
                continue
            sym = entry.get("symbol") or entry.get("label") or ""
            if not isinstance(sym, str) or not sym:
                continue
            if "offset" in entry:
                sym_by_off[int(entry["offset"])] = sym
            elif "site" in entry:
                raw_site = entry["site"]
                site = int(raw_site, 16) if isinstance(raw_site, str) else int(raw_site)
                rel_site = site - start_va
                cands = [ro for ro in rel_offs if rel_site + 1 <= ro <= rel_site + 6]
                if len(cands) == 1:
                    sym_by_off[cands[0]] = sym
    return sym_by_off


def decode_source_body(file_bytes: bytes, encoding: str, offset: int, size: int) -> bytes:
    if encoding == "hex":
        decoded = bytes.fromhex(file_bytes.decode("ascii"))
    elif encoding == "binary":
        decoded = file_bytes
    else:
        raise RuntimeError(f"unsupported source encoding: {encoding}")
    body = decoded[offset : offset + size]
    if len(body) != size:
        raise RuntimeError(f"source slice truncated: {len(body)} != {size}")
    return body


def place_window_zero_peeking(
    source_body: bytes,
    start_va: int,
    relocs: list[dict],
    sym_by_off: dict[int, str],
    elf: ElfSymbolTables,
    witness_sym_to_va: dict[str, tuple[int, str]],
) -> tuple[bytes, list[dict], list[dict]]:
    """Pure zero-peeking relocation placement. Target `.text` bytes are NOT an input."""
    placed = bytearray(source_body)
    placed_records: list[dict] = []
    remaining_relocs: list[dict] = []

    for r in relocs:
        off = int(r["offset"])
        kind = int(r.get("kind", r.get("type", 0)))
        addend = int(r.get("addend", -4))
        width = int(r.get("width", r.get("size", 4)))
        if width != 4 or "relaxation" in r:
            remaining_relocs.append(r)
            continue

        sym = sym_by_off.get(off, "")
        if not sym:
            remaining_relocs.append(r)
            continue

        s0 = TEXT_PREFIX_RE.sub("", sym)
        pred_va: int | None = None
        basis: str | None = None
        witness_id: str | None = None

        if kind in (2, 4) and sym in elf.plt_stub_by_sym:
            pred_va = elf.plt_stub_by_sym[sym]
            basis = "plt_stub"
        elif kind in (9, 41, 42) and sym in elf.got_by_sym:
            pred_va = elf.got_by_sym[sym]
            basis = "got_glob_dat"
        else:
            hit = witness_sym_to_va.get(sym) or witness_sym_to_va.get(s0)
            if hit is not None:
                tva, wid = hit
                if kind in (2, 4):
                    pred_va = tva
                    basis = "call_witness_exact"
                    witness_id = wid
                elif kind in (9, 41, 42):
                    gslots = elf.got_by_target.get(tva, [])
                    if len(gslots) == 1:
                        pred_va = gslots[0]
                        basis = "got_witness_exact"
                        witness_id = wid

        if pred_va is None:
            remaining_relocs.append(r)
            continue

        disp = pred_va - (start_va + off) + addend
        if not (-0x80000000 <= disp <= 0x7FFFFFFF):
            remaining_relocs.append(r)
            continue

        struct.pack_into("<i", placed, off, disp)
        entry = {
            "offset": off,
            "kind": kind,
            "addend": addend,
            "symbol": sym,
            "basis": basis,
            "predicted_va": hex(pred_va),
            "displacement": disp,
        }
        if witness_id is not None:
            entry["witness_id"] = witness_id
        placed_records.append(entry)

    return bytes(placed), placed_records, remaining_relocs


def discover_inputs(elf: ElfSymbolTables) -> dict:
    reg = byte_progress.load_registry(REPO_ROOT)
    reg = {**reg, "windows": restore(reg["windows"])}
    w3_ids: set[str] = set()
    if WAVE3_COMPARISON_PATH.exists():
        w3 = json.loads(WAVE3_COMPARISON_PATH.read_text(encoding="utf-8"))
        w3_ids = {r["id"] for r in (w3.get("records") or w3.get("windows") or [])}

    file_cache: dict[str, bytes] = {}
    json_cache: dict[str, object] = {}

    def read_rel(rel_path: str) -> bytes:
        if rel_path not in file_cache:
            file_cache[rel_path] = (REPO_ROOT / rel_path).read_bytes()
        return file_cache[rel_path]

    def load_json_rel(rel_path: str) -> object:
        if rel_path not in json_cache:
            json_cache[rel_path] = json.loads(read_rel(rel_path).decode("utf-8"))
        return json_cache[rel_path]

    candidate_targets: list[tuple[dict, list[dict], dict[int, str]]] = []
    for rec in reg["windows"]:
        if rec.get("component") != "storage" or rec["id"] in w3_ids:
            continue
        rs = rec.get("relocations")
        if not isinstance(rs, dict) or "path" not in rs or "pointer" not in rs:
            continue
        jdata = load_json_rel(rs["path"])
        parent, relocs = resolve_pointer(jdata, rs["pointer"])
        if not relocs:
            continue
        sym_by_off = extract_compiled_reloc_symbols(parent, relocs, int(rec["start"]))
        if sym_by_off:
            candidate_targets.append((rec, relocs, sym_by_off))

    candidate_ids = {r[0]["id"] for r in candidate_targets}
    non_target_by_va = {int(r["start"]): r for r in reg["windows"] if r["id"] not in candidate_ids}

    # Build symbol -> dict(va -> (witness_id, evidence_path_or_None)) strictly from non-target windows
    sym_sources: dict[str, dict[int, tuple[str, str | None]]] = {}
    ev_files: set[str] = set()
    for rec in reg["windows"]:
        if rec["id"] in candidate_ids:
            continue
        va = int(rec["start"])
        wid = rec["id"]
        lbl = rec.get("label", "")
        if lbl:
            sym_sources.setdefault(lbl, {})[va] = (wid, None)
            tok = lbl.split()[-1]
            if tok:
                sym_sources.setdefault(tok, {})[va] = (wid, None)
        ev = rec.get("evidence")
        if isinstance(ev, str) and ev.endswith(".json") and rec.get("component") == "foundation":
            ev_files.add(ev)

    for ev in sorted(ev_files):
        p = REPO_ROOT / ev
        if not p.exists():
            continue
        try:
            jdata = json.loads(p.read_bytes().decode("utf-8"))
        except Exception:
            continue
        items: list = []
        if isinstance(jdata, dict):
            for k in ("records", "windows", "matches", "entries", "functions"):
                if isinstance(jdata.get(k), list):
                    items.extend(jdata[k])
        elif isinstance(jdata, list):
            items = jdata
        for it in items:
            if not isinstance(it, dict):
                continue
            st = it.get("start")
            if st is None:
                continue
            st_int = int(st, 16) if isinstance(st, str) and st.startswith("0x") else int(st)
            wrec = non_target_by_va.get(st_int)
            if wrec is None:
                continue
            for sk in ("source_symbol", "symbol", "mangled", "symbol_name", "name"):
                sv = it.get(sk)
                if isinstance(sv, str) and sv:
                    if "$LT$" in sv and not re.search(r"17h[0-9a-f]{16}E$", sv):
                        continue
                    sym_sources.setdefault(sv, {})[st_int] = (wrec["id"], ev)

    unique_sym_to_va: dict[str, tuple[int, str, str | None]] = {}
    for sym, va_map in sym_sources.items():
        if len(va_map) == 1:
            tva, (wid, ev) = next(iter(va_map.items()))
            unique_sym_to_va[sym] = (tva, wid, ev)

    witness_sym_map_simple = {s: (v[0], v[1]) for s, v in unique_sym_to_va.items()}

    pinned_targets: list[dict] = []
    used_witness_syms: dict[str, tuple[int, str, str | None]] = {}
    pinned_file_hashes: dict[str, str] = {}

    for rec, relocs, sym_by_off in sorted(candidate_targets, key=lambda x: (int(x[0]["start"]), x[0]["id"])):
        va = int(rec["start"])
        end = int(rec["end"])
        size = end - va
        src = rec["source"]
        src_bytes = read_rel(src["path"])
        body = decode_source_body(src_bytes, src["encoding"], int(src.get("offset", 0)), size)
        _, placed_recs, _ = place_window_zero_peeking(body, va, relocs, sym_by_off, elf, witness_sym_map_simple)
        if not placed_recs:
            continue

        pinned_file_hashes[src["path"]] = sha256_bytes(src_bytes)
        pinned_file_hashes[rec["relocations"]["path"]] = sha256_bytes(read_rel(rec["relocations"]["path"]))

        for pr in placed_recs:
            if "witness_id" in pr:
                sym = pr["symbol"]
                s0 = TEXT_PREFIX_RE.sub("", sym)
                key = sym if sym in unique_sym_to_va else s0
                used_witness_syms[key] = unique_sym_to_va[key]

        pinned_targets.append(
            {
                "id": rec["id"],
                "label": rec["label"],
                "component": rec["component"],
                "start": va,
                "end": end,
                "size": size,
                "target_body_sha256": rec["target_body_sha256"],
                "source_path": src["path"],
                "source_encoding": src["encoding"],
                "source_offset": int(src.get("offset", 0)),
                "source_body_sha256": src["body_sha256"],
                "relocations_path": rec["relocations"]["path"],
                "relocations_pointer": rec["relocations"]["pointer"],
                "upstream_evidence": rec["evidence"],
            }
        )

    reg_by_id = {r["id"]: r for r in reg["windows"]}
    witness_entries: list[dict] = []
    for sym in sorted(used_witness_syms):
        tva, wid, ev = used_witness_syms[sym]
        wrec = reg_by_id[wid]
        if ev is not None:
            pinned_file_hashes[ev] = sha256_bytes(read_rel(ev))
        witness_entries.append(
            {
                "symbol": sym,
                "witness_id": wid,
                "witness_component": wrec["component"],
                "witness_start": tva,
                "witness_label": wrec["label"],
                "evidence_path": ev,
            }
        )

    target_ids = {t["id"] for t in pinned_targets}
    target_vas = {t["start"] for t in pinned_targets}
    witness_ids = {w["witness_id"] for w in witness_entries}
    witness_vas = {w["witness_start"] for w in witness_entries}
    if target_ids & witness_ids or target_vas & witness_vas:
        raise RuntimeError("witness/target disjointness violated during discovery")

    return {
        "schema_version": 1,
        "target": "node115",
        "target_sha256": EXPECTED_BINARY_SHA256,
        "component": "storage",
        "pinned_file_sha256": dict(sorted(pinned_file_hashes.items())),
        "witnesses": witness_entries,
        "targets": pinned_targets,
    }


def load_verified_witness_map(inputs: dict, reg_by_id: dict[str, dict]) -> dict[str, tuple[int, str]]:
    pinned_hashes = inputs["pinned_file_sha256"]
    target_ids = {t["id"] for t in inputs["targets"]}
    target_vas = {int(t["start"]) for t in inputs["targets"]}
    ev_cache: dict[str, object] = {}

    def load_ev(ev_path: str) -> object:
        if ev_path not in ev_cache:
            raw = (REPO_ROOT / ev_path).read_bytes()
            ev_cache[ev_path] = json.loads(raw.decode("utf-8"))
        return ev_cache[ev_path]

    witness_sym_to_va: dict[str, tuple[int, str]] = {}
    for w in inputs["witnesses"]:
        wid = w["witness_id"]
        wstart = int(w["witness_start"])
        sym = w["symbol"]
        if wid in target_ids or wstart in target_vas:
            raise RuntimeError(f"witness {wid} overlaps targets")
        live = reg_by_id.get(wid)
        if live is None:
            raise RuntimeError(f"witness {wid} missing from live registry")
        if int(live["start"]) != wstart:
            raise RuntimeError(f"witness {wid} start VA drifted: {hex(live['start'])} != {hex(wstart)}")

        # Re-verify that the symbol actually belongs to this witness (via label or pinned evidence JSON)
        ev_path = w["evidence_path"]
        verified = False
        lbl = live.get("label", "")
        if sym == lbl or sym == (lbl.split()[-1] if lbl else ""):
            verified = True
        elif ev_path is not None:
            jdata = load_ev(ev_path)
            items: list = []
            if isinstance(jdata, dict):
                for k in ("records", "windows", "matches", "entries", "functions"):
                    if isinstance(jdata.get(k), list):
                        items.extend(jdata[k])
            elif isinstance(jdata, list):
                items = jdata
            for it in items:
                if not isinstance(it, dict):
                    continue
                st = it.get("start")
                if st is None:
                    continue
                st_int = int(st, 16) if isinstance(st, str) and st.startswith("0x") else int(st)
                if st_int != wstart:
                    continue
                for sk in ("source_symbol", "symbol", "mangled", "symbol_name", "name"):
                    if it.get(sk) == sym:
                        verified = True
                        break
                if verified:
                    break
        if not verified:
            raise RuntimeError(f"witness {wid} could not be re-verified for symbol {sym}")
        if sym in witness_sym_to_va and witness_sym_to_va[sym][0] != wstart:
            raise RuntimeError(f"ambiguous witness symbol {sym}")
        witness_sym_to_va[sym] = (wstart, wid)

    return witness_sym_to_va


def run_placement(inputs: dict, bin_data: bytes, secs: dict, elf: ElfSymbolTables) -> tuple[bytes, dict]:
    reg = byte_progress.load_registry(REPO_ROOT)
    reg = {**reg, "windows": restore(reg["windows"])}
    reg_by_id = {r["id"]: r for r in reg["windows"]}
    witness_sym_to_va = load_verified_witness_map(inputs, reg_by_id)
    pinned_hashes = inputs["pinned_file_sha256"]

    # Check disjointness against Wave 3
    if WAVE3_COMPARISON_PATH.exists():
        w3 = json.loads(WAVE3_COMPARISON_PATH.read_text(encoding="utf-8"))
        w3_ids = {r["id"] for r in (w3.get("records") or w3.get("windows") or [])}
        overlap = w3_ids & {t["id"] for t in inputs["targets"]}
        if overlap:
            raise RuntimeError(f"Wave 4 overlaps Wave 3 windows: {sorted(overlap)[:5]}")

    file_cache: dict[str, bytes] = {}
    json_cache: dict[str, object] = {}

    def read_pinned(rel_path: str, strict_file_hash: bool = True) -> bytes:
        if rel_path not in file_cache:
            raw = (REPO_ROOT / rel_path).read_bytes()
            if strict_file_hash and sha256_bytes(raw) != pinned_hashes[rel_path]:
                raise RuntimeError(f"pinned input SHA-256 changed: {rel_path}")
            file_cache[rel_path] = raw
        return file_cache[rel_path]

    def load_pinned_json(rel_path: str) -> object:
        if rel_path not in json_cache:
            json_cache[rel_path] = json.loads(read_pinned(rel_path, strict_file_hash=False).decode("utf-8"))
        return json_cache[rel_path]

    placed_chunks = bytearray()
    records: list[dict] = []
    basis_counts: dict[str, int] = {}
    total_bytes = 0
    total_relocs_before = 0
    total_relocs_placed = 0
    total_relocs_remaining = 0
    total_raw_equal_bytes_before = 0
    total_raw_equal_bytes_after = 0
    full_raw_equal_windows = 0
    full_raw_equal_bytes = 0
    mismatches = 0

    for t in inputs["targets"]:
        wid = t["id"]
        if wid not in reg_by_id:
            raise RuntimeError(f"target window {wid} missing from live registry")
        va = int(t["start"])
        end = int(t["end"])
        size = int(t["size"])
        if end - va != size:
            raise RuntimeError(f"invalid extent for {wid}")

        src_bytes = read_pinned(t["source_path"], strict_file_hash=False)
        source_body = decode_source_body(src_bytes, t["source_encoding"], int(t["source_offset"]), size)
        if sha256_bytes(source_body) != t["source_body_sha256"]:
            raise RuntimeError(f"source_body_sha256 mismatch for {wid}")

        jdata = load_pinned_json(t["relocations_path"])
        parent, relocs = resolve_pointer(jdata, t["relocations_pointer"], start_va=va, end_va=end)
        sym_by_off = extract_compiled_reloc_symbols(parent, relocs, va)

        # STRICT ZERO-PEEKING: bin_data / target_body is NOT passed into place_window_zero_peeking
        placed_body, placed_recs, remaining_relocs = place_window_zero_peeking(
            source_body, va, relocs, sym_by_off, elf, witness_sym_to_va
        )
        if not placed_recs:
            raise RuntimeError(f"no relocations placed for pinned target {wid}")

        # Separate post-placement verification against #115 .text
        target_off = va_to_off(secs, va)
        target_body = bin_data[target_off : target_off + size]
        if sha256_bytes(target_body) != t["target_body_sha256"]:
            raise RuntimeError(f"target_body_sha256 mismatch for {wid}")

        before_cmp = byte_progress.compare(source_body, target_body, relocs)
        if not before_cmp["relocation_qualified"]:
            raise RuntimeError(f"pre-placement window {wid} not relocation-qualified")

        for pr in placed_recs:
            off = pr["offset"]
            if placed_body[off : off + 4] != target_body[off : off + 4]:
                mismatches += 1
                raise RuntimeError(
                    f"zero-peeking placement mismatch in {wid} at +{off} ({pr['symbol']} via {pr['basis']})"
                )
            basis_counts[pr["basis"]] = basis_counts.get(pr["basis"], 0) + 1

        after_cmp = byte_progress.compare(placed_body, target_body, remaining_relocs)
        if after_cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(
                f"non-relocation diffs after placement in {wid}: {after_cmp['non_relocation_difference_offsets']}"
            )

        out_offset = len(placed_chunks)
        placed_chunks.extend(placed_body)

        total_bytes += size
        total_relocs_before += len(relocs)
        total_relocs_placed += len(placed_recs)
        total_relocs_remaining += len(remaining_relocs)
        total_raw_equal_bytes_before += before_cmp["raw_equal_bytes"]
        total_raw_equal_bytes_after += after_cmp["raw_equal_bytes"]
        if after_cmp["raw_equal"]:
            full_raw_equal_windows += 1
            full_raw_equal_bytes += size

        records.append(
            {
                "id": wid,
                "label": t["label"],
                "component": t["component"],
                "start": va,
                "end": end,
                "size": size,
                "source_offset": out_offset,
                "source_body_sha256": sha256_bytes(placed_body),
                "target_body_sha256": t["target_body_sha256"],
                "prior_source_path": t["source_path"],
                "prior_source_offset": int(t["source_offset"]),
                "prior_source_body_sha256": t["source_body_sha256"],
                "relocations_before": len(relocs),
                "relocations_placed": len(placed_recs),
                "relocations_remaining": len(remaining_relocs),
                "raw_equal_bytes_before": before_cmp["raw_equal_bytes"],
                "raw_equal_bytes_after": after_cmp["raw_equal_bytes"],
                "raw_equal_bytes_gained": after_cmp["raw_equal_bytes"] - before_cmp["raw_equal_bytes"],
                "raw_equal": after_cmp["raw_equal"],
                "relocation_qualified": after_cmp["relocation_qualified"],
                "placed": placed_recs,
                "relocations": remaining_relocs,
            }
        )

    placed_blob = bytes(placed_chunks)
    comparison = {
        "schema_version": 1,
        "packet": "RE-009-i3910-storage-relocations-wave4",
        "target": "node115",
        "target_sha256": EXPECTED_BINARY_SHA256,
        "component": "storage",
        "placed_path": REL_PLACED,
        "placed_sha256": sha256_bytes(placed_blob),
        "placed_bytes": len(placed_blob),
        "summary": {
            "windows": len(records),
            "bytes": total_bytes,
            "witness_count": len(inputs["witnesses"]),
            "relocations_before": total_relocs_before,
            "relocations_placed": total_relocs_placed,
            "relocations_remaining": total_relocs_remaining,
            "mismatches": mismatches,
            "raw_equal_bytes_before": total_raw_equal_bytes_before,
            "raw_equal_bytes_after": total_raw_equal_bytes_after,
            "raw_equal_bytes_gained": total_raw_equal_bytes_after - total_raw_equal_bytes_before,
            "full_raw_equal_windows": full_raw_equal_windows,
            "full_raw_equal_bytes": full_raw_equal_bytes,
            "basis_counts": dict(sorted(basis_counts.items())),
        },
        "records": records,
    }
    return placed_blob, comparison


def render_manifest() -> str:
    lines = []
    for name in MANIFEST_FILES:
        p = PACKET_DIR / name
        if not p.exists():
            raise RuntimeError(f"missing manifest file: {name}")
        lines.append(f"{sha256_bytes(p.read_bytes())}  {name}")
    return "\n".join(lines) + "\n"


def render_offline_log(comparison: dict) -> str:
    s = comparison["summary"]
    lines = [
        "packet: RE-009-i3910-storage-relocations-wave4",
        f"target_sha256: {EXPECTED_BINARY_SHA256}",
        f"windows: {s['windows']}",
        f"bytes: {s['bytes']}",
        f"witness_count: {s['witness_count']}",
        f"relocations_placed: {s['relocations_placed']}/{s['relocations_before']}",
        f"relocations_remaining: {s['relocations_remaining']}",
        f"mismatches: {s['mismatches']}",
        f"raw_equal_bytes_before: {s['raw_equal_bytes_before']}",
        f"raw_equal_bytes_after: {s['raw_equal_bytes_after']}",
        f"raw_equal_bytes_gained: {s['raw_equal_bytes_gained']}",
        f"full_raw_equal_windows: {s['full_raw_equal_windows']} ({s['full_raw_equal_bytes']} B)",
        f"basis_counts: {json.dumps(s['basis_counts'], sort_keys=True)}",
        f"placed_sha256: {comparison['placed_sha256']}",
    ]
    return "\n".join(lines) + "\n"


def run_negative_controls(
    inputs: dict,
    placed_blob: bytes,
    comparison: dict,
    bin_data: bytes,
    secs: dict,
    elf: ElfSymbolTables,
) -> dict[str, int]:
    """Run 5 negative-control suites across every upgraded window."""
    reg = byte_progress.load_registry(REPO_ROOT)
    reg = {**reg, "windows": restore(reg["windows"])}
    reg_by_id = {r["id"]: r for r in reg["windows"]}
    witness_sym_to_va = load_verified_witness_map(inputs, reg_by_id)
    file_cache: dict[str, bytes] = {}
    json_cache: dict[str, object] = {}

    def read_rel(rel_path: str) -> bytes:
        if rel_path not in file_cache:
            file_cache[rel_path] = (REPO_ROOT / rel_path).read_bytes()
        return file_cache[rel_path]

    def load_json_rel(rel_path: str) -> object:
        if rel_path not in json_cache:
            json_cache[rel_path] = json.loads(read_rel(rel_path).decode("utf-8"))
        return json_cache[rel_path]

    target_by_id = {t["id"]: t for t in inputs["targets"]}
    trunc_ok = 0
    shift_ok = 0
    bitflip_ok = 0
    va_plus_1_ok = 0
    reversibility_ok = 0

    for rec in comparison["records"]:
        wid = rec["id"]
        t = target_by_id[wid]
        va = int(rec["start"])
        size = int(rec["size"])
        off = int(rec["source_offset"])
        placed_body = placed_blob[off : off + size]
        target_off = va_to_off(secs, va)
        target_body = bin_data[target_off : target_off + size]
        rem_relocs = rec["relocations"]

        # 1. Truncation control
        try:
            byte_progress.compare(placed_body[:-1], target_body, rem_relocs)
        except Exception:
            trunc_ok += 1
        else:
            raise RuntimeError(f"truncation control did not fail for {wid}")

        # 2. Shift controls (+1..+6 bytes in .text)
        for delta in range(1, 7):
            shifted_target = bin_data[target_off + delta : target_off + delta + size]
            try:
                cmp_shift = byte_progress.compare(placed_body, shifted_target, rem_relocs)
            except ValueError:
                shift_ok += 1
            else:
                if cmp_shift["relocation_qualified"]:
                    raise RuntimeError(f"shift +{delta} unexpectedly qualified for {wid}")
                shift_ok += 1

        # 3. 1-bit flip control on a placed relocation byte (now unmasked!)
        placed_off = rec["placed"][0]["offset"]
        flipped = bytearray(placed_body)
        flipped[placed_off] ^= 0x01
        try:
            cmp_flip = byte_progress.compare(bytes(flipped), target_body, rem_relocs)
        except ValueError:
            bitflip_ok += 1
        else:
            if cmp_flip["relocation_qualified"]:
                raise RuntimeError(f"1-bit flip on placed byte unexpectedly qualified for {wid}")
            bitflip_ok += 1

        # 4. VA+1 displacement control: placing at va+1 must break every placed displacement
        src_bytes = read_rel(t["source_path"])
        source_body = decode_source_body(src_bytes, t["source_encoding"], int(t["source_offset"]), size)
        jdata = load_json_rel(t["relocations_path"])
        parent, orig_relocs = resolve_pointer(jdata, t["relocations_pointer"], start_va=va, end_va=int(t["end"]))
        sym_by_off = extract_compiled_reloc_symbols(parent, orig_relocs, va)
        wrong_va_body, _, wrong_rem = place_window_zero_peeking(
            source_body, va + 1, orig_relocs, sym_by_off, elf, witness_sym_to_va
        )
        try:
            cmp_va1 = byte_progress.compare(wrong_va_body, target_body, wrong_rem)
        except ValueError:
            va_plus_1_ok += 1
        else:
            if cmp_va1["relocation_qualified"]:
                raise RuntimeError(f"VA+1 placement unexpectedly qualified for {wid}")
            va_plus_1_ok += 1

        # 5. Reversibility control: restoring original 4 bytes at every placed offset reproduces source_body exactly
        reverted = bytearray(placed_body)
        for pr in rec["placed"]:
            po = pr["offset"]
            reverted[po : po + 4] = source_body[po : po + 4]
        if bytes(reverted) != source_body or sha256_bytes(bytes(reverted)) != t["source_body_sha256"]:
            raise RuntimeError(f"reversibility failed for {wid}")
        reversibility_ok += 1

    return {
        "trunc": trunc_ok,
        "shift": shift_ok,
        "bitflip": bitflip_ok,
        "va_plus_1": va_plus_1_ok,
        "reversibility": reversibility_ok,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--discover", action="store_true")
    mode.add_argument("--rebuild", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    bin_data, secs = load_binary()
    elf = ElfSymbolTables(bin_data, secs)

    if args.discover:
        inputs = discover_inputs(elf)
        INPUTS_PATH.write_text(json.dumps(inputs, indent=2) + "\n", encoding="utf-8")
    else:
        inputs = json.loads(INPUTS_PATH.read_text(encoding="utf-8"))

    placed_blob, comparison = run_placement(inputs, bin_data, secs, elf)
    comp_text = json.dumps(comparison, indent=2) + "\n"

    if args.check or args.self_test:
        if PLACED_PATH.read_bytes() != placed_blob:
            raise RuntimeError("placed.bin differs from fresh zero-peeking replay")
        if COMPARISON_PATH.read_text(encoding="utf-8") != comp_text:
            raise RuntimeError("comparison.json differs from fresh zero-peeking replay")
        expected_manifest = render_manifest()
        if MANIFEST_PATH.read_text(encoding="utf-8") != expected_manifest:
            raise RuntimeError("MANIFEST.sha256 differs from current packet files")
        s = comparison["summary"]
        if args.self_test:
            nc = run_negative_controls(inputs, placed_blob, comparison, bin_data, secs, elf)
            w_overlap = len(
                {w["witness_id"] for w in inputs["witnesses"]} & {t["id"] for t in inputs["targets"]}
            )
            print(
                f"PASS: {s['windows']}/{s['windows']} storage windows upgraded ({s['bytes']} B, "
                f"{s['mismatches']} mismatches, {s['relocations_placed']}/{s['relocations_before']} "
                f"relocs placed zero-peeking, +{s['raw_equal_bytes_gained']} raw-eq B, "
                f"{s['full_raw_equal_windows']}/{s['windows']} newly 100% raw-equal "
                f"({s['full_raw_equal_bytes']} B), witness_overlap={w_overlap}, "
                f"negative controls: {nc['trunc']} trunc, {s['windows']}x6 shift ({nc['shift']}), "
                f"{nc['bitflip']} bitflip, {nc['va_plus_1']} VA+1, {nc['reversibility']} reversibility)"
            )
            return 0
        print(
            f"CHECK OK: {s['windows']} windows ({s['bytes']} B), "
            f"{s['relocations_placed']}/{s['relocations_before']} relocs placed "
            f"(+{s['raw_equal_bytes_gained']} raw-eq B, {s['full_raw_equal_windows']} full raw-eq = "
            f"{s['full_raw_equal_bytes']} B, {s['mismatches']} mismatches)"
        )
        return 0

    PLACED_PATH.write_bytes(placed_blob)
    COMPARISON_PATH.write_text(comp_text, encoding="utf-8")
    OFFLINE_LOG_PATH.write_text(render_offline_log(comparison), encoding="utf-8")
    if (PACKET_DIR / "README.md").exists():
        MANIFEST_PATH.write_text(render_manifest(), encoding="utf-8")
    s = comparison["summary"]
    print(
        f"BUILT OK: {s['windows']} windows ({s['bytes']} B), "
        f"{s['relocations_placed']}/{s['relocations_before']} relocs placed "
        f"(+{s['raw_equal_bytes_gained']} raw-eq B, {s['full_raw_equal_windows']} full raw-eq = "
        f"{s['full_raw_equal_bytes']} B, {s['mismatches']} mismatches)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
