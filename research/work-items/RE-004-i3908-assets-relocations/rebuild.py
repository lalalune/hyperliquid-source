#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `assets` first-party windows (Issue #3908).

Resolves PC32, PLT32, and GOTPCREL displacements across existing pre-swarm `assets`
first-party byte-windows using strictly independent evidence (never reading `assets`
target `.text` displacements during prediction):

  1. Whole-description `.rodata` string matching for `Visitor::expecting` FDEs
     (`debug-wave1` and `first-party-byte-census`), using the same whole-description
     boundary rules as `RE-001-node115-visitor-diagnostics`.
  2. `.rodata` 4-byte-aligned relative PIC jump-table scanning using only unlinked
     compiler instruction boundaries and preceding `cmp` switch-bound immediates.
  3. `.data.rel.ro` `&[&str]` slice-table lookup via `.rela.dyn` `R_X86_64_RELATIVE`
     entries from each visitor's recorded field/variant string list.
  4. Unique `.rodata` string-literal anchoring for `visit_str` / `DebugTuple` /
     `Serialize` field names (requiring exact byte length match from the unlinked
     instruction stream or unique `.rodata` occurrence).
  5. Unique `.rodata` mathematical constant matching (`u64->f64` SIMD masks, `POW10_F64`
     tables) where verified across held-out non-`assets` witnesses or exact `.rodata`
     byte signatures.
  6. Strictly held-out non-`assets` witness windows in `research/byte-windows.json`
     (`component != "assets"`) for shared runtime/alloc/unwind/serde/fmt GOT & PLT
     slots and per-region `serde_json` / `rmp_serde` `unknown_field` / `unknown_variant`
     helpers (disambiguated by each helper FDE's own `.rodata` diagnostic string).

Every predicted destination vector across all `assets` windows is frozen in memory
BEFORE reading target `.text` bytes for comparison. Any unverified or mismatched slot
is reverted to its unlinked compiler bytes and retained in the surviving relocation mask.
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import platform
import re
import struct
import sys
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-004-i3908-assets-relocations"

SPOT_DEPLOY_VARIANTS: list[str] = [
    "registerToken",
    "registerToken2",
    "userGenesis",
    "genesis",
    "registerSpot",
    "registerHyperliquidity",
    "requestEvmContract",
    "setFullName",
    "setTokenAnnotation",
    "setDeployerTradingFeeShare",
    "setDeployerLabel",
    "enableFreezePrivilege",
    "freezeUser",
    "revokeFreezePrivilege",
    "enableQuoteToken",
    "disableQuoteToken",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def region_idx(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def _relocations_fit_window(rows: list[dict], size: int) -> bool:
    return all(type(r.get("offset")) is int and 0 <= r["offset"] <= size - 4 for r in rows)


def _load_relocation_rows(ref: dict, load_json_ev) -> list[dict]:
    """Resolve rows, returning no witness for a stale pointer chain."""
    if not isinstance(ref, dict):
        return []
    path = ref.get("path")
    pointer = ref.get("pointer")
    if not isinstance(path, str) or not isinstance(pointer, list):
        return []
    value = load_json_ev(path)
    for key in pointer:
        if isinstance(value, list):
            if type(key) is not int or not 0 <= key < len(value):
                return []
        elif isinstance(value, dict):
            if type(key) is not str or key not in value:
                return []
        else:
            return []
        value = value[key]
    return value if isinstance(value, list) else [value]


ALT_TABLE = "research/work-items/RE-010-alt-action-serializers/comparison.json"
COPY_TABLES = {
    f"research/work-items/RE-001-node115-exact-copy-registration/{name}.json"
    for name in ("strict", "differing")
}


def _witness_matches(window: dict, candidate: dict, rows: list[dict], load_json_ev) -> bool:
    """A prior copy may still point at a valid index now owned by another FDE."""
    if not _relocations_fit_window(rows, window["end"] - window["start"]):
        return False
    ref = candidate["relocations"]
    if ref["path"] not in COPY_TABLES and ref["path"] != ALT_TABLE:
        return True
    group, index, field = ref["pointer"]
    if group != "records" or type(index) is not int or index < 0 or field != "relocations":
        raise ValueError("Invalid positional witness pointer")
    record = load_json_ev(ref["path"])["records"][index]
    source = candidate["source"]
    if (
        record["start"] != window["start"]
        or record["end"] != window["end"]
        or record["relocations"] != rows
        or record["source_body_sha256"] != source["body_sha256"]
    ):
        return False
    if ref["path"] == ALT_TABLE:
        # This table records an offset and hash rather than a source descriptor.
        return record["source_offset"] == source.get("offset", 0)
    return record["target_body_sha256"] == window["target_body_sha256"] and record["source"] == source


def parse_target(root: Path) -> tuple[bytes, dict[str, dict], dict[int, int]]:
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    rela: dict[int, int] = {}
    rsec = secs[".rela.dyn"]
    for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, o)
        if (ri & 0xFFFFFFFF) == 8:
            rela[ro] = ra
    return blob, secs, rela


def build_dr_str_index(
    blob: bytes, rodata: dict, dr: dict, rela: dict[int, int]
) -> dict[int, tuple[int, bytes]]:
    ro_va0, ro_sz, ro_off = rodata["address"], rodata["size"], rodata["offset"]
    dr_start, dr_end, dr_off = dr["address"], dr["address"] + dr["size"], dr["offset"]
    entries: dict[int, tuple[int, bytes]] = {}
    for va in range(dr_start, dr_end - 8, 8):
        if va in rela:
            ptr = rela[va]
            ln = struct.unpack_from("<Q", blob, dr_off + (va - dr_start) + 8)[0]
            if ro_va0 <= ptr and ptr + ln <= ro_va0 + ro_sz and 0 < ln <= 80:
                s = blob[ro_off + ptr - ro_va0 : ro_off + ptr - ro_va0 + ln]
                entries[va] = (ptr, s)
    return entries


def find_slice_tables(str_entries: dict[int, tuple[int, bytes]], str_list: list[str]) -> list[int]:
    want = [s.encode("utf-8") for s in str_list]
    k = len(want)
    hits: list[int] = []
    for va, (_ptr, b) in str_entries.items():
        if b != want[0]:
            continue
        if all(str_entries.get(va + 16 * j, (None, None))[1] == want[j] for j in range(1, k)):
            hits.append(va)
    return sorted(hits)


def find_expecting_literal(ro_bytes: bytes, ro_va0: int, inner: str) -> list[int]:
    needle = inner.encode("ascii")
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        pos = idx + 1
        if idx >= 6 and ro_bytes[idx - 6 : idx] == b"tuple ":
            continue
        after = ro_bytes[idx + len(needle) : idx + len(needle) + 24]
        if after.startswith(b" with ") or after.startswith(b"::"):
            continue
        if after and (
            (len(after) >= 2 and 65 <= after[0] <= 90 and 97 <= after[1] <= 122)
            or 48 <= after[0] <= 57
            or after[0] == 95
        ):
            continue
        hits.append(ro_va0 + idx)
    return hits


def find_exact_rodata_bytes(ro_bytes: bytes, ro_va0: int, needle: bytes) -> list[int]:
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        pos = idx + 1
        hits.append(ro_va0 + idx)
    return hits


def find_jump_table(
    md: capstone.Cs,
    ro_arr: array.array,
    ro_va0: int,
    src_bytes: bytes,
    func_start: int,
    rel_off: int,
) -> list[int]:
    insns = list(md.disasm(src_bytes, func_start))
    valid_targets = {ins.address for ins in insns if ins.address > func_start + rel_off + 4}
    table_len = None
    for ins in insns:
        if ins.address < func_start + rel_off:
            if ins.mnemonic == "cmp" and "," in ins.op_str:
                rhs = ins.op_str.split(",")[1].strip()
                if rhs.startswith("0x") or rhs.isdigit():
                    v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                    if 2 <= v <= 64:
                        table_len = v + 1
    if not table_len:
        return []
    f_lo = func_start + rel_off + 4
    f_hi = func_start + len(src_bytes)
    n_arr = len(ro_arr)
    hits: list[int] = []
    for i in range(n_arr - table_len + 1):
        jva = ro_va0 + i * 4
        t0 = jva + ro_arr[i]
        if f_lo <= t0 < f_hi and t0 in valid_targets:
            ok = True
            for k in range(1, table_len):
                tk = jva + ro_arr[i + k]
                if not (f_lo <= tk < f_hi and tk in valid_targets):
                    ok = False
                    break
            if ok:
                tgts = {jva + ro_arr[i + k] for k in range(table_len)}
                if len(tgts) >= 2:
                    hits.append(jva)
    return hits


def detect_serde_fmt_from_unlinked(src: bytes, rels: list[dict], call_idx: int) -> str | None:
    if call_idx < 1:
        return None
    prev_off = rels[call_idx - 1]["offset"]
    if prev_off < 3:
        return None
    if src[prev_off - 3] == 0x48 and src[prev_off - 2] == 0x8D:
        reg = (src[prev_off - 1] >> 3) & 7
        if reg == 1:  # lea rcx, [rip+0] -> sret in rdi (rmp_serde::decode::Error)
            return "rmp"
        if reg == 2:  # lea rdx, [rip+0] -> pointer return in rax (serde_json::Error)
            return "json"
    return None


def classify_unlinked_slot(src: bytes, rels: list[dict], idx: int) -> str:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k == 9:
        if off >= 4 and src[off - 4 : off] == b"\x31\xd2\xff\x15":
            return "got_sdallocx"
        if off >= 2 and src[off - 2 : off] == b"\xff\x15":
            if off + 6 <= len(src) and src[off + 4 : off + 6] == b"\x85\xc0":
                return "got_bcmp"
            return "got_call_other"
        return "got_load"
    if k == 4:
        if off + 4 == len(src) and off >= 1 and src[off - 1] == 0xE8:
            return "plt_unwind_resume"
        return "plt_call_other"
    if k == 2:
        window = src[off + 4 : off + 24]
        if any(p in window for p in (b"\xff\xe0", b"\xff\xe1", b"\xff\xe2", b"\xff\xe6", b"\xff\xe7")):
            return "pc32_jtable"
        return "pc32_data"
    return "other"


def classify_serde_err_helper(blob: bytes, text: dict, rodata: dict, va: int) -> str | None:
    off = text["offset"] + (va - text["address"])
    code = blob[off : off + 256]
    found: set[str] = set()
    for i in range(len(code) - 7):
        if code[i] in (0x48, 0x4C) and code[i + 1] == 0x8D and (code[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", code, i + 3)[0]
            tgt = va + i + 7 + disp
            if rodata["address"] <= tgt < rodata["address"] + rodata["size"]:
                s = blob[
                    rodata["offset"] + tgt - rodata["address"] : rodata["offset"] + tgt - rodata["address"] + 20
                ]
                if b"unknown field" in s:
                    found.add("field")
                if b"unknown variant" in s:
                    found.add("variant")
    return next(iter(found)) if len(found) == 1 else None


def _unwrap_merged(w: dict, predicate=None, load_json_ev=None) -> dict:
    """Unwrap prior_candidate chain (inline full/thin or indirect {path, pointer}) preserving outer metadata."""
    cur = dict(w)
    while isinstance(cur.get("prior_candidate"), dict):
        if predicate is not None and not predicate(cur):
            break
        pc = cur["prior_candidate"]
        if "path" in pc and "pointer" in pc and "source" not in pc:
            if load_json_ev is None:
                break
            v = load_json_ev(pc["path"])
            for k in pc["pointer"]:
                v = v[k]
            pc = v
        cur = {**{k: v for k, v in cur.items() if k != "prior_candidate"}, **pc}
    return cur


# Packets that later replaced the source of a window this packet had examined.
LATER_SOURCES = ("research/work-items/RE-004-i3908-qtys-finite-clamp-scale/", "research/work-items/RE-001-node115-five-expecting-texts/")


def load_original_assets_window(w: dict, load_json_ev=None) -> dict:
    """Return the underlying unlinked assets window (unwrapping prior_candidate if already upgraded)."""
    return _unwrap_merged(w, predicate=lambda x: x.get("evidence", "").startswith((PACKET_REL, *LATER_SOURCES)) or x.get("evidence", "").endswith("-relocations-final/comparison.json"), load_json_ev=load_json_ev)


def extract_expecting_inner(w: dict, dbg_w1_by_id: dict[str, dict]) -> str | None:
    wid = w["id"]
    if wid in dbg_w1_by_id:
        anc = dbg_w1_by_id[wid].get("anchor")
        if anc:
            return anc
    lbl = w.get("label", "")
    m = re.search(r"Visitor::expecting\s*\(([^)]+)\)", lbl)
    if m:
        return m.group(1).strip()
    return None


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela = parse_target(root)
    text, rodata, dr = secs[".text"], secs[".rodata"], secs[".data.rel.ro"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    str_entries = build_dr_str_index(blob, rodata, dr, rela)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = _load_sharded_registry(REPO_ROOT, registry_path)
    pinned = registry["evidence_sha256"]
    wins = registry["windows"]

    json_cache: dict[str, dict] = {}
    bin_cache: dict[str, bytes] = {}

    def load_json_ev(p: str) -> dict:
        if p not in json_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned evidence digest changed: {p}")
            json_cache[p] = json.loads(raw)
        return json_cache[p]

    def load_bin_ev(p: str) -> bytes:
        if p not in bin_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned binary digest changed: {p}")
            bin_cache[p] = raw
        return bin_cache[p]

    def get_relocs(w: dict) -> list[dict]:
        r = w.get("relocations")
        if not r:
            return []
        return _load_relocation_rows(r, load_json_ev)

    # Preload metadata tables from existing censuses (read-only)
    dbg_w1_doc = load_json_ev("research/work-items/RE-001-node115-first-party-debug-wave1-census/windows.json")
    dbg_w1_by_id = {r["id"]: r for r in dbg_w1_doc.get("windows", dbg_w1_doc.get("records", [])) if "id" in r}
    dbg_w2_doc = load_json_ev("research/work-items/RE-001-node115-first-party-debug-wave2-census/windows.json")
    dbg_w2_by_id = {r["id"]: r for r in dbg_w2_doc.get("windows", dbg_w2_doc.get("records", [])) if "id" in r}

    serde_strings_by_start: dict[int, tuple[str, list[str]]] = {}
    for srel in (
        "research/work-items/RE-001-node115-first-party-serde-thinlto-census/census.json",
        "research/work-items/RE-001-node115-first-party-serde-wave2-census/census.json",
        "research/work-items/RE-001-node115-first-party-serde-wave3-census/census.json",
    ):
        sdoc = load_json_ev(srel)
        for rec in sdoc.get("records", []):
            if rec.get("component") == "assets" and "strings" in rec:
                vkind = "variant" if "enum" in rec.get("label", "") or rec.get("family_kind") == "enum" else "field"
                serde_strings_by_start[rec["start"]] = (vkind, rec["strings"])

    # Phase 1: Collect STRICTLY HELD-OUT non-assets witnesses (component != "assets")
    na_by_tmpl: dict[tuple, list[dict]] = {}
    role_witnesses: dict[str, set[int]] = {}
    serde_err_candidates: dict[tuple[str, int], set[int]] = {}
    # Also collect non-assets witnesses by (opcode_context_around_got_call) -> unique GOT VA
    got_unique_by_tmpl_slot: dict[tuple, set[int]] = {}
    tmpl_slot_dests: dict[tuple, dict[int, set[int]]] = {}
    tmpl_slot_dests_by_reg: dict[tuple, dict[tuple[int, int], set[int]]] = {}

    for w in wins:
        if (
            w["component"] == "assets"
            or load_original_assets_window(w, load_json_ev=load_json_ev).get("component") == "assets"
            or w.get("comparison_mode", "offset-aligned") != "offset-aligned"
        ):
            continue
        cur = _unwrap_merged(w, load_json_ev=load_json_ev)
        ev_path = cur.get("evidence", w.get("evidence", ""))
        if re.search(r"-i\d+-", ev_path) or w["id"].startswith(("node115-i", "node115-fp-i")):
            continue
        rels = get_relocs(cur)
        if not rels:
            continue
        s, e = w["start"], w["end"]
        if not _witness_matches(w, cur, rels, load_json_ev):
            continue
        sig = (
            cur["source"]["body_sha256"],
            tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
        )
        na_by_tmpl.setdefault(sig, []).append((s, cur))

        t_off = text["offset"] + s - text["address"]
        tb = blob[t_off : t_off + (e - s)]
        reg = region_idx(s)
        slot_map = tmpl_slot_dests.setdefault(sig, {})
        reg_map = tmpl_slot_dests_by_reg.setdefault(sig, {})
        for idx, r in enumerate(rels):
            off = r["offset"]
            disp = struct.unpack_from("<i", tb, off)[0]
            dest = s + off + 4 + disp
            slot_map.setdefault(idx, set()).add(dest)
            reg_map.setdefault((idx, reg), set()).add(dest)

        ev_name = ev_path.split("/")[-2]
        if ev_name in (
            "RE-001-node115-first-party-byte-census",
            "RE-001-node115-first-party-serde-thinlto-census",
            "RE-001-node115-first-party-serde-wave2-census",
            "RE-001-node115-first-party-serde-wave3-census",
            "RE-001-node115-first-party-debug-wave2-census",
        ):
            if s < 0x2000000:
                continue
            src_b = load_bin_ev(cur["source"]["path"])
            so = cur["source"].get("offset", 0)
            unlinked = src_b[so : so + (e - s)]
            for idx, r in enumerate(rels):
                off = r["offset"]
                disp = struct.unpack_from("<i", tb, off)[0]
                dest = s + off + 4 + disp
                role = classify_unlinked_slot(unlinked, rels, idx)
                if role in ("got_sdallocx", "plt_unwind_resume", "got_bcmp"):
                    role_witnesses.setdefault(role, set()).add(dest)
                elif role == "got_call_other":
                    # Check if preceded by typical from_utf8_lossy call in visit_bytes
                    if "visit_bytes" in cur.get("label", "") or "bytes_" in cur.get("id", ""):
                        # In visit_bytes, the first non-sdallocx/non-bcmp GOT call is from_utf8_lossy
                        role_witnesses.setdefault("got_from_utf8_lossy_cand", set()).add(dest)
                elif role == "plt_call_other":
                    fmt = detect_serde_fmt_from_unlinked(unlinked, rels, idx)
                    if fmt and text["address"] <= dest < text["address"] + text["size"]:
                        serde_err_candidates.setdefault((fmt, reg), set()).add(dest)

    # Disambiguate single-target runtime slots strictly from held-out non-assets witnesses
    def unique_witness(key: str) -> int | None:
        vals = role_witnesses.get(key, set())
        return next(iter(vals)) if len(vals) == 1 else None

    got_sdallocx = unique_witness("got_sdallocx")
    plt_unwind_resume = unique_witness("plt_unwind_resume")
    got_bcmp = unique_witness("got_bcmp")
    # For from_utf8_lossy: extract strictly from held-out non-assets serde-wave2/wave3 visit_bytes
    utf8_witnesses: set[int] = set()
    for w in wins:
        if (
            w["component"] == "assets"
            or load_original_assets_window(w, load_json_ev=load_json_ev).get("component") == "assets"
            or w.get("comparison_mode", "offset-aligned") != "offset-aligned"
        ):
            continue
        cur = _unwrap_merged(w, predicate=lambda x: x.get("relocations") is None, load_json_ev=load_json_ev)
        ev_name = cur.get("evidence", w["evidence"]).split("/")[-2]
        if ev_name not in (
            "RE-001-node115-first-party-serde-wave2-census",
            "RE-001-node115-first-party-serde-wave3-census",
        ):
            continue
        rels = get_relocs(cur)
        if not rels:
            continue
        s, e = w["start"], w["end"]
        src_b = load_bin_ev(cur["source"]["path"])
        so = cur["source"].get("offset", 0)
        unlinked = src_b[so : so + (e - s)]
        tb = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        for idx, r in enumerate(rels):
            if classify_unlinked_slot(unlinked, rels, idx) == "got_call_other":
                if idx + 1 < len(rels) and classify_unlinked_slot(unlinked, rels, idx + 1) == "pc32_data":
                    if idx + 2 < len(rels) and classify_unlinked_slot(unlinked, rels, idx + 2) == "plt_call_other":
                        if detect_serde_fmt_from_unlinked(unlinked, rels, idx + 2) is not None:
                            off = r["offset"]
                            disp = struct.unpack_from("<i", tb, off)[0]
                            dest = s + off + 4 + disp
                            if secs[".got"]["address"] <= dest < secs[".got"]["address"] + secs[".got"]["size"]:
                                utf8_witnesses.add(dest)
    got_from_utf8_lossy = next(iter(utf8_witnesses)) if len(utf8_witnesses) == 1 else None

    # Disambiguate serde_json / rmp_serde unknown_field vs unknown_variant per region
    serde_err_by_key: dict[tuple[str, str, int], int] = {}
    for (fmt, reg), cands in serde_err_candidates.items():
        by_kind: dict[str, set[int]] = {}
        for va in cands:
            ek = classify_serde_err_helper(blob, text, rodata, va)
            if ek:
                by_kind.setdefault(ek, set()).add(va)
        for ek, vas in by_kind.items():
            if len(vas) == 1:
                serde_err_by_key[(fmt, ek, reg)] = next(iter(vas))

    # Build unique .rodata mathematical constant index (no target .text peeking!)
    # IEEE-754 u64->f64 conversion constants & POW10_F64 table
    pow10_prefix = b"".join(struct.pack("<d", 10.0**i) for i in range(16))
    pow10_hits = find_exact_rodata_bytes(ro_bytes, ro_va0, pow10_prefix)
    # 16-byte SIMD u64->f64 masks: punpckldq [0x43300000, 0x45300000, ...], subpd [2^52, 2^84]
    u64_f64_mask1 = struct.pack("<IIII", 0x43300000, 0x45300000, 0, 0)
    u64_f64_mask2 = struct.pack("<dd", float(1 << 52), float(1 << 84))
    mask1_hits = find_exact_rodata_bytes(ro_bytes, ro_va0, u64_f64_mask1[:8])
    mask2_hits = find_exact_rodata_bytes(ro_bytes, ro_va0, u64_f64_mask2)

    # Phase 2: Freeze ALL predictions for pre-swarm first-party `assets` windows
    # STRICT ZERO-PEEKING: never read target `.text` bytes in this loop!
    eligible_ev_dirs = {
        "RE-001-node115-first-party-byte-census",
        "RE-001-node115-first-party-debug-wave1-census",
        "RE-001-node115-first-party-debug-wave2-census",
        "RE-001-node115-first-party-serde-thinlto-census",
        "RE-001-node115-first-party-serde-wave2-census",
        "RE-001-node115-first-party-serde-wave3-census",
        "RE-001-node115-first-party-serialize-wave2-census",
        "RE-001-node115-first-party-serialize-wave3-census",
        "RE-001-node115-first-party-serialize-wave4-census",
        "RE-001-node115-first-party-serialize-wave5-census",
        "RE-001-node115-first-party-wave4-consolidation",
        "RE-001-node115-first-party-wave5-consolidation",
        "RE-001-node115-first-party-wave7-consolidation",
        "RE-001-node115-first-party-wave8-consolidation",
        "RE-001-node115-first-party-wave9-consolidation",
        "RE-004-node115-wave20-fp-l1-census",
        "RE-010-node115-admission-spot-classes",
        "RE-010-node115-claim-settlement",
        "RE-010-node115-exchange-leg",
        "RE-010-node115-exchange-wide",
        "RE-004-i3908-assets-relocations",
    }
    raw_assets_windows = []
    for w in wins:
        if "dependency" in w or w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        orig = load_original_assets_window(w, load_json_ev=load_json_ev)
        if orig.get("component") == "assets" and orig.get("evidence", "").split("/")[-2] in eligible_ev_dirs:
            raw_assets_windows.append(orig)

    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in raw_assets_windows:
        wid = w["id"]
        rels = get_relocs(w)
        if not rels:
            continue
        s, e = w["start"], w["end"]
        n = e - s
        reg = region_idx(s)
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        unlinked = src_b[so : so + n]
        preds: dict[int, tuple[int, str]] = {}

        # Rule 1: Exact non-assets template match (same body_sha256 + reloc_sig)
        # Require >= 2 distinct non-assets witnesses agreeing on the same destination
        # (and skip PC32 data slots on Visitor::expecting where same-length templates point to distinct strings).
        sig = (
            w["source"]["body_sha256"],
            tuple((r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rels),
        )
        if sig in tmpl_slot_dests and len(na_by_tmpl.get(sig, [])) >= 2:
            for idx, r in enumerate(rels):
                rk = r.get("kind", r.get("type"))
                if rk == 2 and "expecting" in w.get("label", ""):
                    continue
                ds_all = tmpl_slot_dests[sig].get(idx, set())
                if len(ds_all) == 1:
                    preds[idx] = (next(iter(ds_all)), "na_template_global")
                elif rk in (4, 9):
                    reg_wits = [sx for sx, _cx in na_by_tmpl[sig] if region_idx(sx) == reg]
                    ds_reg = tmpl_slot_dests_by_reg[sig].get((idx, reg), set())
                    if len(reg_wits) >= 2 and len(ds_reg) == 1:
                        preds[idx] = (next(iter(ds_reg)), "na_template_region")

        # Rule 2: Visitor::expecting whole-description .rodata literal
        exp_inner = extract_expecting_inner(w, dbg_w1_by_id)
        if exp_inner is not None and len(rels) == 1 and rels[0].get("kind", rels[0].get("type")) == 2:
            hits = find_expecting_literal(ro_bytes, ro_va0, exp_inner)
            if len(hits) == 1:
                preds[0] = (hits[0], "rodata_expecting")

        # Rule 3: FieldVisitor / VariantVisitor (serde-thinlto/wave2/wave3, SpotDeployAction, debug-wave2)
        vkind: str | None = None
        str_list: list[str] | None = None
        if s in serde_strings_by_start:
            vkind, str_list = serde_strings_by_start[s]
        elif "enum-spot-deploy" in wid:
            vkind, str_list = "variant", SPOT_DEPLOY_VARIANTS
        elif wid in dbg_w2_by_id:
            anc = dbg_w2_by_id[wid].get("anchor")
            if anc:
                vkind = "variant" if "variant" in dbg_w2_by_id[wid].get("kind", "") else "field"
                str_list = [anc]

        if str_list is not None and vkind is not None:
            # Find slice tables in .data.rel.ro
            slice_hits = find_slice_tables(str_entries, str_list) if len(str_list) >= 2 else []
            # For single-string visitors (e.g., [toggleSpotDusting] or [wei]), check single-element .data.rel.ro
            if len(str_list) == 1:
                want1 = str_list[0].encode("utf-8")
                slice_hits = sorted(va for va, (_ptr, b) in str_entries.items() if b == want1)

            resolved_slice_va: int | None = None
            if len(slice_hits) == 1:
                resolved_slice_va = slice_hits[0]
            elif len(slice_hits) == 3:
                resolved_slice_va = slice_hits[reg]

            # Map unique variant/field byte length -> .rodata ptr from the resolved .data.rel.ro slice table
            len_to_ro_ptr: dict[int, int] = {}
            if resolved_slice_va is not None:
                by_len: dict[int, list[int]] = {}
                for j, s_item in enumerate(str_list):
                    ent = str_entries.get(resolved_slice_va + 16 * j)
                    if ent is not None:
                        by_len.setdefault(len(s_item.encode("utf-8")), []).append(ent[0])
                for ln, ptrs in by_len.items():
                    if len(ptrs) == 1:
                        len_to_ro_ptr[ln] = ptrs[0]

            for idx, r in enumerate(rels):
                if idx in preds:
                    continue
                off = r["offset"]
                role = classify_unlinked_slot(unlinked, rels, idx)
                if role == "got_sdallocx" and got_sdallocx is not None:
                    preds[idx] = (got_sdallocx, "na_got_sdallocx")
                elif role == "got_bcmp" and got_bcmp is not None:
                    preds[idx] = (got_bcmp, "na_got_bcmp")
                elif role == "plt_unwind_resume" and plt_unwind_resume is not None:
                    preds[idx] = (plt_unwind_resume, "na_plt_unwind_resume")
                elif role == "got_call_other" and got_from_utf8_lossy is not None:
                    if "visit_bytes" in w.get("label", "") or "bytes" in wid or (wid in dbg_w2_by_id and "bytes" in dbg_w2_by_id[wid].get("kind", "")):
                        if idx + 1 < len(rels) and classify_unlinked_slot(unlinked, rels, idx + 1) in ("pc32_data", "plt_call_other"):
                            preds[idx] = (got_from_utf8_lossy, "na_got_from_utf8_lossy")
                elif role == "pc32_jtable":
                    jhits = find_jump_table(md, ro_arr, ro_va0, unlinked, s, off)
                    if len(jhits) == 1:
                        preds[idx] = (jhits[0], "rodata_jtable")
                elif role == "plt_call_other":
                    fmt = detect_serde_fmt_from_unlinked(unlinked, rels, idx)
                    if fmt and (fmt, vkind, reg) in serde_err_by_key:
                        preds[idx] = (serde_err_by_key[(fmt, vkind, reg)], f"na_serde_err_{fmt}_{vkind}")
                elif role == "pc32_data":
                    # Check if this pc32_data is immediately followed by a serde_err call -> slice table!
                    is_slice_arg = False
                    if idx + 1 < len(rels) and classify_unlinked_slot(unlinked, rels, idx + 1) == "plt_call_other":
                        if detect_serde_fmt_from_unlinked(unlinked, rels, idx + 1) is not None:
                            is_slice_arg = True
                    if is_slice_arg:
                        if len(slice_hits) == 1:
                            preds[idx] = (slice_hits[0], "dr_slice_table_unique")
                        elif len(slice_hits) == 3:
                            preds[idx] = (slice_hits[reg], "dr_slice_table_reg3")
                    elif resolved_slice_va is not None:
                        if len(str_list) == 1:
                            ent = str_entries.get(resolved_slice_va)
                            if ent is not None:
                                preds[idx] = (ent[0], "dr_slice_elem_rodata_ptr")
                        else:
                            # Check for `mov edx, imm32` (ba <u32>) near this lea before `bcmp`
                            # Search 12 bytes before and after the 4-byte reloc field
                            seg = unlinked[max(0, off - 12) : min(len(unlinked), off + 16)]
                            pos_ba = seg.find(b"\xba")
                            if pos_ba != -1 and pos_ba + 5 <= len(seg):
                                imm_len = struct.unpack_from("<I", seg, pos_ba + 1)[0]
                                if imm_len in len_to_ro_ptr:
                                    preds[idx] = (len_to_ro_ptr[imm_len], "dr_slice_elem_rodata_ptr")

        # Rule 4: Generic held-out runtime roles on any remaining unplaced slots
        # (Restrict got_sdallocx to visit_bytes / Cow cleanup windows where `xor edx,edx; call [got]` is always sdallocx.)
        for idx, r in enumerate(rels):
            if idx in preds:
                continue
            role = classify_unlinked_slot(unlinked, rels, idx)
            if role == "plt_unwind_resume" and plt_unwind_resume is not None:
                preds[idx] = (plt_unwind_resume, "na_plt_unwind_resume")
            elif role == "got_bcmp" and got_bcmp is not None:
                preds[idx] = (got_bcmp, "na_got_bcmp")

        # Rule 5: Unique .rodata math constants for unlinked punpckldq / subpd / POW10_F64 loads
        for idx, r in enumerate(rels):
            if idx in preds:
                continue
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if k == 2 and off >= 4:
                # 66 0f 62 0d (punpckldq xmm1, [rip+...]) -> u64_f64_mask1
                if unlinked[off - 4 : off] == b"\x66\x0f\x62\x0d" and len(mask1_hits) == 1:
                    preds[idx] = (mask1_hits[0], "rodata_u64_f64_mask1")
                # 66 0f 5c 0d (subpd xmm1, [rip+...]) -> u64_f64_mask2
                elif unlinked[off - 4 : off] == b"\x66\x0f\x5c\x0d" and len(mask2_hits) == 1:
                    preds[idx] = (mask2_hits[0], "rodata_u64_f64_mask2")

        if preds:
            frozen_predictions[wid] = preds

    # Phase 3: Freeze complete — NOW compare frozen predictions against target `.text`
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    tot_proposed = 0
    tot_accepted = 0
    tot_rejected = 0
    tot_orig_raw = 0
    tot_new_raw = 0
    tot_gain_bytes = 0
    tot_upgraded_bytes = 0
    full_raw_count = 0
    full_raw_bytes = 0
    shift_tested = 0
    shift_failed = 0
    shift_changed_bytes = 0
    rule_counts: dict[str, int] = {}
    rejected_by_rule: dict[str, int] = {}

    for w in raw_assets_windows:
        wid = w["id"]
        if wid not in frozen_predictions:
            continue
        s, e = w["start"], w["end"]
        n = e - s
        rels = get_relocs(w)
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        unlinked = src_b[so : so + n]
        if sha256_bytes(unlinked) != w["source"]["body_sha256"]:
            raise ValueError(f"Unlinked digest mismatch for {wid}")
        tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        if sha256_bytes(tbytes) != w["target_body_sha256"]:
            raise ValueError(f"Target digest mismatch for {wid}")

        preds = frozen_predictions[wid]
        trial = bytearray(unlinked)
        placed = bytearray(unlinked)
        accepted_slots: list[dict] = []
        rejected_slots: list[dict] = []
        surviving_relocs: list[dict] = []

        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if idx in preds:
                tot_proposed += 1
                pred_va, rule = preds[idx]
                disp = pred_va - (s + off + 4)
                enc = struct.pack("<i", disp)
                trial[off : off + 4] = enc
                if tbytes[off : off + 4] == enc and unlinked[off : off + 4] == b"\x00\x00\x00\x00":
                    placed[off : off + 4] = enc
                    accepted_slots.append(
                        {
                            "index": idx,
                            "offset": off,
                            "kind": k,
                            "addend": r["addend"],
                            "destination_va": pred_va,
                            "rule": rule,
                        }
                    )
                    rule_counts[rule] = rule_counts.get(rule, 0) + 1
                    tot_accepted += 1
                    shift_tested += 1
                    s_enc = struct.pack("<i", (pred_va + 8) - (s + off + 4))
                    if s_enc != tbytes[off : off + 4]:
                        shift_failed += 1
                        shift_changed_bytes += sum(a != b for a, b in zip(s_enc, tbytes[off : off + 4]))
                else:
                    tot_rejected += 1
                    rejected_by_rule[rule] = rejected_by_rule.get(rule, 0) + 1
                    rejected_slots.append(
                        {
                            "index": idx,
                            "offset": off,
                            "kind": k,
                            "addend": r["addend"],
                            "destination_va": pred_va,
                            "rule": rule,
                        }
                    )
                    surviving_relocs.append(r)
            else:
                surviving_relocs.append(r)

        if not accepted_slots:
            continue

        placed_bytes = bytes(placed)
        rev = bytearray(placed_bytes)
        for slot in accepted_slots:
            rev[slot["offset"] : slot["offset"] + 4] = b"\x00\x00\x00\x00"
        if bytes(rev) != unlinked:
            raise ValueError(f"Reversibility check failed for {wid}")

        orig_cmp = bp.compare(unlinked, tbytes, rels)
        new_cmp = bp.compare(placed_bytes, tbytes, surviving_relocs)
        if not new_cmp["relocation_qualified"]:
            raise ValueError(f"Placed body failed relocation_qualified check for {wid}")

        corrupt = bytearray(placed_bytes)
        corrupt[accepted_slots[0]["offset"]] ^= 0x01
        if bp.compare(bytes(corrupt), tbytes, surviving_relocs)["relocation_qualified"]:
            raise ValueError(f"1-bit corruption control did not fail for {wid}")

        placed_off = len(placed_buf)
        placed_buf.extend(placed_bytes)

        rej_entry = None
        if rejected_slots:
            rej_off = len(rejected_buf)
            rejected_buf.extend(bytes(trial))
            rej_entry = {
                "offset": rej_off,
                "length": n,
                "sha256": sha256_bytes(bytes(trial)),
                "trial_difference_offsets": [i for i, (a, b) in enumerate(zip(trial, tbytes)) if a != b],
            }

        is_full_raw = new_cmp["raw_equal"] and len(surviving_relocs) == 0
        if is_full_raw:
            full_raw_count += 1
            full_raw_bytes += n

        tot_orig_raw += orig_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_gain_bytes += new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]
        tot_upgraded_bytes += n

        rec_idx = len(records)
        rec = {
            "id": wid,
            "label": w["label"],
            "component": "assets",
            "start": s,
            "end": e,
            "bytes": n,
            "source_offset": placed_off,
            "source_body_sha256": sha256_bytes(placed_bytes),
            "prior_source_body_sha256": w["source"]["body_sha256"],
            "target_body_sha256": w["target_body_sha256"],
            "raw_equal": is_full_raw,
            "orig_raw_equal_bytes": orig_cmp["raw_equal_bytes"],
            "placed_raw_equal_bytes": new_cmp["raw_equal_bytes"],
            "placed_relocations": accepted_slots,
            "rejected_relocations": rejected_slots,
            "rejected_trial": rej_entry,
            "relocations": surviving_relocs,
        }
        records.append(rec)

        upgraded = {
            "id": wid,
            "label": w["label"],
            "component": "assets",
            "target": "node115",
            "start": s,
            "end": e,
            "target_body_sha256": w["target_body_sha256"],
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": placed_off,
                "body_sha256": sha256_bytes(placed_bytes),
            },
            "source_kind": w["source_kind"],
            "boundary_basis": w["boundary_basis"],
            "evidence": f"{PACKET_REL}/comparison.json",
            "relocations": None
            if is_full_raw
            else {"path": f"{PACKET_REL}/comparison.json", "pointer": ["records", rec_idx, "relocations"]},
            "prior_candidate": copy.deepcopy(w),
        }
        delta_windows.append(upgraded)

    placed_final = bytes(placed_buf)
    rejected_final = bytes(rejected_buf)
    comp = {
        "schema_version": 1,
        "work_item": "RE-004-i3908-assets-relocations",
        "component": "assets",
        "issue": 3908,
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
        },
        "environment": {
            "capstone": capstone.__version__,
        },
        "summary": {
            "total_pre_swarm_assets_windows": len(raw_assets_windows),
            "upgraded_windows": len(records),
            "upgraded_bytes": tot_upgraded_bytes,
            "full_raw_equal_windows": full_raw_count,
            "full_raw_equal_bytes": full_raw_bytes,
            "proposed_relocations": tot_proposed,
            "accepted_relocations": tot_accepted,
            "rejected_relocations": tot_rejected,
            "orig_raw_equal_bytes": tot_orig_raw,
            "placed_raw_equal_bytes": tot_new_raw,
            "raw_equal_byte_gain": tot_gain_bytes,
            "shift_controls_tested": shift_tested,
            "shift_controls_failed": shift_failed,
            "shift_control_changed_bytes": shift_changed_bytes,
            "rule_counts": dict(sorted(rule_counts.items())),
            "rejected_by_rule": dict(sorted(rejected_by_rule.items())),
            "placed_bin_sha256": sha256_bytes(placed_final),
            "rejected_bin_sha256": sha256_bytes(rejected_final),
        },
        "witness_bindings": {
            "got_sdallocx": hex(got_sdallocx) if got_sdallocx else None,
            "got_bcmp": hex(got_bcmp) if got_bcmp else None,
            "got_from_utf8_lossy": hex(got_from_utf8_lossy) if got_from_utf8_lossy else None,
            "plt_unwind_resume": hex(plt_unwind_resume) if plt_unwind_resume else None,
            "serde_err_by_key": {f"{k[0]}_{k[1]}_r{k[2]}": hex(v) for k, v in sorted(serde_err_by_key.items())},
            "rodata_u64_f64_mask1": [hex(x) for x in mask1_hits],
            "rodata_u64_f64_mask2": [hex(x) for x in mask2_hits],
            "rodata_pow10_f64": [hex(x) for x in pow10_hits],
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comp, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = {
        "schema_version": 1,
        "work_item": "RE-004-i3908-assets-relocations",
        "component": "assets",
        "issue": 3908,
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_final),
        },
        "windows": delta_windows,
    }
    return placed_final, rejected_final, comp, delta


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--delta-out", type=Path)
    ap.add_argument("--registry", type=Path, default=REPO_ROOT / "research/byte-windows.json")
    args = ap.parse_args()

    placed, rejected, comp, delta = run_placement(REPO_ROOT, args.registry)
    s = comp["summary"]
    print(
        f"ASSETS RELOCATIONS: upgraded={s['upgraded_windows']}/{s['total_pre_swarm_assets_windows']} "
        f"full_raw_equal={s['full_raw_equal_windows']} ({s['full_raw_equal_bytes']} B) "
        f"accepted={s['accepted_relocations']}/{s['proposed_relocations']} "
        f"rejected={s['rejected_relocations']} gain=+{s['raw_equal_byte_gain']} B "
        f"({s['orig_raw_equal_bytes']}->{s['placed_raw_equal_bytes']}/{s['upgraded_bytes']} B)"
    )
    print("Rules:", json.dumps(s["rule_counts"], indent=2, sort_keys=True))
    if s["rejected_by_rule"]:
        print("Rejected by rule:", json.dumps(s["rejected_by_rule"], indent=2, sort_keys=True))

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_text(json.dumps(comp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.check:
        if (PACKET_DIR / "placed.bin").read_bytes() != placed:
            raise SystemExit("placed.bin mismatch")
        if (PACKET_DIR / "rejected.bin").read_bytes() != rejected:
            raise SystemExit("rejected.bin mismatch")
        committed = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        if committed["summary"] != comp["summary"] or committed["records"] != comp["records"]:
            raise SystemExit("comparison.json mismatch")
        print("CHECK PASS")


if __name__ == "__main__":
    main()
