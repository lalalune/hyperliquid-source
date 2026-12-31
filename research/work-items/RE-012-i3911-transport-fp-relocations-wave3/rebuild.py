#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `transport` first-party windows (Wave 3, Refs #3911).

Covers the 12 first-party `transport` windows (`5,041 B`, `172` relocations) across
`wave7-consolidation`, `wave8-consolidation`, `serialize-wave3-census`, and
`ws-thinlto-wave1-census` that are disjoint from earlier transport relocation waves.

Strictly zero-peeking oracle construction (every predicted destination VA is frozen
before reading a single byte of target `transport` `.text`):

  1. Pure ELF `.dynsym` / `.rela.dyn` `.got` inversions from matched `component != "transport"`
     sysroot/vendor windows (`memcpy`, `DebugStruct::field`, `core::fmt::write`,
     `serde_json::error::Error::syntax`, `core::panicking::panic`,
     `core::num::overflow_panic::add`, `panic_const_sub_overflow`).
  2. Blind unique `.rodata` literal and Rust 1.95.0 packed `core::fmt::Arguments` template
     matching (`count == 1` across the entire `.rodata` section).
  3. Blind 4-byte-aligned `.rodata` PC-relative jump-table scanning (`rodata_jtable`),
     validated strictly against unlinked Capstone instruction boundaries inside `[start, end)`.
  4. Strictly held-out non-`transport` (`component != "transport"`) witnesses:
     - `node-runtime` `Debug`/`Display` formatting constants (`" }"`, `"}"`, `"("`, `"(\n"`,
       `",\n"`, `")"`, `PadAdapter` `.data.rel.ro` vtable, and `<Round as Display>::fmt`),
       all requiring exact unanimity across their held-out peer sets.
     - `serialize-wave3-census` crate-banded non-`transport` peers (`band_28`, `band_42`,
       `band_53`) for unanimous `RawVec::do_reserve_and_handle`, 40-byte panic message,
       panic `Location`, `compound_end`, and first field-key serializer helper.

Multi-copy `.rodata` strings, CGU-local vtables/overflow locations, and field-type-specific
callees without unanimous non-`transport` witnesses are honestly left unplaced.
"""
from __future__ import annotations

import argparse
import array
from collections import defaultdict
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-012-i3911-transport-fp-relocations-wave3"

TARGET_STARTS = (
    0x5A2D540,  # wave7: <&ClientBlocksError as Debug>::fmt (584 B)
    0x5A2E730,  # wave7: <&GossipRpcResponse as Debug>::fmt (739 B)
    0x5AAA0C0,  # wave7: <ClientBlocksError as Display>::fmt (394 B)
    0x2C7CA40,  # wave8: <&TcpGreeting as Debug>::fmt CGU 2 (253 B)
    0x2CD3E80,  # wave8: <TcpGreeting as Debug>::fmt CGU 3 (253 B)
    0x57D12A0,  # wave8: <&TcpGreeting as Debug>::fmt CGU 4 (253 B)
    0x5AA85A0,  # wave8: <TcpGreeting as Debug>::fmt CGU 5 (253 B)
    0x28B4700,  # ser3:  GossipPriorityGasAuction::serialize band_28 (672 B)
    0x420FAF0,  # ser3:  GossipPriorityGasAuction::serialize band_42 (672 B)
    0x537CA60,  # ser3:  GossipPriorityGasAuction::serialize band_53 (672 B)
    0x422FE40,  # wst1:  NodeIp::serialize (148 B, honestly untouched)
    0x5A2FA70,  # wst1:  NodeIp::serialize (148 B, honestly untouched)
)

SER3_EVIDENCE = "research/work-items/RE-001-node115-first-party-serialize-wave3-census/records.json"


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def _read_va(blob: bytes, smap: dict[str, dict], va: int, n: int) -> bytes | None:
    for s in smap.values():
        addr = s["address"]
        if addr and addr <= va and va + n <= addr + s["size"]:
            off = s["offset"] + (va - addr)
            return blob[off : off + n]
    return None


def _sec_of(smap: dict[str, dict], va: int) -> str:
    for name, s in smap.items():
        addr = s["address"]
        if addr and addr <= va < addr + s["size"]:
            return name
    return "?"


def _unlinked_view(rec: dict) -> dict:
    cur = rec
    while isinstance(cur.get("prior_candidate"), dict) and "source" in cur["prior_candidate"]:
        cur = cur["prior_candidate"]
    if cur is rec:
        return rec
    merged = dict(rec)
    merged["source"] = cur["source"]
    merged["relocations"] = cur.get("relocations")
    merged["evidence"] = cur.get("evidence", rec.get("evidence"))
    return merged


def _load_relocs(repo_root: Path, rec: dict, cache: dict[str, object]) -> list[dict]:
    rec = _unlinked_view(rec)
    ri = rec.get("relocations")
    if not ri:
        return []
    if isinstance(ri, list):
        return ri
    p = ri["path"]
    if p not in cache:
        cache[p] = json.loads((repo_root / p).read_text(encoding="utf-8"))
    cur = cache[p]
    for k in ri["pointer"]:
        cur = cur[k]
    return list(cur)


def _load_source_bytes(repo_root: Path, rec: dict) -> bytes:
    rec = _unlinked_view(rec)
    src = rec["source"]
    n = rec["end"] - rec["start"]
    path = repo_root / src["path"]
    if src["encoding"] == "binary":
        raw = path.read_bytes()[src["offset"] : src["offset"] + n]
    else:
        text = path.read_text(encoding="utf-8").strip()
        raw = bytes.fromhex(text)[src["offset"] : src["offset"] + n]
    _require(len(raw) == n, f"short source read for {rec['id']}: {len(raw)} != {n}")
    return raw


def _unique_rodata(ro_bytes: bytes, ro_va: int, needle: bytes) -> int | None:
    pos: list[int] = []
    idx = 0
    while True:
        hit = ro_bytes.find(needle, idx)
        if hit == -1:
            break
        pos.append(ro_va + hit)
        idx = hit + 1
    return pos[0] if len(pos) == 1 else None


def _blind_jtable(
    md: capstone.Cs,
    ro_bytes: bytes,
    ro_va: int,
    win_start: int,
    unlinked: bytes,
    n_arms: int,
) -> int | None:
    valid_offs = {ins.address for ins in md.disasm(unlinked, 0)}
    sz = len(unlinked)
    hits: list[int] = []
    ro_sz = len(ro_bytes) - (len(ro_bytes) % 4)
    vals = array.array("i")
    vals.frombytes(ro_bytes[:ro_sz])
    if sys.byteorder != "little":
        vals.byteswap()
    n_words = len(vals)
    lo_min = win_start
    hi_max = win_start + sz
    # Fast filter: check first word before checking all n_arms
    for idx in range(n_words - n_arms + 1):
        base = ro_va + idx * 4
        t0 = base + vals[idx]
        if not (lo_min <= t0 < hi_max) or (t0 - lo_min) not in valid_offs:
            continue
        ok = True
        seen = {vals[idx]}
        for k in range(1, n_arms):
            d = vals[idx + k]
            t = base + d
            if not (lo_min <= t < hi_max) or (t - lo_min) not in valid_offs:
                ok = False
                break
            seen.add(d)
        if ok and len(seen) >= n_arms - 2:
            hits.append(base)
    return hits[0] if len(hits) == 1 else None


def run_placement(
    repo_root: Path, registry_path: Path
) -> tuple[bytes, bytes, dict, bytes, dict]:
    target_path = repo_root / TARGET_REL
    blob = target_path.read_bytes()
    _require(len(blob) == TARGET_SIZE, f"unexpected target size: {len(blob)}")
    _require(
        hashlib.sha256(blob).hexdigest() == TARGET_SHA256,
        "target SHA-256 mismatch",
    )

    smap = {s["name"]: s for s in sections(blob)}
    ro = smap[".rodata"]
    ro_va, ro_off, ro_sz = ro["address"], ro["offset"], ro["size"]
    ro_bytes = blob[ro_off : ro_off + ro_sz]
    rela = smap[".rela.dyn"]
    dynsym = smap[".dynsym"]
    dynstr = smap[".dynstr"]
    text_sec = smap[".text"]

    reg_rel = str(registry_path.resolve().relative_to(repo_root.resolve()))
    reg = bp.load_registry(repo_root, reg_rel)
    rows = reg["windows"]
    reloc_cache: dict[str, object] = {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    # =========================================================================
    # PHASE 1: Pure ELF metadata + strictly held-out (component != "transport")
    #          oracles. Never reads target `transport` `.text` bytes.
    # =========================================================================
    rela_rel_to_got: dict[int, list[int]] = defaultdict(list)
    glob_dat: dict[str, int] = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", blob, off)
        rtype = r_info & 0xFFFFFFFF
        sym_idx = r_info >> 32
        if rtype == 8:  # R_X86_64_RELATIVE
            rela_rel_to_got[r_add].append(r_off)
        elif rtype == 6:  # R_X86_64_GLOB_DAT
            st_name = struct.unpack_from("<I", blob, dynsym["offset"] + sym_idx * 24)[0]
            end = blob.index(b"\x00", dynstr["offset"] + st_name)
            name = blob[dynstr["offset"] + st_name : end].decode("ascii", "replace")
            glob_dat[name] = r_off

    non_tr = [r for r in rows if r.get("component") != "transport"]

    def got_for_matched(substr: str) -> int:
        hits: set[int] = set()
        for r in non_tr:
            if substr in r.get("label", ""):
                for g in rela_rel_to_got.get(r["start"], []):
                    if _sec_of(smap, g) == ".got":
                        hits.add(g)
        _require(len(hits) == 1, f"expected unique GOT for {substr}, got {hits}")
        return next(iter(hits))

    got_memcpy = glob_dat["memcpy"]
    got_debug_struct_field = got_for_matched("DebugStruct field")
    got_fmt_write = got_for_matched("4core3fmt5write")
    got_serde_syntax = got_for_matched("serde_json5error5Error6syntax")
    got_panic = got_for_matched("4core9panicking5panic")
    got_ovf_add = got_for_matched("overflow_panic3add")
    got_ovf_sub = got_for_matched("panic_const_sub_overflow")

    def heldout_punct(peers: list[dict], literal: bytes) -> int:
        found: set[int] = set()
        for peer in peers:
            unlinked = _load_source_bytes(repo_root, peer)
            insns = list(md.disasm(unlinked, 0))
            for rel in _load_relocs(repo_root, peer, reloc_cache):
                off = rel["offset"]
                for idx, ins in enumerate(insns):
                    if (
                        ins.address <= off < ins.address + ins.size
                        and ins.mnemonic == "lea"
                        and idx + 1 < len(insns)
                    ):
                        nxt = insns[idx + 1]
                        if nxt.mnemonic == "mov" and nxt.op_str == f"edx, {len(literal)}":
                            raw4 = _read_va(blob, smap, peer["start"] + off, 4)
                            _require(raw4 is not None, "unreadable held-out peer displacement")
                            disp = struct.unpack_from("<i", raw4, 0)[0]
                            dst = peer["start"] + off + 4 + disp
                            if (
                                _sec_of(smap, dst) == ".rodata"
                                and _read_va(blob, smap, dst, len(literal)) == literal
                            ):
                                found.add(dst)
        _require(len(found) == 1, f"expected unique heldout punct {literal!r}, got {found}")
        return next(iter(found))

    nr_debug_struct = [r for r in non_tr if r["start"] in (0x564A710, 0x5656A20, 0x5A8A880, 0x4F0DB20)]
    nr_debug_tuple = [r for r in non_tr if r["start"] in (0x564A710, 0x5A8A880, 0x4F0D8F0)]
    ro_space_rbrace = heldout_punct(nr_debug_struct, b" }")
    ro_rbrace = heldout_punct(nr_debug_struct, b"}")
    ro_lparen = heldout_punct(nr_debug_tuple, b"(")
    ro_lparen_nl = heldout_punct(nr_debug_tuple, b"(\n")
    ro_rparen = heldout_punct(nr_debug_tuple, b")")
    ro_comma_nl = heldout_punct([r for r in non_tr if r["start"] == 0x4F0D8F0], b",\n")

    # PadAdapter vtable: sole .data.rel.ro relocation in held-out node-runtime 0x4f0d8f0.
    r_4f0 = next(r for r in non_tr if r["start"] == 0x4F0D8F0)
    dr_pad_hits: set[int] = set()
    for rel in _load_relocs(repo_root, r_4f0, reloc_cache):
        off = rel["offset"]
        raw4 = _read_va(blob, smap, r_4f0["start"] + off, 4)
        _require(raw4 is not None, "unreadable 0x4f0d8f0 reloc")
        dst = r_4f0["start"] + off + 4 + struct.unpack_from("<i", raw4, 0)[0]
        if _sec_of(smap, dst) == ".data.rel.ro":
            dr_pad_hits.add(dst)
    _require(len(dr_pad_hits) == 1, f"expected unique PadAdapter vtable, got {dr_pad_hits}")
    dr_pad_adapter = next(iter(dr_pad_hits))

    # <Round as Display>::fmt: extracted from held-out node-runtime 0x564ad60
    # (ClientBlockParentRound(Round) arm preceded by unique Display template).
    r_564d = next(r for r in non_tr if r["start"] == 0x564AD60)
    round_disp_hits: set[int] = set()
    rels_564d = _load_relocs(repo_root, r_564d, reloc_cache)
    for i, rel in enumerate(rels_564d):
        off = rel["offset"]
        raw4 = _read_va(blob, smap, r_564d["start"] + off, 4)
        _require(raw4 is not None, "unreadable 0x564ad60 reloc")
        dst = r_564d["start"] + off + 4 + struct.unpack_from("<i", raw4, 0)[0]
        if _sec_of(smap, dst) == ".rodata":
            peek = _read_va(blob, smap, dst, 40)
            if peek and b"Client block invalid parent round: " in peek:
                prev_off = rels_564d[i - 1]["offset"]
                p4 = _read_va(blob, smap, r_564d["start"] + prev_off, 4)
                _require(p4 is not None, "unreadable 0x564ad60 prev reloc")
                prev_dst = r_564d["start"] + prev_off + 4 + struct.unpack_from("<i", p4, 0)[0]
                round_disp_hits.add(prev_dst)
    _require(len(round_disp_hits) == 1, f"expected unique Round::Display, got {round_disp_hits}")
    fn_round_display = next(iter(round_disp_hits))

    # Held-out non-transport ser3 crate-band witnesses (unwrap prior_candidate if upgraded).
    ser3_other = [r for r in non_tr if _unlinked_view(r).get("evidence") == SER3_EVIDENCE]

    def build_ser3_band(lo: int, hi: int) -> dict[str, int | None]:
        peers = [r for r in ser3_other if lo <= r["start"] < hi]
        do_reserve: set[int] = set()
        panic_msg: set[int] = set()
        panic_loc: set[int] = set()
        compound_end: set[int] = set()
        first_key_call: set[int] = set()
        for peer in peers:
            sz = peer["end"] - peer["start"]
            unlinked = _load_source_bytes(repo_root, peer)
            insns = list(md.disasm(unlinked, 0))
            ins_by_off: dict[int, tuple[int, capstone.CsInsn]] = {}
            for idx, ins in enumerate(insns):
                for o in range(ins.address, ins.address + ins.size):
                    ins_by_off[o] = (idx, ins)
            rels = _load_relocs(repo_root, peer, reloc_cache)
            for i, rel in enumerate(rels):
                off = rel["offset"]
                raw4 = _read_va(blob, smap, peer["start"] + off, 4)
                _require(raw4 is not None, "unreadable ser3 peer reloc")
                dst = peer["start"] + off + 4 + struct.unpack_from("<i", raw4, 0)[0]
                if sz - off == 39 and _sec_of(smap, dst) == ".text":
                    do_reserve.add(dst)
                if dst == got_panic and i >= 2:
                    m_off = rels[i - 2]["offset"]
                    l_off = rels[i - 1]["offset"]
                    m4 = _read_va(blob, smap, peer["start"] + m_off, 4)
                    l4 = _read_va(blob, smap, peer["start"] + l_off, 4)
                    _require(m4 is not None and l4 is not None, "unreadable panic args")
                    m_dst = peer["start"] + m_off + 4 + struct.unpack_from("<i", m4, 0)[0]
                    l_dst = peer["start"] + l_off + 4 + struct.unpack_from("<i", l4, 0)[0]
                    if _sec_of(smap, m_dst) == ".rodata" and _sec_of(smap, l_dst) == ".data.rel.ro":
                        panic_msg.add(m_dst)
                        panic_loc.add(l_dst)
                if off in ins_by_off:
                    idx, ins = ins_by_off[off]
                    if (
                        ins.mnemonic == "call"
                        and idx >= 3
                        and insns[idx - 3].mnemonic == "lea"
                        and insns[idx - 2].op_str == "edx, 1"
                        and insns[idx - 1].op_str == "rdi, rbx"
                        and _sec_of(smap, dst) == ".text"
                    ):
                        compound_end.add(dst)
                    if (
                        ins.mnemonic == "call"
                        and idx + 1 < len(insns)
                        and insns[idx + 1].mnemonic == "cmp"
                        and insns[idx + 1].op_str == "byte ptr [rsp], 1"
                        and _sec_of(smap, dst) == ".text"
                    ):
                        first_key_call.add(dst)
        return {
            "do_reserve": next(iter(do_reserve)) if len(do_reserve) == 1 else None,
            "panic_msg": next(iter(panic_msg)) if len(panic_msg) == 1 else None,
            "panic_loc": next(iter(panic_loc)) if len(panic_loc) == 1 else None,
            "compound_end": next(iter(compound_end)) if len(compound_end) == 1 else None,
            "first_key_call": next(iter(first_key_call)) if len(first_key_call) == 1 else None,
        }

    band_28 = build_ser3_band(0x2600000, 0x3000000)
    band_42 = build_ser3_band(0x4000000, 0x4800000)
    band_53 = build_ser3_band(0x5000000, 0x5800000)

    # =========================================================================
    # PHASE 2: Freeze ALL predictions strictly before reading target `transport`
    #          `.text` bytes.
    # =========================================================================
    win_by_start = {r["start"]: r for r in rows if r["start"] in TARGET_STARTS}
    _require(len(win_by_start) == len(TARGET_STARTS), "missing eligible transport windows")

    unlinked_by_start = {
        s: _load_source_bytes(repo_root, win_by_start[s]) for s in TARGET_STARTS
    }
    predictions: dict[int, dict[int, tuple[int, str]]] = {}

    # 1. 0x5a2d540: <&ClientBlocksError as Debug>::fmt
    p_5a2d: dict[int, tuple[int, str]] = {}
    jt_5a2d = _blind_jtable(md, ro_bytes, ro_va, 0x5A2D540, unlinked_by_start[0x5A2D540], 7)
    if jt_5a2d is not None:
        p_5a2d[18] = (jt_5a2d, "rodata_jtable")
    for off, lit in (
        (45, b"PeerOnlyRequest"),
        (95, b"RangeTooLarge"),
        (120, b"RateLimited"),
        (163, b"InvalidRange"),
        (270, b"RoundTooSmall"),
        (345, b"first_parent_round"),
        (391, b"RoundTooLarge"),
        (466, b"max_round"),
    ):
        va = _unique_rodata(ro_bytes, ro_va, lit)
        if va is not None:
            p_5a2d[off] = (va, f"rodata_unique:{lit.decode('ascii')}")
    for off in (212, 319, 440):
        p_5a2d[off] = (got_debug_struct_field, "elf_got:DebugStruct::field")
    p_5a2d[539] = (ro_space_rbrace, "heldout_nr:rodata_space_rbrace")
    p_5a2d[560] = (ro_rbrace, "heldout_nr:rodata_rbrace")
    predictions[0x5A2D540] = p_5a2d

    # 2. 0x5a2e730: <&GossipRpcResponse as Debug>::fmt
    p_5a2e: dict[int, tuple[int, str]] = {}
    va_peers = _unique_rodata(ro_bytes, ro_va, b"Peers")
    if va_peers is not None:
        p_5a2e[72] = (va_peers, "rodata_unique:Peers")
    for off in (111, 214, 313):
        p_5a2e[off] = (ro_lparen, "heldout_nr:rodata_lparen")
    for off in (357, 467, 573):
        p_5a2e[off] = (ro_lparen_nl, "heldout_nr:rodata_lparen_nl")
    for off in (427, 537, 643):
        p_5a2e[off] = (dr_pad_adapter, "heldout_nr:dr_pad_adapter_vtable")
    p_5a2e[684] = (ro_comma_nl, "heldout_nr:rodata_comma_nl")
    p_5a2e[710] = (ro_rparen, "heldout_nr:rodata_rparen")
    predictions[0x5A2E730] = p_5a2e

    # 3. 0x5aaa0c0: <ClientBlocksError as Display>::fmt
    p_5aaa: dict[int, tuple[int, str]] = {}
    jt_5aaa = _blind_jtable(md, ro_bytes, ro_va, 0x5AAA0C0, unlinked_by_start[0x5AAA0C0], 7)
    if jt_5aaa is not None:
        p_5aaa[10] = (jt_5aaa, "rodata_jtable")
    for off, lit, tag in (
        (37, b"Peer-only request", "rodata_unique:Peer-only request"),
        (66, b"no client blocks to serve", "rodata_unique:no client blocks to serve"),
        (95, b"too many client blocks requested", "rodata_unique:too many client blocks requested"),
        (204, b"\x1cinvalid client block range: \xc0\x01-\xc0\x00", "rodata_unique:fmt_invalid_range"),
        (289, b"\x1eclient block round too small: \xc0\x04 <= \xc0\x00", "rodata_unique:fmt_round_too_small"),
        (374, b"\x1eclient block round too large: \xc0\x03 > \xc0\x00", "rodata_unique:fmt_round_too_large"),
    ):
        va = _unique_rodata(ro_bytes, ro_va, lit)
        if va is not None:
            p_5aaa[off] = (va, tag)
    for off in (170, 255, 340):
        p_5aaa[off] = (fn_round_display, "heldout_nr:Round_Display_fmt")
    for off in (215, 300, 385):
        p_5aaa[off] = (got_fmt_write, "elf_got:core::fmt::write")
    predictions[0x5AAA0C0] = p_5aaa

    # 4-7. Wave 8: 4x TcpGreeting Debug
    for tv in (0x2C7CA40, 0x2CD3E80, 0x57D12A0, 0x5AA85A0):
        predictions[tv] = {
            82: (got_debug_struct_field, "elf_got:DebugStruct::field"),
            206: (ro_space_rbrace, "heldout_nr:rodata_space_rbrace"),
            227: (ro_rbrace, "heldout_nr:rodata_rbrace"),
        }

    # 8-10. Serialize wave 3: 3x GossipPriorityGasAuction::serialize
    for tv, band_name, band in (
        (0x28B4700, "band_28", band_28),
        (0x420FAF0, "band_42", band_42),
        (0x537CA60, "band_53", band_53),
    ):
        p_ser: dict[int, tuple[int, str]] = {
            367: (got_memcpy, "elf_glob_dat:memcpy"),
            494: (got_serde_syntax, "elf_got:serde_json::Error::syntax"),
            576: (got_panic, "elf_got:core::panicking::panic"),
            655: (got_ovf_add, "elf_got:overflow_panic::add"),
            668: (got_ovf_sub, "elf_got:panic_const_sub_overflow"),
        }
        if band["first_key_call"] is not None:
            p_ser[100] = (band["first_key_call"], f"heldout_ser3_{band_name}:first_key_call")
        if band["compound_end"] is not None:
            p_ser[338] = (band["compound_end"], f"heldout_ser3_{band_name}:compound_end")
        if band["do_reserve"] is not None:
            for off in (432, 539, 600, 633):
                p_ser[off] = (band["do_reserve"], f"heldout_ser3_{band_name}:do_reserve_and_handle")
        if band["panic_msg"] is not None:
            p_ser[558] = (band["panic_msg"], f"heldout_ser3_{band_name}:panic_msg_40b")
        if band["panic_loc"] is not None:
            p_ser[565] = (band["panic_loc"], f"heldout_ser3_{band_name}:panic_loc")
        predictions[tv] = p_ser

    # 11-12. WS ThinLTO wave 1: 2x NodeIp::serialize (honestly untouched)
    predictions[0x422FE40] = {}
    predictions[0x5A2FA70] = {}

    # =========================================================================
    # PHASE 3: Evaluate frozen predictions against target `transport` `.text`
    #          and build placed.bin / rejected.bin / comparison.json / delta.
    # =========================================================================
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    total_proposed = 0
    total_accepted = 0
    total_rejected = 0
    total_raw_gain = 0
    upgraded_bytes = 0
    full_raw_equal_windows = 0
    full_raw_equal_bytes = 0
    untouched_windows: list[dict] = []

    for tv in TARGET_STARTS:
        w = win_by_start[tv]
        s, e = w["start"], w["end"]
        n = e - s
        unlinked = unlinked_by_start[tv]
        prior_sha = bp.digest(unlinked)
        _require(
            prior_sha == w["source"]["body_sha256"],
            f"prior digest mismatch for {w['id']}",
        )
        t_off = text_sec["offset"] + (s - text_sec["address"])
        tbytes = blob[t_off : t_off + n]
        _require(
            bp.digest(tbytes) == w["target_body_sha256"],
            f"target digest mismatch for {w['id']}",
        )
        orig_rels = _load_relocs(repo_root, w, reloc_cache)
        prior_cmp = bp.compare(unlinked, tbytes, orig_rels)
        _require(prior_cmp["relocation_qualified"], f"prior window not qualified: {w['id']}")

        preds = predictions[tv]
        if not preds:
            untouched_windows.append(
                {
                    "id": w["id"],
                    "start": s,
                    "end": e,
                    "bytes": n,
                    "relocations": len(orig_rels),
                    "reason": "no unanimous non-transport witness or unique rodata literal",
                }
            )
            continue

        rel_by_off = {r["offset"]: r for r in orig_rels}
        placed_body = bytearray(unlinked)
        placed_slots: list[dict] = []
        rejected_slots: list[dict] = []
        accepted_offs: set[int] = set()

        for off in sorted(preds):
            _require(off in rel_by_off, f"predicted offset {off} not in relocations of {w['id']}")
            _require(
                unlinked[off : off + 4] == b"\x00\x00\x00\x00",
                f"non-zero unlinked relocation slot {off} in {w['id']}",
            )
            dst_va, oracle = preds[off]
            total_proposed += 1
            encoded = struct.pack("<i", dst_va - (s + off + 4))
            actual = tbytes[off : off + 4]
            if encoded == actual:
                placed_body[off : off + 4] = encoded
                accepted_offs.add(off)
                total_accepted += 1
                placed_slots.append(
                    {
                        "offset": off,
                        "destination_va": dst_va,
                        "destination_hex": hex(dst_va),
                        "oracle": oracle,
                        "encoded_hex": encoded.hex(),
                    }
                )
            else:
                total_rejected += 1
                rejected_slots.append(
                    {
                        "offset": off,
                        "destination_va": dst_va,
                        "oracle": oracle,
                        "encoded_hex": encoded.hex(),
                    }
                )

        if rejected_slots:
            rejected_buf.extend(placed_body)

        surviving_rels = [copy.deepcopy(r) for r in orig_rels if r["offset"] not in accepted_offs]
        new_cmp = bp.compare(bytes(placed_body), tbytes, surviving_rels)
        _require(new_cmp["relocation_qualified"], f"placed body failed qualification: {w['id']}")
        raw_gain = new_cmp["raw_equal_bytes"] - prior_cmp["raw_equal_bytes"]
        _require(raw_gain > 0, f"non-positive raw gain for {w['id']}: {raw_gain}")

        full_raw = len(surviving_rels) == 0 and new_cmp["raw_equal"]
        if full_raw:
            full_raw_equal_windows += 1
            full_raw_equal_bytes += n

        src_offset = len(placed_buf)
        placed_buf.extend(placed_body)
        placed_sha = bp.digest(bytes(placed_body))
        upgraded_bytes += n
        total_raw_gain += raw_gain

        rec_idx = len(records)
        rec = {
            "id": w["id"],
            "label": w["label"],
            "component": "transport",
            "start": s,
            "end": e,
            "bytes": n,
            "source_offset": src_offset,
            "source_body_sha256": placed_sha,
            "prior_source_body_sha256": prior_sha,
            "prior_evidence": w["evidence"],
            "target_body_sha256": w["target_body_sha256"],
            "prior_relocation_count": len(orig_rels),
            "placed_relocation_count": len(placed_slots),
            "surviving_relocation_count": len(surviving_rels),
            "prior_raw_equal_bytes": prior_cmp["raw_equal_bytes"],
            "raw_equal_bytes": new_cmp["raw_equal_bytes"],
            "raw_equal_gain_bytes": raw_gain,
            "full_raw_equal": full_raw,
            "placed_relocations": placed_slots,
            "rejected_relocations": rejected_slots,
            "relocations": None if full_raw else surviving_rels,
        }
        records.append(rec)

        w_new = copy.deepcopy(w)
        w_new["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": src_offset,
            "body_sha256": placed_sha,
        }
        w_new["evidence"] = f"{PACKET_REL}/comparison.json"
        w_new["relocations"] = (
            None
            if full_raw
            else {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "relocations"],
            }
        )
        delta_windows.append(w_new)

    placed_bytes = bytes(placed_buf)
    rejected_bytes = bytes(rejected_buf)

    comparison = {
        "packet": PACKET_REL,
        "component": "transport",
        "issue": 3911,
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
        },
        "summary": {
            "eligible_windows": len(TARGET_STARTS),
            "eligible_bytes": sum(
                win_by_start[s]["end"] - win_by_start[s]["start"] for s in TARGET_STARTS
            ),
            "upgraded_windows": len(records),
            "upgraded_bytes": upgraded_bytes,
            "untouched_windows": len(untouched_windows),
            "full_raw_equal_windows": full_raw_equal_windows,
            "full_raw_equal_bytes": full_raw_equal_bytes,
            "proposed_relocations": total_proposed,
            "accepted_relocations": total_accepted,
            "rejected_relocations": total_rejected,
            "raw_equal_gain_bytes": total_raw_gain,
            "placed_bin_sha256": bp.digest(placed_bytes),
            "rejected_bin_sha256": bp.digest(rejected_bytes),
        },
        "records": records,
        "untouched": untouched_windows,
    }
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": bp.digest(comp_bytes),
            f"{PACKET_REL}/placed.bin": bp.digest(placed_bytes),
        },
        "windows": delta_windows,
    }
    return placed_bytes, rejected_bytes, comparison, comp_bytes, delta


def _mini_registry(repo_root: Path, reg: dict, windows: list[dict], extra_ev: dict[str, str] | None = None) -> dict:
    needed_paths: set[str] = set()
    for w in windows:
        for p in (w.get("evidence"), (w.get("source") or {}).get("path")):
            if p:
                needed_paths.add(p)
        ri = w.get("relocations")
        if isinstance(ri, dict) and ri.get("path"):
            needed_paths.add(ri["path"])
    ev_sha = {}
    reg_ev = reg.get("evidence_sha256", {})
    for p in sorted(needed_paths):
        if extra_ev and p in extra_ev:
            ev_sha[p] = extra_ev[p]
        elif p in reg_ev:
            ev_sha[p] = reg_ev[p]
        else:
            ev_sha[p] = bp.digest((repo_root / p).read_bytes())
    return {
        "schema_version": reg["schema_version"],
        "targets": reg["targets"],
        "evidence_sha256": ev_sha,
        "windows": windows,
    }


def stage_check(repo_root: Path, delta: dict) -> dict:
    comps = json.loads((repo_root / "research/components.json").read_text(encoding="utf-8"))[
        "components"
    ]
    reg = bp.load_registry(repo_root, "research/byte-windows.json")
    by_id = {w["id"]: w for w in delta["windows"]}
    prior_wins = [copy.deepcopy(w) for w in reg["windows"] if w["id"] in by_id]
    _require(len(prior_wins) == len(delta["windows"]), f"expected {len(delta['windows'])} prior windows, got {len(prior_wins)}")
    after_wins = [by_id[w["id"]] for w in prior_wins]

    before_reg = _mini_registry(repo_root, reg, prior_wins)
    after_reg = _mini_registry(repo_root, reg, after_wins, delta["evidence_sha256"])

    stage_dir = repo_root / "work/i3911"
    stage_dir.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8") as tf_b,
        tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8") as tf_a,
    ):
        json.dump(before_reg, tf_b, sort_keys=True)
        tf_b.flush()
        json.dump(after_reg, tf_a, sort_keys=True)
        tf_a.flush()
        before = bp.load_coverage(repo_root, str(Path(tf_b.name).relative_to(repo_root)), comps)
        after = bp.load_coverage(repo_root, str(Path(tf_a.name).relative_to(repo_root)), comps)

    tr_before = before["components"]["transport"]
    tr_after = after["components"]["transport"]
    return {
        "replaced_windows": len(after_wins),
        "before_raw_equal_bytes": tr_before["raw_equal_bytes"],
        "after_raw_equal_bytes": tr_after["raw_equal_bytes"],
        "raw_equal_gain_bytes": tr_after["raw_equal_bytes"] - tr_before["raw_equal_bytes"],
        "before_raw_equal_windows": tr_before["raw_equal_windows"],
        "after_raw_equal_windows": tr_after["raw_equal_windows"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Write placed.bin, rejected.bin, comparison.json")
    ap.add_argument("--check", action="store_true", help="Verify deterministic outputs against committed files")
    ap.add_argument("--stage-check", action="store_true", help="Verify staged byte_progress.load_coverage delta")
    args = ap.parse_args()

    placed, rejected, comp, comp_bytes, delta = run_placement(
        REPO_ROOT, REPO_ROOT / "research/byte-windows.json"
    )

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)

    if args.check:
        _require((PACKET_DIR / "placed.bin").read_bytes() == placed, "placed.bin mismatch")
        _require((PACKET_DIR / "rejected.bin").read_bytes() == rejected, "rejected.bin mismatch")
        _require((PACKET_DIR / "comparison.json").read_bytes() == comp_bytes, "comparison.json mismatch")

    out = {"summary": comp["summary"]}
    if args.stage_check:
        out["stage_check"] = stage_check(REPO_ROOT, delta)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
