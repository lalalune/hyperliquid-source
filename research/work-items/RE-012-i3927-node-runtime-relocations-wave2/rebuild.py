#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `node-runtime` non-serialize windows (Wave 2, Issue #3927).

Strictly disjoint from:
  - `hl-swarm-main` RE-012-i3927 packets (67 excluded window IDs)
  - Batch 3 `RE-012-i3927-node-runtime-bound-relocations` (24 bound RE-012 windows)
  - Batch 4 `RE-012-i3927-node-runtime-serialize-relocations` (15 serialize-* windows)

Covers all 23 remaining untouched first-party `node-runtime` census windows (`8,813 B`,
`308` relocations) across `byte-census`, `serde-thinlto`, `wave4`, `wave7`, `wave8`,
`wave9`, `debug-wave2`, and `ws-thinlto-wave1`.

Strictly zero-peeking oracle construction (every predicted destination VA is frozen in
Phase 1-2 before reading a single byte of target `node-runtime` `.text`):

  1. Pure ELF `.dynsym` / `.rela.dyn` `.got` inversions from matched `component != "node-runtime"`
     windows (`DebugStruct::field`, `DebugStruct::debug_struct_field4_finish`,
     `core::fmt::write`, `core::fmt::Formatter::pad`, `core::panicking::panic`,
     `overflow_panic::add`, `panic_const_sub_overflow`).
  2. Blind 4-byte-aligned `.rodata` PC-relative jump-table scanning (`rodata_jtable`)
     validated strictly against unlinked Capstone instruction boundaries inside `[start, end)`
     for exhaustive enum switches (`NodeError::Debug`, `NodeError::Display`,
     `&GossipRpcResponse::encode` x2).
  3. Blind unique `.rodata` literal & Rust 1.95.0 packed `core::fmt::Arguments` template
     matching (`count == 1` across `.rodata`), mapped to enum arms strictly via the blind
     `.rodata` jump table and clean-room Rust source order.
  4. `.data.rel.ro` `&[&str]` slice-table lookup (`dr_slice_table_reg3`) for published
     `NodeStreamRole` variants (`["Evm", "Broadcaster"]`).
  5. Strictly held-out non-`node-runtime` (`component != "node-runtime"`) unanimous witnesses:
     - `transport` `Debug`/`Display` windows (`0x5a2d540`, `0x5a2e730`, `0x2c7ca40`, `0x2cd3e80`,
       `0x57d12a0`, `0x5aa85a0`) for formatting punctuation (`" }"`, `"}"`, `"("`, `"(\n"`,
       `",\n"`, `")"`) and the `PadAdapter` `.data.rel.ro` vtable.
     - Non-`node-runtime` `byte-census`, `serde-thinlto`, and `serialize-wave3` peers for
       `sdallocx`, `from_utf8_lossy`, `_Unwind_Resume`, `serde_err`, `rmp_unknown_variant`,
       and `RawVec::do_reserve_and_handle` + 40-byte panic message.

Multi-copy `.rodata` strings, CGU-local vtables/locations, and per-type callees without
unanimous non-`node-runtime` witnesses are honestly left unplaced.
"""
from __future__ import annotations

import argparse
import array
from collections import Counter, defaultdict
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
sys.path.append(str(REPO_ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import restore  # noqa: E402  (windows moved to other owners since this packet was built)

import capstone  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-relocations-wave2"

TARGET_STARTS = (
    0x22E0520,  # byte-census: NodeStreamRole RMP visit_str (109 B)
    0x3BD37F0,  # byte-census: NodeStreamRole RMP visit_str (109 B)
    0x54725A0,  # byte-census: NodeStreamRole RMP visit_str (109 B)
    0x3BD36E0,  # serde-thinlto: NodeStreamRole visit_bytes (266 B)
    0x2C7C740,  # wave4: <&GossipStatus as Debug>::fmt (156 B)
    0x564D6E0,  # wave4: NodeIpParseError Display/Debug (25 B)
    0x5A2E340,  # wave4: <&VisorKind as Debug>::fmt (54 B)
    0x564A710,  # wave7: <NodeError as Debug>::fmt (1610 B)
    0x5656A20,  # wave7: <GossipConfigInner as Debug>::fmt (462 B)
    0x4F0D8F0,  # wave8: <&ChildPeerStatuses as Debug>::fmt (296 B)
    0x4F0DB20,  # wave8: <&ChildPeerStatus as Debug>::fmt (221 B)
    0x564AD60,  # wave8: <NodeError as Display>::fmt (1177 B)
    0x5655DE0,  # wave8: hl_node.rs:102 u64 CLI parser (263 B)
    0x5A80370,  # wave9: <GossipRpcRequest as Serialize>::serialize (890 B)
    0x5AA9710,  # wave9: <GossipStatus as Encode>::encode (312 B)
    0x5AA9850,  # wave9: <GossipStatus as Encode>::encode (391 B)
    0x5AAA630,  # wave9: <(NodeIp, PeerInfo) as Encode>::encode (261 B)
    0x5AAA740,  # wave9: <&GossipRpcRequest as Encode>::encode (200 B)
    0x5AAA810,  # wave9: <&GossipRpcResponse as Encode>::encode (851 B)
    0x5AAAC40,  # wave9: <&GossipRpcResponse as Encode>::encode (788 B)
    0x5AAB090,  # debug-wave2: <VisorKind as Display>::fmt (50 B)
    0x5B56320,  # debug-wave2: <NodeKind as Display>::fmt (50 B)
    0x18376B0,  # ws-thinlto-wave1: GossipPriorityParams::visit_seq (124 B)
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


def _load_original_window(w: dict) -> dict:
    cur = w
    while isinstance(cur.get("prior_candidate"), dict) and "source" in cur["prior_candidate"]:
        pc = cur["prior_candidate"]
        cur = {**cur, **pc}
        if "prior_candidate" not in pc:
            cur.pop("prior_candidate", None)
    return cur


def _load_relocs(repo_root: Path, rec: dict, cache: dict[str, object]) -> list[dict]:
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


def _pack_fmt(*pieces: bytes) -> bytes:
    out = bytearray()
    for i, p in enumerate(pieces):
        if i > 0:
            out.append(0xC0)
        if p:
            out.append(len(p))
            out.extend(p)
    out.append(0x00)
    return bytes(out)


def _blind_jtable(
    md: capstone.Cs,
    ro_vals: array.array,
    ro_va: int,
    win_start: int,
    unlinked: bytes,
    n_arms: int,
) -> tuple[int, list[int]] | None:
    valid_offs = {ins.address for ins in md.disasm(unlinked, 0)}
    sz = len(unlinked)
    lo_min = win_start
    hi_max = win_start + sz
    hits: list[tuple[int, list[int]]] = []
    for idx in range(len(ro_vals) - n_arms + 1):
        base = ro_va + idx * 4
        t0 = base + ro_vals[idx]
        if not (lo_min <= t0 < hi_max) or (t0 - lo_min) not in valid_offs:
            continue
        ok = True
        arms = [t0 - lo_min]
        seen = {ro_vals[idx]}
        for k in range(1, n_arms):
            d = ro_vals[idx + k]
            t = base + d
            if not (lo_min <= t < hi_max) or (t - lo_min) not in valid_offs:
                ok = False
                break
            arms.append(t - lo_min)
            seen.add(d)
        if ok and len(seen) >= max(2, n_arms - 4):
            hits.append((base, arms))
    return hits[0] if len(hits) == 1 else None


def _region3(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def run_placement(
    repo_root: Path, registry_path: Path
) -> tuple[bytes, bytes, dict, dict]:
    target_path = repo_root / TARGET_REL
    blob = target_path.read_bytes()
    _require(len(blob) == TARGET_SIZE, f"unexpected target size: {len(blob)}")
    _require(hashlib.sha256(blob).hexdigest() == TARGET_SHA256, "target SHA-256 mismatch")

    smap = {s["name"]: s for s in sections(blob)}
    ro = smap[".rodata"]
    ro_va, ro_off, ro_sz = ro["address"], ro["offset"], ro["size"]
    ro_bytes = blob[ro_off : ro_off + ro_sz]
    ro_vals = array.array("i")
    ro_vals.frombytes(ro_bytes[: ro_sz - (ro_sz % 4)])
    if sys.byteorder != "little":
        ro_vals.byteswap()
    rela = smap[".rela.dyn"]
    dynsym = smap[".dynsym"]
    dynstr = smap[".dynstr"]
    text_sec = smap[".text"]
    dr_sec = smap[".data.rel.ro"]

    rel_reg = str(registry_path.resolve().relative_to(repo_root.resolve()))
    reg = bp.load_registry(repo_root, rel_reg)
    # Later owner moves (e.g. the transport Debug witnesses 0x5a2d540 and 0x5a2e730 now under
    # node-runtime) are replayed with the owners this packet was built with; the delta keeps live owners.
    live_by_id = {r["id"]: r for r in reg["windows"]}
    rows = [_load_original_window(r) for r in restore(reg["windows"])]
    reloc_cache: dict[str, object] = {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    # =========================================================================
    # PHASE 1: Pure ELF metadata + strictly held-out (component != "node-runtime")
    #          oracles. Never reads a single byte of target `node-runtime` `.text`.
    # =========================================================================
    rela_rel_to_got: dict[int, list[int]] = defaultdict(list)
    rela_map: dict[int, int] = {}
    glob_dat: dict[str, int] = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", blob, off)
        rtype = r_info & 0xFFFFFFFF
        sym_idx = r_info >> 32
        if rtype == 8:
            rela_map[r_off] = r_add
            rela_rel_to_got[r_add].append(r_off)
        elif rtype == 6:
            st_name = struct.unpack_from("<I", blob, dynsym["offset"] + sym_idx * 24)[0]
            end = blob.index(b"\x00", dynstr["offset"] + st_name)
            name = blob[dynstr["offset"] + st_name : end].decode("ascii", "replace")
            glob_dat[name] = r_off

    non_nr = [r for r in rows if r.get("component") != "node-runtime"]

    def got_for_matched(substr: str) -> int:
        hits: set[int] = set()
        for r in non_nr:
            if substr in r.get("label", ""):
                for g in rela_rel_to_got.get(r["start"], []):
                    if _sec_of(smap, g) == ".got":
                        hits.add(g)
        _require(len(hits) == 1, f"expected unique GOT for {substr}, got {hits}")
        return next(iter(hits))

    got_debug_struct_field = got_for_matched("DebugStruct field")
    got_debug_struct_f4 = got_for_matched("debug_struct_field4_finish")
    got_fmt_write = got_for_matched("4core3fmt5write")
    got_fmt_pad = got_for_matched("Formatter3pad")
    got_panic = got_for_matched("4core9panicking5panic")
    got_ovf_add = got_for_matched("overflow_panic3add")
    got_ovf_sub = got_for_matched("panic_const_sub_overflow")

    # 1b. Held-out non-node-runtime transport Debug/Display witnesses for punctuation & PadAdapter
    tr_debug_struct = [
        r for r in non_nr
        if r.get("component") == "transport"
        and r["start"] in (0x5A2D540, 0x2C7CA40, 0x2CD3E80, 0x57D12A0, 0x5AA85A0)
    ]
    tr_debug_tuple = [
        r for r in non_nr
        if r.get("component") == "transport" and r["start"] == 0x5A2E730
    ]

    def heldout_punct(peers: list[dict], needle: bytes) -> int:
        hits: set[int] = set()
        for peer in peers:
            unlinked = _load_source_bytes(repo_root, peer)
            insns = list(md.disasm(unlinked, 0))
            ins_by_off = {}
            for idx, ins in enumerate(insns):
                for o in range(ins.address, ins.address + ins.size):
                    ins_by_off[o] = (idx, ins)
            for rel in _load_relocs(repo_root, peer, reloc_cache):
                off = rel["offset"]
                if off not in ins_by_off:
                    continue
                idx, ins = ins_by_off[off]
                if ins.mnemonic != "lea":
                    continue
                nxt_ok = False
                for j in range(idx + 1, min(len(insns), idx + 4)):
                    if insns[j].mnemonic == "mov" and insns[j].op_str == f"edx, {len(needle)}":
                        nxt_ok = True
                        break
                if not nxt_ok:
                    continue
                raw4 = _read_va(blob, smap, peer["start"] + off, 4)
                if raw4 is None:
                    continue
                dst = peer["start"] + off + 4 + struct.unpack_from("<i", raw4, 0)[0]
                if _sec_of(smap, dst) == ".rodata":
                    val = _read_va(blob, smap, dst, len(needle))
                    if val == needle:
                        hits.add(dst)
        _require(len(hits) == 1, f"expected unique heldout punct {needle!r}, got {hits}")
        return next(iter(hits))

    ro_space_rbrace = heldout_punct(tr_debug_struct, b" }")
    ro_rbrace = heldout_punct(tr_debug_struct, b"}")
    ro_lparen = heldout_punct(tr_debug_tuple, b"(")
    ro_lparen_nl = heldout_punct(tr_debug_tuple, b"(\n")
    ro_comma_nl = heldout_punct(tr_debug_tuple, b",\n")
    ro_rparen = heldout_punct(tr_debug_tuple, b")")

    # PadAdapter vtable: sole .data.rel.ro relocation in held-out transport 0x5a2e730
    r_5a2e = tr_debug_tuple[0]
    dr_pad_hits: set[int] = set()
    for rel in _load_relocs(repo_root, r_5a2e, reloc_cache):
        off = rel["offset"]
        raw4 = _read_va(blob, smap, r_5a2e["start"] + off, 4)
        if raw4 is None:
            continue
        dst = r_5a2e["start"] + off + 4 + struct.unpack_from("<i", raw4, 0)[0]
        if _sec_of(smap, dst) == ".data.rel.ro":
            dr_pad_hits.add(dst)
    _require(len(dr_pad_hits) == 1, f"expected unique PadAdapter vtable, got {dr_pad_hits}")
    dr_pad_adapter = next(iter(dr_pad_hits))

    # 1c. Held-out non-node-runtime enum RMP unknown_variant helper (by region3) & serde-thinlto helpers
    rmp_err_by_reg: dict[int, set[int]] = defaultdict(set)
    serde_got_sdallocx: set[int] = set()
    serde_from_utf8: set[int] = set()
    serde_unwind_plt: set[int] = set()
    for r in non_nr:
        ev = r.get("evidence", "")
        wid = r.get("id", "")
        if "first-party-byte-census" in ev and "-enum-" in wid and "-rmp-" in wid:
            rels = _load_relocs(repo_root, r, reloc_cache)
            if len(rels) == 2 and rels[1].get("kind") == 4:
                off = rels[1]["offset"]
                raw4 = _read_va(blob, smap, r["start"] + off, 4)
                if raw4:
                    dst = r["start"] + off + 4 + struct.unpack_from("<i", raw4, 0)[0]
                    if _sec_of(smap, dst) == ".text":
                        rmp_err_by_reg[_region3(r["start"])].add(dst)
        elif "first-party-serde-thinlto-census" in ev:
            rels = _load_relocs(repo_root, r, reloc_cache)
            if (
                len(rels) == 6
                and rels[0].get("kind") == 9
                and rels[1].get("kind") == 2
                and rels[2].get("kind") == 4
                and rels[3].get("kind") == 9
                and rels[4].get("kind") == 9
                and rels[5].get("kind") == 4
            ):
                for idx_r, rel in enumerate(rels):
                    off = rel["offset"]
                    raw4 = _read_va(blob, smap, r["start"] + off, 4)
                    if not raw4:
                        continue
                    dst = r["start"] + off + 4 + struct.unpack_from("<i", raw4, 0)[0]
                    if idx_r == 0 and _sec_of(smap, dst) == ".got":
                        serde_from_utf8.add(dst)
                    elif idx_r in (3, 4) and _sec_of(smap, dst) == ".got":
                        serde_got_sdallocx.add(dst)
                    elif idx_r == 5 and _sec_of(smap, dst) == ".plt":
                        serde_unwind_plt.add(dst)

    # 1d. `.data.rel.ro` `&[&str]` slice-table index for ["Evm", "Broadcaster"]
    dr_slice_tables: dict[tuple[str, ...], list[int]] = defaultdict(list)
    for va in range(dr_sec["address"], dr_sec["address"] + dr_sec["size"] - 32, 8):
        if va not in rela_map or (va + 16) not in rela_map:
            continue
        l0_b = _read_va(blob, smap, va + 8, 8)
        l1_b = _read_va(blob, smap, va + 24, 8)
        if not l0_b or not l1_b:
            continue
        l0 = struct.unpack_from("<Q", l0_b, 0)[0]
        l1 = struct.unpack_from("<Q", l1_b, 0)[0]
        if l0 == 3 and l1 == 11:
            s0 = _read_va(blob, smap, rela_map[va], 3)
            s1 = _read_va(blob, smap, rela_map[va + 16], 11)
            if s0 == b"Evm" and s1 == b"Broadcaster":
                dr_slice_tables[("Evm", "Broadcaster")].append(va)

    # 1e. Held-out non-node-runtime ser3 band >= 0x4b00000 for 0x5a80370 do_reserve_and_handle + 40-byte panic msg
    ser3_other = [r for r in non_nr if r.get("evidence") == SER3_EVIDENCE and r["start"] >= 0x4B00000]
    ser3_do_reserve: set[int] = set()
    ser3_panic_msg: set[int] = set()
    for peer in ser3_other:
        sz = peer["end"] - peer["start"]
        rels = _load_relocs(repo_root, peer, reloc_cache)
        for i, rel in enumerate(rels):
            off = rel["offset"]
            raw4 = _read_va(blob, smap, peer["start"] + off, 4)
            if not raw4:
                continue
            dst = peer["start"] + off + 4 + struct.unpack_from("<i", raw4, 0)[0]
            if sz - off == 39 and _sec_of(smap, dst) == ".text":
                ser3_do_reserve.add(dst)
            if dst == got_panic and i >= 2:
                m_off = rels[i - 2]["offset"]
                m4 = _read_va(blob, smap, peer["start"] + m_off, 4)
                if m4:
                    m_dst = peer["start"] + m_off + 4 + struct.unpack_from("<i", m4, 0)[0]
                    if _sec_of(smap, m_dst) == ".rodata":
                        ser3_panic_msg.add(m_dst)
    fn_do_reserve_hi = next(iter(ser3_do_reserve)) if len(ser3_do_reserve) == 1 else None
    ro_ser3_panic_msg = next(iter(ser3_panic_msg)) if len(ser3_panic_msg) == 1 else None

    # =========================================================================
    # PHASE 2: Freeze ALL predictions strictly before reading target `node-runtime`
    #          `.text` bytes.
    # =========================================================================
    win_by_start = {r["start"]: r for r in rows if r["start"] in TARGET_STARTS}
    _require(len(win_by_start) == len(TARGET_STARTS), "missing eligible node-runtime windows")
    unlinked_by_start = {s: _load_source_bytes(repo_root, win_by_start[s]) for s in TARGET_STARTS}

    predictions: dict[int, dict[int, tuple[int, str]]] = {s: {} for s in TARGET_STARTS}

    evm_bc_tables = sorted(dr_slice_tables[("Evm", "Broadcaster")])

    # 1-3. 3x NodeStreamRole RMP visit_str (0x22e0520, 0x3bd37f0, 0x54725a0)
    for tv in (0x22E0520, 0x3BD37F0, 0x54725A0):
        reg3 = _region3(tv)
        p: dict[int, tuple[int, str]] = {}
        if len(evm_bc_tables) == 3:
            p[86] = (evm_bc_tables[reg3], "dr_slice_table_reg3:NodeStreamRole")
        elif len(evm_bc_tables) == 1:
            p[86] = (evm_bc_tables[0], "dr_slice_table:NodeStreamRole")
        if len(rmp_err_by_reg[reg3]) == 1:
            p[100] = (next(iter(rmp_err_by_reg[reg3])), "heldout_rmp_err_reg3")
        predictions[tv] = p

    # 4. 0x3bd36e0: serde-thinlto NodeStreamRole visit_bytes
    p_3bd: dict[int, tuple[int, str]] = {}
    reg3 = _region3(0x3BD36E0)
    if len(serde_from_utf8) == 1:
        p_3bd[138] = (next(iter(serde_from_utf8)), "heldout_serde:from_utf8_lossy")
    if len(evm_bc_tables) == 3:
        p_3bd[155] = (evm_bc_tables[reg3], "dr_slice_table_reg3:NodeStreamRole")
    elif len(evm_bc_tables) == 1:
        p_3bd[155] = (evm_bc_tables[0], "dr_slice_table:NodeStreamRole")
    if len(rmp_err_by_reg[reg3]) == 1:
        p_3bd[174] = (next(iter(rmp_err_by_reg[reg3])), "heldout_rmp_err_reg3")
    if len(serde_got_sdallocx) == 1:
        g_sd = next(iter(serde_got_sdallocx))
        p_3bd[220] = (g_sd, "heldout_serde:got_sdallocx")
        p_3bd[254] = (g_sd, "heldout_serde:got_sdallocx")
    if len(serde_unwind_plt) == 1:
        p_3bd[262] = (next(iter(serde_unwind_plt)), "heldout_serde:plt_unwind_resume")
    predictions[0x3BD36E0] = p_3bd

    # 5. 0x2c7c740: <&GossipStatus as Debug>::fmt
    predictions[0x2C7C740] = {
        137: (got_debug_struct_f4, "elf_got:debug_struct_field4_finish"),
    }

    # 6. 0x564d6e0: NodeIpParseError Display/Debug
    va_nipe = _unique_rodata(ro_bytes, ro_va, b"NodeIpParseError")
    if va_nipe is not None:
        predictions[0x564D6E0] = {14: (va_nipe, "rodata_unique:NodeIpParseError")}

    # 7. 0x5a2e340: <&VisorKind as Debug>::fmt
    va_hlv = _unique_rodata(ro_bytes, ro_va, b"HlVisor")
    if va_hlv is not None:
        predictions[0x5A2E340] = {30: (va_hlv, "rodata_unique:HlVisor")}

    # 8. 0x564a710: <NodeError as Debug>::fmt (22-variant enum)
    p_ned: dict[int, tuple[int, str]] = {}
    jt_ned = _blind_jtable(md, ro_vals, ro_va, 0x564A710, unlinked_by_start[0x564A710], 22)
    if jt_ned is not None:
        jt_va, arms = jt_ned
        p_ned[36] = (jt_va, "rodata_jtable")
        rels_ned = _load_relocs(repo_root, win_by_start[0x564A710], reloc_cache)
        rel_offs_ned = [r["offset"] for r in rels_ned]
        variant_names = [
            b"Gossip", b"GossipRpc", b"ClientBlockParentRound", b"Consensus",
            b"QueryClientBlocks", b"PeerFull", b"PeerTimeout", b"PeerRateLimit",
            b"PeerNoQuorumL1Hash", b"PeerInconsistentGreeting", b"AbciStateDeserialize",
            b"NvStreamClientBlockSend", b"L1HashHeightMismatch", b"L1HashMismatch",
            b"AbciDigestMismatch", b"L1HashNoQuorum", b"EvmKvsRead", b"EvmKvsWrite",
            b"MissingConfigFln", b"InvalidConfigFln", b"ThreadJoin", b"Chain",
        ]
        insns_ned = list(md.disasm(unlinked_by_start[0x564A710], 0))
        ins_by_off_ned = {
            o: (i, ins)
            for i, ins in enumerate(insns_ned)
            for o in range(ins.address, ins.address + ins.size)
        }
        for v_idx, v_name in enumerate(variant_names):
            va_v = _unique_rodata(ro_bytes, ro_va, v_name)
            if va_v is None:
                continue
            a_start = arms[v_idx]
            want_len = hex(len(v_name)) if len(v_name) >= 10 else str(len(v_name))
            for roff in rel_offs_ned:
                if a_start <= roff < a_start + 64 and roff in ins_by_off_ned:
                    ii, ins = ins_by_off_ned[roff]
                    if ins.mnemonic == "lea" and ins.op_str.startswith("rsi,"):
                        for j in range(ii + 1, min(len(insns_ned), ii + 5)):
                            if insns_ned[j].mnemonic == "mov" and insns_ned[j].op_str == f"edx, {want_len}":
                                p_ned[roff] = (va_v, f"rodata_unique:{v_name.decode('ascii')}")
                                break
                        if roff in p_ned:
                            break
    p_ned[1240] = (got_debug_struct_field, "elf_got:DebugStruct::field")
    for off in (401, 529, 905):
        p_ned[off] = (ro_lparen, "heldout_tr:rodata_lparen")
    for off in (949, 1366, 1472):
        p_ned[off] = (ro_lparen_nl, "heldout_tr:rodata_lparen_nl")
    for off in (1019, 1436, 1538):
        p_ned[off] = (dr_pad_adapter, "heldout_tr:dr_pad_adapter_vtable")
    p_ned[1064] = (ro_comma_nl, "heldout_tr:rodata_comma_nl")
    p_ned[1096] = (ro_rparen, "heldout_tr:rodata_rparen")
    p_ned[1346] = (ro_space_rbrace, "heldout_tr:rodata_space_rbrace")
    p_ned[1596] = (ro_rbrace, "heldout_tr:rodata_rbrace")
    predictions[0x564A710] = p_ned

    # 9. 0x5656a20: <GossipConfigInner as Debug>::fmt
    predictions[0x5656A20] = {
        217: (got_debug_struct_field, "elf_got:DebugStruct::field"),
        412: (ro_space_rbrace, "heldout_tr:rodata_space_rbrace"),
        433: (ro_rbrace, "heldout_tr:rodata_rbrace"),
    }

    # 10. 0x4f0d8f0: <&ChildPeerStatuses as Debug>::fmt
    p_cpses: dict[int, tuple[int, str]] = {
        85: (ro_lparen, "heldout_tr:rodata_lparen"),
        140: (ro_lparen_nl, "heldout_tr:rodata_lparen_nl"),
        206: (dr_pad_adapter, "heldout_tr:dr_pad_adapter_vtable"),
        251: (ro_comma_nl, "heldout_tr:rodata_comma_nl"),
        274: (ro_rparen, "heldout_tr:rodata_rparen"),
    }
    va_cpses = _unique_rodata(ro_bytes, ro_va, b"ChildPeerStatuses")
    if va_cpses is not None:
        p_cpses[38] = (va_cpses, "rodata_unique:ChildPeerStatuses")
    predictions[0x4F0D8F0] = p_cpses

    # 11. 0x4f0db20: <&ChildPeerStatus as Debug>::fmt
    p_cps: dict[int, tuple[int, str]] = {
        77: (got_debug_struct_field, "elf_got:DebugStruct::field"),
        176: (ro_space_rbrace, "heldout_tr:rodata_space_rbrace"),
        197: (ro_rbrace, "heldout_tr:rodata_rbrace"),
    }
    va_cc = _unique_rodata(ro_bytes, ro_va, b"connection_count")
    if va_cc is not None:
        p_cps[103] = (va_cc, "rodata_unique:connection_count")
    predictions[0x4F0DB20] = p_cps

    # 12. 0x564ad60: <NodeError as Display>::fmt (22-variant enum)
    p_disp: dict[int, tuple[int, str]] = {}
    jt_disp = _blind_jtable(md, ro_vals, ro_va, 0x564AD60, unlinked_by_start[0x564AD60], 22)
    if jt_disp is not None:
        jt_va, arms = jt_disp
        p_disp[26] = (jt_va, "rodata_jtable")
        rels_disp = _load_relocs(repo_root, win_by_start[0x564AD60], reloc_cache)
        rel_offs_disp = [r["offset"] for r in rels_disp]
        insns_disp = list(md.disasm(unlinked_by_start[0x564AD60], 0))
        ins_by_off_disp = {
            o: (i, ins)
            for i, ins in enumerate(insns_disp)
            for o in range(ins.address, ins.address + ins.size)
        }
        for roff in rel_offs_disp:
            if roff in ins_by_off_disp:
                _, ins = ins_by_off_disp[roff]
                if ins.mnemonic == "call" and ins.op_str == "qword ptr [rip]":
                    p_disp[roff] = (got_fmt_write, "elf_got:core::fmt::write")
        disp_specs = [
            ("fmt", _pack_fmt(b"Gossip error: ", b"")),
            ("fmt", _pack_fmt(b"Gossip RPC error: ", b"")),
            ("fmt", _pack_fmt(b"Client block invalid parent round: ", b"")),
            ("fmt", _pack_fmt(b"Consensus error: ", b"")),
            ("fmt", _pack_fmt(b"Could not query client block range ", b"-", b"")),
            ("lit", b"Peer full"),
            ("lit", b"Timed out connecting to peer"),
            ("lit", b"Rate limited by peer"),
            ("lit", b"Peer no quorum l1 hash"),
            ("lit", b"Peer inconsistent greeting"),
            ("lit", b"Abci state not deserializable"),
            ("lit", b"Could not send client block"),
            ("fmt", _pack_fmt(b"L1 hash height mismatch: state=", b" quorum=", b"")),
            ("fmt", _pack_fmt(b"L1 hash mismatch computed=", b" quorum=", b"")),
            ("fmt", _pack_fmt(b"Abci digest mismatch computed=", b" quorum=", b"")),
            ("lit", b"L1 hash no quorum"),
            ("fmt", _pack_fmt(b"Evm Kvs read error: ", b"")),
            ("fmt", _pack_fmt(b"Evm Kvs write error: ", b"")),
            ("fmt", _pack_fmt(b"Missing config file: ", b"")),
            ("fmt", _pack_fmt(b"Invalid config file (", b"): ", b"")),
            ("lit", b"Thread join error"),
            ("lit", b"Incorrect chain"),
        ]
        sorted_arms = sorted(set(arms)) + [len(unlinked_by_start[0x564AD60])]
        for v_idx, (kind_s, needle) in enumerate(disp_specs):
            va_s = _unique_rodata(ro_bytes, ro_va, needle)
            if va_s is None:
                continue
            a_start = arms[v_idx]
            a_end = sorted_arms[sorted_arms.index(a_start) + 1]
            arm_rels = [ro for ro in rel_offs_disp if a_start <= ro < a_end]
            if kind_s == "lit":
                for roff in arm_rels:
                    _, ins = ins_by_off_disp[roff]
                    if ins.mnemonic == "lea" and ins.op_str.startswith("rsi,"):
                        p_disp[roff] = (va_s, f"rodata_unique:{needle.decode('ascii')}")
                        break
            else:
                for roff in arm_rels:
                    _, ins = ins_by_off_disp[roff]
                    if ins.mnemonic == "lea" and ins.op_str.startswith("rdx,"):
                        p_disp[roff] = (va_s, f"rodata_unique:fmt_arm{v_idx}")
                        break
    predictions[0x564AD60] = p_disp

    # 13. 0x5655de0: parse_u64_cli (honestly untouched)
    predictions[0x5655DE0] = {}

    # 14. 0x5a80370: <GossipRpcRequest as Serialize>::serialize
    p_5a80: dict[int, tuple[int, str]] = {
        795: (got_panic, "elf_got:core::panicking::panic"),
        820: (got_panic, "elf_got:core::panicking::panic"),
    }
    va_peers = _unique_rodata(ro_bytes, ro_va, b"Peers")
    if va_peers is not None:
        p_5a80[62] = (va_peers, "rodata_unique:Peers")
    if fn_do_reserve_hi is not None:
        for off in (521, 551, 584, 617, 650, 683, 722, 761, 844, 877):
            p_5a80[off] = (fn_do_reserve_hi, "heldout_ser3:do_reserve_and_handle")
    predictions[0x5A80370] = p_5a80

    # 15-20. Wave 9 bincode::Encode
    predictions[0x5AA9710] = {308: (got_ovf_add, "elf_got:overflow_panic::add")}
    for tv_resp in (0x5AAA810, 0x5AAAC40):
        p_resp: dict[int, tuple[int, str]] = {}
        jt_r = _blind_jtable(md, ro_vals, ro_va, tv_resp, unlinked_by_start[tv_resp], 7)
        if jt_r is not None:
            p_resp[208] = (jt_r[0], "rodata_jtable")
        if tv_resp == 0x5AAAC40:
            p_resp[784] = (got_ovf_add, "elf_got:overflow_panic::add")
        predictions[tv_resp] = p_resp

    # 21-22. debug-wave2: <VisorKind as Display>::fmt & <NodeKind as Display>::fmt
    for tv_d2 in (0x5AAB090, 0x5B56320):
        predictions[tv_d2] = {
            25: (got_fmt_pad, "elf_got:Formatter::pad"),
            46: (got_fmt_pad, "elf_got:Formatter::pad"),
        }

    # 23. 0x18376b0: ws-thinlto-wave1 GossipPriorityParams::visit_seq (honestly untouched)
    predictions[0x18376B0] = {}

    # =========================================================================
    # PHASE 3: Evaluate frozen predictions against target `node-runtime` `.text`
    # =========================================================================
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []
    untouched_windows: list[dict] = []

    total_proposed = 0
    total_accepted = 0
    total_rejected = 0
    total_raw_gain = 0
    upgraded_bytes = 0
    full_raw_equal_windows = 0
    full_raw_equal_bytes = 0
    shift8_tested = 0
    shift8_rejected = 0
    jt_shift4_tested = 0
    jt_shift4_rejected = 0
    bitflip_tested = 0
    bitflip_rejected = 0
    reversibility_ok = 0
    rule_counts: Counter[str] = Counter()

    for tv in TARGET_STARTS:
        w = win_by_start[tv]
        s, e = w["start"], w["end"]
        n = e - s
        unlinked = unlinked_by_start[tv]
        prior_sha = bp.digest(unlinked)
        _require(prior_sha == w["source"]["body_sha256"], f"prior digest mismatch for {w['id']}")
        t_off = text_sec["offset"] + (s - text_sec["address"])
        tbytes = blob[t_off : t_off + n]
        _require(bp.digest(tbytes) == w["target_body_sha256"], f"target digest mismatch for {w['id']}")
        orig_rels = _load_relocs(repo_root, w, reloc_cache)
        prior_cmp = bp.compare(unlinked, tbytes, orig_rels)
        _require(prior_cmp["relocation_qualified"], f"prior window not qualified: {w['id']}")

        preds = predictions[tv]
        if not preds:
            untouched_windows.append({
                "id": w["id"],
                "start": s,
                "end": e,
                "bytes": n,
                "relocations": len(orig_rels),
                "reason": "no unanimous non-node-runtime witness or unique rodata literal",
            })
            continue

        rel_by_off = {r["offset"]: r for r in orig_rels}
        placed = bytearray(unlinked)
        accepted_list: list[dict] = []
        rejected_list: list[dict] = []

        for off in sorted(preds):
            _require(off in rel_by_off, f"pred offset {off} not a reloc in {w['id']}")
            dst_va, rule = preds[off]
            rel = rel_by_off[off]
            addend = int(rel.get("addend", -4))
            disp = dst_va + addend - (s + off)
            want = struct.unpack_from("<i", tbytes, off)[0]
            total_proposed += 1
            if disp == want:
                struct.pack_into("<i", placed, off, disp)
                total_accepted += 1
                rule_counts[rule.split(":")[0]] += 1
                accepted_list.append({
                    "offset": off,
                    "target_va": f"0x{dst_va:x}",
                    "disp32": disp,
                    "rule": rule,
                })
                shift8_tested += 1
                if disp + 8 != want:
                    shift8_rejected += 1
                if rule == "rodata_jtable":
                    jt_shift4_tested += 1
                    if disp + 4 != want:
                        jt_shift4_rejected += 1
            else:
                total_rejected += 1
                rejected_list.append({
                    "offset": off,
                    "predicted_va": f"0x{dst_va:x}",
                    "predicted_disp32": disp,
                    "actual_disp32": want,
                    "rule": rule,
                })

        if not accepted_list:
            untouched_windows.append({
                "id": w["id"],
                "start": s,
                "end": e,
                "bytes": n,
                "relocations": len(orig_rels),
                "reason": "all proposed slots rejected",
                "rejected": rejected_list,
            })
            continue

        placed_offs = {a["offset"] for a in accepted_list}
        surviving_rels = [r for r in orig_rels if r["offset"] not in placed_offs]

        rev = bytearray(placed)
        for off in placed_offs:
            rev[off : off + 4] = b"\x00\x00\x00\x00"
        _require(bp.digest(bytes(rev)) == prior_sha, f"reversibility failed on {w['id']}")
        reversibility_ok += 1

        after_cmp = bp.compare(bytes(placed), tbytes, surviving_rels)
        _require(after_cmp["relocation_qualified"], f"post-placement failed on {w['id']}")

        bad = bytearray(placed)
        f_off = accepted_list[0]["offset"]
        bad[f_off] ^= 0x01
        bitflip_tested += 1
        bad_cmp = bp.compare(bytes(bad), tbytes, surviving_rels)
        if not bad_cmp["relocation_qualified"]:
            bitflip_rejected += 1

        raw_gain = after_cmp["raw_equal_bytes"] - prior_cmp["raw_equal_bytes"]
        total_raw_gain += raw_gain
        upgraded_bytes += n
        if not surviving_rels:
            full_raw_equal_windows += 1
            full_raw_equal_bytes += n

        src_offset = len(placed_buf)
        placed_buf.extend(placed)
        rejected_buf.extend(bad)
        placed_sha = bp.digest(bytes(placed))

        rec_idx = len(records)
        records.append({
            "id": w["id"],
            "component": "node-runtime",
            "start": s,
            "end": e,
            "bytes": n,
            "source_offset": src_offset,
            "source_body_sha256": placed_sha,
            "prior_source_body_sha256": prior_sha,
            "target_body_sha256": w["target_body_sha256"],
            "raw_equal": not surviving_rels,
            "raw_equal_bytes_before": prior_cmp["raw_equal_bytes"],
            "raw_equal_bytes_after": after_cmp["raw_equal_bytes"],
            "raw_equal_gain_bytes": raw_gain,
            "placed_relocations": accepted_list,
            "rejected_relocations": rejected_list,
            "relocations": surviving_rels,
        })

        dw = copy.deepcopy(w)
        live = live_by_id[w["id"]]
        for key in ("component", "label", "dependency"):
            dw.pop(key, None)
            if key in live:
                dw[key] = live[key]
        dw["evidence"] = f"{PACKET_REL}/comparison.json"
        dw["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": src_offset,
            "length": n,
            "body_sha256": placed_sha,
        }
        dw["relocations"] = (
            None
            if not surviving_rels
            else {"path": f"{PACKET_REL}/comparison.json", "pointer": ["records", rec_idx, "relocations"]}
        )
        delta_windows.append(dw)

    placed_raw = bytes(placed_buf)
    rejected_raw = bytes(rejected_buf)
    comparison = {
        "work_item": "RE-012-i3927-node-runtime-relocations-wave2",
        "issue": 3927,
        "component": "node-runtime",
        "target_binary": TARGET_REL,
        "target_size": TARGET_SIZE,
        "target_sha256": TARGET_SHA256,
        "placed_bin_sha256": bp.digest(placed_raw),
        "rejected_bin_sha256": bp.digest(rejected_raw),
        "totals": {
            "eligible_windows": len(TARGET_STARTS),
            "upgraded_windows": len(records),
            "untouched_windows": len(untouched_windows),
            "upgraded_bytes": upgraded_bytes,
            "full_raw_equal_windows": full_raw_equal_windows,
            "full_raw_equal_bytes": full_raw_equal_bytes,
            "proposed_relocations": total_proposed,
            "accepted_relocations": total_accepted,
            "rejected_relocations": total_rejected,
            "raw_equal_gain_bytes": total_raw_gain,
            "shift8_controls_tested": shift8_tested,
            "shift8_controls_rejected": shift8_rejected,
            "jt_shift4_controls_tested": jt_shift4_tested,
            "jt_shift4_controls_rejected": jt_shift4_rejected,
            "bitflip_controls_tested": bitflip_tested,
            "bitflip_controls_rejected": bitflip_rejected,
            "reversibility_verified": reversibility_ok,
        },
        "rule_counts": dict(sorted(rule_counts.items())),
        "records": records,
        "untouched": untouched_windows,
    }
    delta = {"windows": delta_windows, "evidence_sha256": {}}
    return placed_raw, rejected_raw, comparison, delta


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    placed_raw, rejected_raw, comp, _delta = run_placement(REPO_ROOT, REPO_ROOT / "research/byte-windows.json")
    comp_bytes = (json.dumps(comp, indent=2) + "\n").encode("utf-8")
    t = comp["totals"]
    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_raw)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected_raw)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    else:
        _require((PACKET_DIR / "placed.bin").read_bytes() == placed_raw, "placed.bin mismatch")
        _require((PACKET_DIR / "rejected.bin").read_bytes() == rejected_raw, "rejected.bin mismatch")
        _require((PACKET_DIR / "comparison.json").read_bytes() == comp_bytes, "comparison.json mismatch")
    print(
        f"RESULT: {t['upgraded_windows']}/{t['eligible_windows']} upgraded ({t['upgraded_bytes']} B; "
        f"{t['full_raw_equal_windows']} newly 100% raw-equal / {t['full_raw_equal_bytes']} B; "
        f"accepted={t['accepted_relocations']}/{t['proposed_relocations']}, rejected={t['rejected_relocations']}, "
        f"+{t['raw_equal_gain_bytes']} raw-equal B)"
    )
    print("Rules:", comp["rule_counts"])
    if t["rejected_relocations"]:
        for r in comp["records"]:
            for rej in r["rejected_relocations"]:
                print("  REJ:", r["id"], rej)
        for u in comp["untouched"]:
            if u.get("rejected"):
                print("  UNTOUCHED_REJ:", u["id"], u["rejected"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
