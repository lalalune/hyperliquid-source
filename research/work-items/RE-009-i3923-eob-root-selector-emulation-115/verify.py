#!/usr/bin/env python3
"""RE-009 #3923: Offline #115 emulation of 0x5a07ec0 / 0x5a08720 end-of-block root selector.

Executes pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
tools/x86_115.py (the captured binary is never executed; its bytes are read as data after
SHA-256 authentication):

  - Primary FDE: [0x5a07ec0, 0x5a0871c) (2,140 B, 434 insns)
  - Twin FDE:    [0x5a08720, 0x5a08f7c) (2,140 B, 434 insns; +0xb70 Aux state-field shift)
  - Native #115 callees executed from target ELF bytes:
      * 0x5a03fa0..0x5a046ec (1,868 B) + L1Map helpers: local_raw_history 50-entry retention
      * 0x5a046f0..0x5a04e3c (1,868 B) + L1Map helpers: linked_history 50-entry retention
      * 0x457cf60..0x457d46f (1,295 B) + portable BLAKE3 (0x160b3a0/0x160bcd0/0x160ab60/0x1609f60):
        linked_digest = BLAKE3(BLAKE3(serialized_bytes) || raw_digest)
      * 0x1567ad0..0x1567b94 (196 B): calendar_hour(&NaiveDateTime) -> u8 (0..=24)
      * 0x1563fc0..0x1564116 (342 B): post-checkpoint AwsName/ChainName periodic_abci_states cleanup gate

Usage:
    python3 -B research/work-items/RE-009-i3923-eob-root-selector-emulation-115/verify.py --check
    python3 -B research/work-items/RE-009-i3923-eob-root-selector-emulation-115/verify.py --write
    python3 -B research/work-items/RE-009-i3923-eob-root-selector-emulation-115/verify.py --rust-mutants
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile


def require(cond: bool, msg: str) -> None:
    if not isinstance(cond, bool):
        raise TypeError(f"require() expects bool, got {type(cond).__name__}: {msg}")
    if not isinstance(msg, str) or not msg:
        raise TypeError("require() expects non-empty str message")
    if not cond:
        raise AssertionError(msg)

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402

VECTORS_PATH = HERE / "vectors.jsonl"
ENGINE_RS = ROOT / "src" / "node115-abci" / "src" / "engine.rs"
ABCI_MANIFEST = ROOT / "src" / "node115-abci" / "Cargo.toml"

VA_SELECTOR_1 = 0x5A07EC0
VA_SELECTOR_2 = 0x5A08720
VA_RAW_HIST = 0x5A03FA0
VA_LINKED_HIST = 0x5A046F0
VA_RAYON_LINKED = 0x452AAB0
VA_LINKED_DIGEST = 0x457CF60
VA_CALENDAR_HOUR = 0x1567AD0
VA_CLEANUP_GATE = 0x1563FC0
VA_VISOR_WRITE = 0x5942B40

EXPECTED_FDES = (
    ("selector_slow_1", 0x5A07EC0, 0x5A0871C),
    ("selector_slow_2", 0x5A08720, 0x5A08F7C),
    ("raw_history_insert", 0x5A03FA0, 0x5A046EC),
    ("linked_history_insert", 0x5A046F0, 0x5A04E3C),
    ("linked_digest_rayon", 0x452AAB0, 0x452AEB9),
    ("linked_digest_body", 0x457CF60, 0x457D46F),
    ("calendar_hour", 0x1567AD0, 0x1567B94),
    ("periodic_cleanup_gate", 0x1563FC0, 0x1564116),
    ("compute_raw_1", 0x548DAD0, 0x548DCD3),
    ("compute_raw_2", 0x548D8C0, 0x548DAC3),
    ("save_checkpoint_1", 0x5485A60, 0x5485F7F),
    ("save_checkpoint_2", 0x5485F80, 0x548649F),
    ("visor_abci_state_write", 0x5942B40, 0x5942BFA),
    ("spawn_maint_1", 0x56141F0, 0x5614956),
    ("spawn_maint_2", 0x56150D0, 0x5615836),
)

U64_MAX = (1 << 64) - 1
LARGEST_10K = U64_MAX - (U64_MAX % 10_000)  # 18446744073709550000
MAP_BTREE_TAG = 1 << 63
NONE_NICHE = 1 << 63
ARC_OVERFLOW_SENTINEL = 1 << 63
EXEMPT_AWS_MASK = 0x0000_0002_0008_00A1  # {0, 5, 7, 19, 33}

STUB_DIRECT_FNS = frozenset(
    {
        0x548DAD0,
        0x548D8C0,
        0x5485A60,
        0x5485F80,
        0x452AAB0,
        0x5942B40,
        0x56141F0,
        0x56150D0,
        0x1561530,
        0x5C842E0,
        0x5C84210,
        0x150D950,
    }
)


def digest_for(seed: int) -> bytes:
    return bytes(((seed * 37 + i * 19 + 11) & 0xFF) for i in range(32))


def payload_for(kind: str) -> bytes:
    if kind == "empty":
        return b""
    if kind == "one":
        return b"\x42"
    if kind == "state12":
        return b"\x81\xa6height\xcd\x27\x10"
    if kind == "len63":
        return bytes((i * 7 + 3) & 0xFF for i in range(63))
    if kind == "len64":
        return bytes((i * 11 + 5) & 0xFF for i in range(64))
    if kind == "len65":
        return bytes((i * 13 + 1) & 0xFF for i in range(65))
    if kind == "len128":
        return bytes((i * 17 + 9) & 0xFF for i in range(128))
    if kind == "len1025":
        return bytes((i * 29 + 7) & 0xFF for i in range(1025))
    raise ValueError(f"unknown payload kind: {kind}")


def write_l1map_flat(m: X.Machine, alloc_fn, entries: list[tuple[int, bytes]], wrap: int = 0) -> tuple[int, int, int, int]:
    """Write a sorted L1Map<u64, [u8; 32]> in flat ring-buffer form (0x28-byte rows)."""
    n = len(entries)
    if n == 0:
        return (0, 8, 0, 0)
    cap = n
    buf = alloc_fn(cap * 0x28)
    head = wrap % cap if wrap else 0
    for idx, (k, d) in enumerate(sorted(entries, key=lambda kv: kv[0])):
        row_va = buf + ((head + idx) % cap) * 0x28
        m.memory.write(row_va, 8, k)
        m.memory.put_bytes(row_va + 8, d)
    return (cap, buf, head, n)


def write_l1map_btree(m: X.Machine, alloc_fn, entries: list[tuple[int, bytes]]) -> tuple[int, int, int, int]:
    """Write a sorted L1Map<u64, [u8; 32]> in 2-level BTreeMap form.

    Node layout verified from 0x514dc20 and 0x514dd60:
      +0x000: vals [[u8; 32]; 11] (0x160 B)
      +0x160: parent *mut Node (8 B)
      +0x168: keys [u64; 11] (0x58 B)
      +0x1c0: parent_idx u16
      +0x1c2: len u16
      +0x1c8: edges [*mut Node; 12] (internal nodes only, total 0x228 B; leaf 0x1c8 B)
    """
    items = sorted(entries, key=lambda kv: kv[0])
    n = len(items)
    if n == 0:
        return (MAP_BTREE_TAG, 0, 0, 0)

    def make_node(chunk: list[tuple[int, bytes]], internal: bool) -> int:
        node = alloc_fn(0x228 if internal else 0x1C8)
        m.memory.put_bytes(node, bytes(0x228 if internal else 0x1C8))
        m.memory.write(node + 0x1C2, 2, len(chunk))
        for i, (k, d) in enumerate(chunk):
            m.memory.put_bytes(node + 0x20 * i, d)
            m.memory.write(node + 0x168 + 8 * i, 8, k)
        return node

    if n <= 11:
        root = make_node(items, False)
        return (MAP_BTREE_TAG, root, 0, n)

    leaves: list[list[tuple[int, bytes]]] = []
    seps: list[tuple[int, bytes]] = []
    i = 0
    while i < n:
        rem = n - i
        if rem <= 11:
            leaves.append(items[i:])
            break
        leaves.append(items[i : i + 6])
        seps.append(items[i + 6])
        i += 7
    if len(leaves[-1]) < 5:
        tail = leaves.pop()
        sep = seps.pop()
        leaves[-1] = leaves[-1] + [sep] + tail
    root = make_node(seps, True)
    for j, chunk in enumerate(leaves):
        leaf = make_node(chunk, False)
        m.memory.write(leaf + 0x160, 8, root)
        m.memory.write(leaf + 0x1C0, 2, j)
        m.memory.write(root + 0x1C8 + 8 * j, 8, leaf)
    return (MAP_BTREE_TAG, root, 1, n)


def read_l1map(m: X.Machine, map_va: int) -> list[tuple[int, bytes]]:
    """Read an L1Map<u64, [u8; 32]> in either flat or B-tree form."""
    cap, ptr, head, length = struct.unpack("<QQQQ", m.memory.bytes_at(map_va, 32))
    rows: list[tuple[int, bytes]] = []
    if cap != MAP_BTREE_TAG:
        for i in range(length):
            row_va = ptr + ((head + i) % cap) * 0x28
            rows.append((m.memory.read(row_va, 8), m.memory.bytes_at(row_va + 8, 32)))
        return rows

    def walk(node: int, level: int) -> None:
        cnt = m.memory.read(node + 0x1C2, 2)
        for i in range(cnt + 1):
            if level > 0:
                walk(m.memory.read(node + 0x1C8 + 8 * i, 8), level - 1)
            if i < cnt:
                rows.append((m.memory.read(node + 0x168 + 8 * i, 8), m.memory.bytes_at(node + 0x20 * i, 32)))

    if ptr:
        walk(ptr, head)
    if len(rows) != length:
        raise X.Halt(f"l1map btree length {length} != walked {len(rows)}")
    return rows


def build_real_slots(img: X.Image) -> dict[int, int]:
    got = img.named[".got"]
    lo, hi = got["address"], got["address"] + got["size"]
    starts = set(img.starts)
    return {sl: t for sl, t in img.relative().items() if lo <= sl < hi and t in starts}


class TracingMachine(X.Machine):
    def __init__(self, image: X.Image, patches: dict[int, int] | None = None) -> None:
        super().__init__(image, patches=patches)
        self.last_va = 0

    def step(self, row: X.Insn) -> int:
        self.last_va = row.va
        return super().step(row)


def run_case(
    img: X.Image,
    rel: dict[int, int],
    slots_real: dict[int, int],
    entry: int,
    case: dict,
    patches: dict[int, int] | None = None,
    machine: TracingMachine | None = None,
) -> dict:
    """Execute #115 0x5a07ec0 or 0x5a08720 natively on one constructed state."""
    if machine is None:
        m = TracingMachine(img, patches=patches)
    else:
        m = machine
    m.memory.reset()
    m.memory.statics.clear()
    m.memory.statics.update(slots_real)
    m.slots = {}
    m.calls = {}
    m.real = frozenset(set(img.starts) - STUB_DIRECT_FNS)
    m.step_limit = X.MUTANT_STEP_LIMIT if patches else X.STEP_LIMIT

    heap_ptr = [X.HEAP_BASE + 0x10000]
    live: dict[int, int] = {}

    def alloc_bytes(size: int) -> int:
        at = (heap_ptr[0] + 15) & ~15
        heap_ptr[0] = at + max(size, 16)
        live[at] = size
        return at

    events: list[str] = []
    captured: dict = {}
    raw_digest = digest_for(case["raw_seed"])
    ser_bytes = payload_for(case["payload_kind"])
    now = tuple(case["now"])
    last = tuple(case["last"])
    consensus_time = tuple(case["consensus_time"])
    spawn_err = case.get("spawn_err", False)

    def bind_slot(slot_va: int, fn, sid: int) -> None:
        tgt = 0xF0000000 + sid * 0x10
        m.memory.statics[slot_va] = tgt
        m.slots[tgt] = fn

    def h_alloc(mc: X.Machine) -> None:
        mc.regs[X.RAX] = alloc_bytes(mc.regs[X.RDI])

    def h_dealloc(mc: X.Machine) -> None:
        live.pop(mc.regs[X.RDI], None)

    def h_realloc(mc: X.Machine) -> None:
        old_p, new_n = mc.regs[X.RDI], mc.regs[X.RSI]
        old_n = live.pop(old_p, 0)
        new_p = alloc_bytes(new_n)
        if old_p and old_n:
            mc.memory.copy(new_p, old_p, min(old_n, new_n))
        mc.regs[X.RAX] = new_p

    def h_memcpy(mc: X.Machine) -> None:
        if mc.regs[X.RDX]:
            mc.memory.copy(mc.regs[X.RDI], mc.regs[X.RSI], mc.regs[X.RDX])
        mc.regs[X.RAX] = mc.regs[X.RDI]

    def h_memset(mc: X.Machine) -> None:
        if mc.regs[X.RDX]:
            mc.memory.put_bytes(mc.regs[X.RDI], bytes([mc.regs[X.RSI] & 0xFF]) * mc.regs[X.RDX])
        mc.regs[X.RAX] = mc.regs[X.RDI]

    def h_memcmp(mc: X.Machine) -> None:
        a = mc.memory.bytes_at(mc.regs[X.RDI], mc.regs[X.RDX])
        b = mc.memory.bytes_at(mc.regs[X.RSI], mc.regs[X.RDX])
        mc.regs[X.RAX] = 0 if a == b else (1 if a > b else U64_MAX)

    def h_platform(mc: X.Machine) -> None:
        mc.regs[X.RAX] = 0  # Platform::Portable -> native #115 BLAKE3

    def h_now(mc: X.Machine) -> None:
        mc.memory.put_bytes(mc.regs[X.RDI], struct.pack("<III", *now))

    def h_to_date(mc: X.Machine) -> None:
        d = struct.unpack("<I", mc.memory.bytes_at(mc.regs[X.RSI], 4))[0]
        mc.memory.put_bytes(mc.regs[X.RDI], struct.pack("<I", d))

    def h_prev_day(mc: X.Machine) -> None:
        d = mc.regs[X.RDI] & 0xFFFFFFFF
        delta = mc.regs[X.RSI] & 0xFFFFFFFF
        mc.regs[X.RAX] = (d - 1) & 0xFFFFFFFF if delta == 0xFFFFFFFF else d

    def h_format(mc: X.Machine) -> None:
        s = b"/home/data/periodic_abci_states/yesterday"
        p = alloc_bytes(len(s))
        mc.memory.put_bytes(p, s)
        mc.memory.put_bytes(mc.regs[X.RDI], struct.pack("<QQQ", len(s), p, len(s)))

    def h_is_dir(mc: X.Machine) -> None:
        events.append("is_dir")
        mc.regs[X.RAX] = 1

    def h_once(_mc: X.Machine) -> None:
        pass

    def h_log(_mc: X.Machine) -> None:
        pass

    def h_detach(mc: X.Machine) -> None:
        events.append("pthread_detach")
        mc.regs[X.RAX] = 0

    def h_drop_arc(_mc: X.Machine) -> None:
        events.append("drop_arc")

    def h_panic(mc: TracingMachine) -> None:
        ptr, ln, loc = mc.regs[X.RDI], mc.regs[X.RSI], mc.regs[X.RDX]
        msg = mc.memory.bytes_at(ptr, ln).decode("utf-8", "replace")
        loc_info = img.location(loc, rel) if loc in rel else (hex(loc), 0, 0)
        captured["panic"] = {
            "msg": msg,
            "loc": f"{loc_info[0]}:{loc_info[1]}:{loc_info[2]}",
            "loc_va": hex(loc),
            "site": hex(mc.last_va),
        }
        raise X.Panicked(msg)

    def h_unwrap_failed(mc: TracingMachine) -> None:
        ptr, ln, r8 = mc.regs[X.RDI], mc.regs[X.RSI], mc.regs[X.R8]
        msg = mc.memory.bytes_at(ptr, ln).decode("utf-8", "replace")
        loc_info = img.location(r8, rel) if r8 in rel else (hex(r8), 0, 0)
        captured["panic"] = {
            "msg": msg,
            "loc": f"{loc_info[0]}:{loc_info[1]}:{loc_info[2]}",
            "loc_va": hex(r8),
            "site": hex(mc.last_va),
        }
        raise X.Panicked(msg)

    def h_fail(_mc: X.Machine) -> None:
        raise X.Halt("unexpected panic/alloc-error slot reached")

    bind_slot(0x64DF480, h_alloc, 1)
    bind_slot(0x64DF4A0, h_dealloc, 2)
    bind_slot(0x64DF588, h_realloc, 3)
    bind_slot(0x64DF508, h_memcpy, 4)
    bind_slot(0x64DF568, h_memcpy, 5)
    bind_slot(0x64DF750, h_memset, 6)
    bind_slot(0x64DFB50, h_memcmp, 7)
    bind_slot(0x64DF488, h_platform, 8)
    bind_slot(0x64E0990, h_now, 9)
    bind_slot(0x64E0AB8, h_to_date, 10)
    bind_slot(0x64E0AA0, h_prev_day, 11)
    bind_slot(0x64DF6E8, h_format, 12)
    bind_slot(0x64E0928, h_is_dir, 13)
    bind_slot(0x64DF9F0, h_once, 14)
    bind_slot(0x64E0AE8, h_log, 15)
    bind_slot(0x64DFE50, h_detach, 16)
    bind_slot(0x64DFE58, h_drop_arc, 17)
    bind_slot(0x64DFE60, h_drop_arc, 18)
    bind_slot(0x64E6EC8, h_drop_arc, 19)
    bind_slot(0x64DF730, h_panic, 20)
    bind_slot(0x64DF770, h_panic, 21)
    bind_slot(0x64DF6A0, h_unwrap_failed, 22)
    bind_slot(0x64DF490, h_fail, 23)
    bind_slot(0x64DF498, h_fail, 24)
    bind_slot(0x64DF4C0, h_fail, 25)
    bind_slot(0x64DF6B8, h_fail, 26)
    bind_slot(0x64DF830, h_fail, 27)

    # Note: 0x64E0F58 (0x1567ad0 calendar_hour), 0x64E1220 (0x1563fc0 cleanup gate),
    # 0x64DF510 (0x160b3a0 BLAKE3 update), 0x64DF518 (0x160bcd0 BLAKE3 finalize),
    # and all RawVec grow_one / finish_grow slots remain in slots_real -> executed natively!

    def h_compute_raw(mc: X.Machine) -> None:
        events.append("compute_raw")
        mc.memory.put_bytes(mc.regs[X.RDI], raw_digest)

    def h_save_ckpt(mc: X.Machine) -> None:
        kind = mc.memory.bytes_at(mc.regs[X.RDX], mc.regs[X.RCX]).decode("ascii")
        events.append(f"save_ckpt:{kind}")
        captured["ckpt_kind"] = kind
        sp = alloc_bytes(max(len(ser_bytes), 1))
        if ser_bytes:
            mc.memory.put_bytes(sp, ser_bytes)
        aux = b"ckpt_meta"
        ap = alloc_bytes(len(aux))
        mc.memory.put_bytes(ap, aux)
        mc.memory.put_bytes(
            mc.regs[X.RDI],
            struct.pack("<QQQQQQQ", len(ser_bytes), sp, len(ser_bytes), len(aux), ap, len(aux), 0x4242),
        )

    def h_rayon_linked(mc: X.Machine) -> None:
        events.append("linked_blake3")
        sub_rdi, sub_rsi = mc.regs[X.RDI], mc.regs[X.RSI]
        saved_regs = list(mc.regs)
        saved_xmm = list(mc.xmm)
        saved_flags = (mc.cf, mc.zf, mc.sf, mc.of, mc.pf, set(mc.unsupported_flags))
        saved_limit = mc.step_limit
        mc.run(VA_LINKED_DIGEST, {X.RDI: sub_rdi, X.RSI: sub_rsi})
        mc.regs = saved_regs
        mc.xmm = saved_xmm
        mc.cf, mc.zf, mc.sf, mc.of, mc.pf, mc.unsupported_flags = saved_flags
        mc.step_limit = saved_limit

    def h_visor_write(mc: X.Machine) -> None:
        name_slot = mc.regs[X.RDI]
        name_ptr = rel[name_slot]
        name_len = struct.unpack("<Q", img.blob[img.offset(name_slot) + 8 : img.offset(name_slot) + 16])[0]
        name = img.blob[img.offset(name_ptr) : img.offset(name_ptr) + name_len].decode("ascii")
        snap = mc.memory.bytes_at(mc.regs[X.RSI], 0x40)
        loc_info = img.location(mc.regs[X.RDX], rel)
        f_tag, f_val, hf_ver, init_h, h_val, c_d, c_s, c_n, w_d, w_s, w_n = struct.unpack(
            "<I4xQQQQIIIIII", snap
        )
        captured["visor"] = {
            "name": name,
            "loc": f"{loc_info[0]}:{loc_info[1]}:{loc_info[2]}",
            "freeze_tag": f_tag,
            "freeze_height": f_val,
            "hardfork_version": hf_ver,
            "initial_height": init_h,
            "height": h_val,
            "consensus_time": [c_d, c_s, c_n],
            "wall_clock_time": [w_d, w_s, w_n],
        }
        events.append("visor_write")

    def h_spawn(mc: X.Machine) -> None:
        arc_ptr = mc.memory.read(mc.regs[X.RSP] + 8, 8)
        flag = mc.memory.read(mc.regs[X.RSP] + 16, 1)
        captured["spawn_arc_matches"] = arc_ptr == arc_va
        captured["spawn_daily_flag"] = flag
        events.append(f"spawn_maint:{flag}")
        if spawn_err:
            mc.memory.put_bytes(mc.regs[X.RDI], struct.pack("<QQQ", 0, 0xE001, 0))
        else:
            a1 = alloc_bytes(8)
            a2 = alloc_bytes(8)
            mc.memory.write(a1, 8, 2)
            mc.memory.write(a2, 8, 2)
            mc.memory.put_bytes(mc.regs[X.RDI], struct.pack("<QQQ", a1, a2, 0xCAFE))

    def h_remove_dir(mc: X.Machine) -> None:
        events.append("remove_dir")
        mc.regs[X.RAX] = 0

    def h_instant_now(mc: X.Machine) -> None:
        mc.regs[X.RAX] = 100
        mc.regs[X.RDX] = 0
        mc.keep_rdx = True

    def h_dur_none(mc: X.Machine) -> None:
        mc.memory.put_bytes(mc.regs[X.RDI], struct.pack("<QQQ", 1, 0, 0))

    def h_fmt_hour_err(mc: X.Machine) -> None:
        # 0x150d950 formats "hour out of range: {hour}"; capture the u8 hour at [[rsi]]
        hour_ptr = mc.memory.read(mc.regs[X.RSI], 8)
        captured["bad_hour"] = mc.memory.read(hour_ptr, 1)
        mc.regs[X.RAX] = 0xBAD0

    m.calls[0x548DAD0] = h_compute_raw
    m.calls[0x548D8C0] = h_compute_raw
    m.calls[0x5485A60] = h_save_ckpt
    m.calls[0x5485F80] = h_save_ckpt
    m.calls[0x452AAB0] = h_rayon_linked
    m.calls[0x5942B40] = h_visor_write
    m.calls[0x56141F0] = h_spawn
    m.calls[0x56150D0] = h_spawn
    m.calls[0x1561530] = h_remove_dir
    m.calls[0x5C842E0] = h_instant_now
    m.calls[0x5C84210] = h_dur_none
    m.calls[0x150D950] = h_fmt_hour_err

    # STATIC_CONFIG + LazyLock 0x64f01d8
    sc_va = alloc_bytes(0x80)
    sc = bytearray(0x80)
    sc[0x48] = case["aws_name"]
    struct.pack_into("<I", sc, 0x50, 0)
    m.memory.put_bytes(sc_va, bytes(sc))
    m.memory.statics[0x64E0918] = sc_va
    m.memory.statics[0x64F01D8] = 0

    # ArcInner for evm_db
    arc_va = alloc_bytes(0x40)
    init_arc = case.get("init_arc", 5)
    m.memory.write(arc_va, 8, init_arc)

    # State buffer (sized for both 0x5a07ec0 and 0x5a08720 +0xb70 layout)
    shift = 0 if entry == VA_SELECTOR_1 else 0xB70
    state_va = alloc_bytes(0x4600)
    sbuf = bytearray(0x4600)
    struct.pack_into("<Q", sbuf, 0x10, case["initial_height"])
    struct.pack_into("<Q", sbuf, 0x18, case["hardfork_version"])
    struct.pack_into("<Q", sbuf, 0x28, case["height"])
    struct.pack_into("<III", sbuf, 0x60, *consensus_time)
    sbuf[0xB9A + shift] = case["chain_tag"]
    struct.pack_into("<I", sbuf, 0x10E8 + shift, case["freeze_tag"])
    struct.pack_into("<Q", sbuf, 0x10F0 + shift, case["freeze_height"])
    struct.pack_into("<Q", sbuf, 0x2C20 + shift, arc_va)
    struct.pack_into("<Q", sbuf, 0x39C8 + shift, case["cadence"])
    m.memory.put_bytes(state_va, bytes(sbuf))

    # Context buffer
    ctx_va = alloc_bytes(0x500)
    cbuf = bytearray(0x500)
    struct.pack_into("<I", cbuf, 0x0, case["mode"])
    struct.pack_into("<Q", cbuf, 0x450, state_va)
    struct.pack_into("<III", cbuf, 0x460, *last)
    cbuf[0x46D] = case["daily_flag"]

    init_raw = [(k, digest_for(k & 0xFF)) for k in case.get("init_raw_keys", [])]
    init_lnk = [(k, digest_for((k + 77) & 0xFF)) for k in case.get("init_linked_keys", [])]
    form = case.get("map_form", "flat")
    if form == "btree":
        raw_words = write_l1map_btree(m, alloc_bytes, init_raw)
        lnk_words = write_l1map_btree(m, alloc_bytes, init_lnk)
    else:
        raw_words = write_l1map_flat(m, alloc_bytes, init_raw, wrap=case.get("map_wrap", 0))
        lnk_words = write_l1map_flat(m, alloc_bytes, init_lnk, wrap=case.get("map_wrap", 0))
    struct.pack_into("<QQQQ", cbuf, 0x3E0, *lnk_words)
    struct.pack_into("<QQQQ", cbuf, 0x400, *raw_words)
    m.memory.put_bytes(ctx_va, bytes(cbuf))

    ret_va = alloc_bytes(0x80)
    m.memory.put_bytes(ret_va, bytes(0x80))

    outcome = "ok"
    halt_reason = None
    try:
        m.run(entry, {X.RDI: ret_va, X.RSI: ctx_va})
    except X.Panicked:
        outcome = "panic"
    except X.Halt as exc:
        outcome = "trap"
        halt_reason = str(exc)

    raw_after = read_l1map(m, ctx_va + 0x400)
    lnk_after = read_l1map(m, ctx_va + 0x3E0)
    new_last = list(struct.unpack("<III", m.memory.bytes_at(ctx_va + 0x460, 12)))
    arc_after = m.memory.read(arc_va, 8)

    result: dict = {
        "outcome": outcome,
        "events": events,
        "raw_history_len": len(raw_after),
        "raw_history_keys": [k for k, _ in raw_after],
        "raw_history_has_current": any(k == case["height"] and d == raw_digest for k, d in raw_after),
        "linked_history_len": len(lnk_after),
        "linked_history_keys": [k for k, _ in lnk_after],
        "last_after": new_last,
        "arc_delta": (arc_after - init_arc) & U64_MAX if outcome == "ok" else None,
    }

    if outcome == "ok":
        out = m.memory.bytes_at(ret_va, 0x80)
        tag = struct.unpack_from("<Q", out, 0)[0]
        if tag == NONE_NICHE:
            result["sret_tag"] = "none"
            result["checkpoint"] = None
        else:
            out_h = struct.unpack_from("<Q", out, 0x38)[0]
            out_linked = out[0x40:0x60].hex()
            out_raw = out[0x60:0x80].hex()
            ser_ptr = struct.unpack_from("<Q", out, 0x08)[0]
            ser_len = struct.unpack_from("<Q", out, 0x10)[0]
            out_ser = m.memory.bytes_at(ser_ptr, ser_len) if ser_len else b""
            result["sret_tag"] = "some"
            result["checkpoint"] = {
                "kind": captured["ckpt_kind"],
                "height": out_h,
                "serialized_sha256": hashlib.sha256(out_ser).hexdigest(),
                "serialized_len": ser_len,
                "raw_digest": out_raw,
                "linked_digest": out_linked,
            }
            result["linked_history_has_current"] = any(
                k == case["height"] and d.hex() == out_linked for k, d in lnk_after
            )
            result["visor"] = captured.get("visor")
        if "spawn_daily_flag" in captured:
            result["spawn_daily_flag"] = captured["spawn_daily_flag"]
            result["spawn_arc_matches"] = captured["spawn_arc_matches"]
    elif outcome == "panic":
        pinfo = dict(captured.get("panic", {}))
        # Normalize site between 0x5a07ec0 and 0x5a08720 by keeping offset inside FDE when inside selector
        site_va = int(pinfo["site"], 16)
        s_lo, s_hi = img.exact_fde(entry)
        if s_lo <= site_va < s_hi:
            pinfo["site_rel"] = f"selector+{hex(site_va - s_lo)}"
        else:
            pinfo["site_rel"] = pinfo["site"]
        pinfo.pop("site", None)
        if "bad_hour" in captured:
            pinfo["bad_hour"] = captured["bad_hour"]
        result["panic"] = pinfo
    else:
        # Normalize trap address relative to selector FDE for twin comparison
        s_lo, s_hi = img.exact_fde(entry)
        norm_reason = halt_reason or ""
        if " at 0x" in norm_reason:
            prefix, addr_s = norm_reason.rsplit(" at ", 1)
            va = int(addr_s, 16)
            if s_lo <= va < s_hi:
                norm_reason = f"{prefix} at selector+{hex(va - s_lo)}"
        result["trap"] = norm_reason

    return result


def build_cases() -> list[dict]:
    cases: list[dict] = []

    def add(
        cid: str,
        *,
        mode: int = 0,
        height: int = 10_000,
        freeze_tag: int = 0,
        freeze_height: int = 0,
        cadence: int = 7,
        now: tuple[int, int, int] = (20260102, 3600, 10),
        last: tuple[int, int, int] = (20260102, 3600, 10),
        daily_flag: int = 0,
        chain_tag: int = 3,
        aws_name: int = 21,
        raw_seed: int = 1,
        payload_kind: str = "state12",
        initial_height: int = 777,
        hardfork_version: int = 115,
        consensus_time: tuple[int, int, int] = (20260101, 1000, 500),
        init_raw_keys: list[int] | None = None,
        init_linked_keys: list[int] | None = None,
        map_form: str = "flat",
        map_wrap: int = 0,
        spawn_err: bool = False,
        init_arc: int = 5,
    ) -> None:
        cases.append(
            {
                "id": cid,
                "mode": mode,
                "height": height,
                "freeze_tag": freeze_tag,
                "freeze_height": freeze_height,
                "cadence": cadence,
                "now": list(now),
                "last": list(last),
                "daily_flag": daily_flag,
                "chain_tag": chain_tag,
                "aws_name": aws_name,
                "raw_seed": raw_seed,
                "payload_kind": payload_kind,
                "initial_height": initial_height,
                "hardfork_version": hardfork_version,
                "consensus_time": list(consensus_time),
                "init_raw_keys": init_raw_keys or [],
                "init_linked_keys": init_linked_keys or [],
                "map_form": map_form,
                "map_wrap": map_wrap,
                "spawn_err": spawn_err,
                "init_arc": init_arc,
            }
        )

    # Group A: Fixed 10,000 cadence & u64 boundaries
    for cid, h, cad in (
        ("a_fixed_0", 0, 7),
        ("a_fixed_0_cad0_bypass", 0, 0),
        ("a_fixed_1_skip", 1, 7),
        ("a_fixed_9999_skip", 9_999, 7),
        ("a_fixed_10000_hit", 10_000, 7),
        ("a_fixed_10000_cad0_bypass", 10_000, 0),
        ("a_fixed_10001_skip", 10_001, 7),
        ("a_fixed_20000_hit", 20_000, 7),
        ("a_fixed_u32max_skip", (1 << 32) - 1, 7),
        ("a_fixed_u32hi_skip", 1 << 32, 7),
        ("a_fixed_5e9_hit", 10_000 * 500_000, 7),
        ("a_fixed_5e9p1_skip", 10_000 * 500_000 + 1, 7),
        ("a_fixed_largest10k_m1_skip", LARGEST_10K - 1, 7),
        ("a_fixed_largest10k_hit", LARGEST_10K, 0),
        ("a_fixed_largest10k_p1_skip", LARGEST_10K + 1, 7),
        ("a_fixed_u64max_skip", U64_MAX, 7),
    ):
        add(cid, height=h, cadence=cad, raw_seed=len(cases) + 1)

    # Group B: Freeze tag, precedence, and ordered invariant panics
    add("b_freeze_non10k_past_mode0", mode=0, height=1235, freeze_tag=1, freeze_height=1234, cadence=7)
    add("b_freeze_non10k_past_mode1", mode=1, height=1235, freeze_tag=1, freeze_height=1234, cadence=7)
    add("b_freeze_non10k_past_mode2_panics_first", mode=2, height=1235, freeze_tag=1, freeze_height=1234, cadence=0)
    add("b_freeze_10k_past_mode0_panics_second", mode=0, height=10_000, freeze_tag=1, freeze_height=9_999, cadence=0)
    add("b_freeze_10k_past_mode1_panics_second", mode=1, height=10_000, freeze_tag=1, freeze_height=9_999, cadence=0)
    add("b_freeze_10k_past_mode2_bypasses_second", mode=2, height=10_000, freeze_tag=1, freeze_height=9_999, cadence=0)
    add("b_freeze_exact_non10k_cad7", mode=0, height=1234, freeze_tag=1, freeze_height=1234, cadence=7)
    add("b_freeze_exact_non10k_cad0_bypass", mode=0, height=1234, freeze_tag=1, freeze_height=1234, cadence=0)
    add("b_freeze_exact_10k_wins_over_periodic", mode=0, height=10_000, freeze_tag=1, freeze_height=10_000, cadence=0)
    add("b_freeze_exact_0_wins_over_periodic", mode=0, height=0, freeze_tag=1, freeze_height=0, cadence=0)
    add("b_freeze_exact_largest10k_wins", mode=0, height=LARGEST_10K, freeze_tag=1, freeze_height=LARGEST_10K, cadence=0)
    add("b_freeze_exact_u64max", mode=0, height=U64_MAX, freeze_tag=1, freeze_height=U64_MAX, cadence=0)
    add("b_freeze_past_u64max_m1", mode=0, height=U64_MAX, freeze_tag=1, freeze_height=U64_MAX - 1, cadence=7)
    add("b_freeze_future_non10k_skip", mode=0, height=1233, freeze_tag=1, freeze_height=1234, cadence=7)
    add("b_freeze_future_non10k_rawonly", mode=0, height=1232, freeze_tag=1, freeze_height=1234, cadence=7)
    add("b_freeze_future_non10k_cad0_trap", mode=0, height=1233, freeze_tag=1, freeze_height=1234, cadence=0)
    add("b_freeze_future_10k_periodic", mode=0, height=10_000, freeze_tag=1, freeze_height=20_000, cadence=7)
    for tag in (0, 2, 3, 0xFFFFFFFF):
        add(f"b_freeze_inactive_tag_{tag}_non10k", mode=0, height=500, freeze_tag=tag, freeze_height=1, cadence=100)
        add(f"b_freeze_inactive_tag_{tag}_10k", mode=0, height=10_000, freeze_tag=tag, freeze_height=1, cadence=100)

    # Group C: Context mode values (only mode == 2 skips everything including EVM maintenance)
    for mode in (0, 1, 2, 3, 0xFFFFFFFF):
        add(f"c_mode_{mode}_on_10k", mode=mode, height=10_000, cadence=100, now=(20260103, 14400, 1), last=(20260102, 3600, 1), daily_flag=1)
        add(f"c_mode_{mode}_on_freeze_eq", mode=mode, height=555, freeze_tag=1, freeze_height=555, cadence=100, now=(20260103, 14400, 1), last=(20260102, 3600, 1))
        add(f"c_mode_{mode}_on_rawonly", mode=mode, height=500, cadence=100, now=(20260103, 14400, 1), last=(20260102, 3600, 1))
        add(f"c_mode_{mode}_on_skip", mode=mode, height=501, cadence=100, now=(20260103, 14400, 1), last=(20260102, 3600, 1))
    add("c_mode2_bypasses_cad0_and_bad_clock", mode=2, height=123, cadence=0, now=(20260102, 999999, 0), last=(20260102, 999999, 0))
    add("c_mode2_freeze_future_bypasses_all", mode=2, height=123, freeze_tag=1, freeze_height=500, cadence=0, now=(20260103, 999999, 0), last=(20260102, 0, 0))

    # Group D: Periodic cadence 32-bit fast div, 64-bit slow div, zero-divisor traps
    for cid, h, cad in (
        ("d_div32_cad1_hit", 42, 1),
        ("d_div32_cad100_hit", 700, 100),
        ("d_div32_cad100_miss", 701, 100),
        ("d_div32_u32max_hit", (1 << 32) - 1, (1 << 32) - 1),
        ("d_div32_u32max_miss", (1 << 32) - 2, (1 << 32) - 1),
        ("d_div32_cad0_trap_h1", 1, 0),
        ("d_div32_cad0_trap_h9999", 9_999, 0),
        ("d_div64_pow32_hit", 1 << 32, 1 << 32),
        ("d_div64_pow32p1_miss", (1 << 32) + 1, 1 << 32),
        ("d_div64_small_h_big_cad_miss", 42, 1 << 32),
        ("d_div64_big_h_small_cad_hit", 8_589_934_500, 100),
        ("d_div64_big_h_small_cad_miss", 8_589_934_501, 100),
        ("d_div64_u64max_self_hit", U64_MAX, U64_MAX),
        ("d_div64_u64max_m1_miss", U64_MAX, U64_MAX - 1),
        ("d_div64_u64max_cad1_hit", U64_MAX, 1),
        ("d_div64_cad0_trap_pow32p1", (1 << 32) + 1, 0),
        ("d_div64_cad0_trap_u64max", U64_MAX, 0),
    ):
        add(cid, height=h, cadence=cad, raw_seed=len(cases) + 1)

    # Group E: Native 50-entry retention in local_raw_history (0x5a03fa0) & linked_history (0x5a046f0)
    keys49 = list(range(100, 149))
    keys50 = list(range(100, 150))
    add("e_ret_rawonly_49_to_50_flat", height=150, cadence=50, init_raw_keys=keys49, init_linked_keys=keys49, map_form="flat")
    add("e_ret_rawonly_50_evict_flat", height=150, cadence=50, init_raw_keys=keys50, init_linked_keys=keys50, map_form="flat", map_wrap=13)
    add("e_ret_rawonly_50_evict_btree", height=150, cadence=50, init_raw_keys=keys50, init_linked_keys=keys50, map_form="btree")
    add("e_ret_rawonly_50_dup_no_evict_flat", height=125, cadence=25, init_raw_keys=keys50, init_linked_keys=keys50, map_form="flat", map_wrap=7)
    add("e_ret_rawonly_50_dup_no_evict_btree", height=125, cadence=25, init_raw_keys=keys50, init_linked_keys=keys50, map_form="btree")
    add("e_ret_rawonly_50_old_evicts_self_flat", height=50, cadence=50, init_raw_keys=keys50, init_linked_keys=keys50, map_form="flat")
    add("e_ret_rawonly_50_old_evicts_self_btree", height=50, cadence=50, init_raw_keys=keys50, init_linked_keys=keys50, map_form="btree")
    add("e_ret_ckpt_49_to_50_flat", height=10_000, cadence=7, init_raw_keys=keys49, init_linked_keys=keys49, map_form="flat")
    add("e_ret_ckpt_50_evict_flat", height=10_000, cadence=7, init_raw_keys=keys50, init_linked_keys=keys50, map_form="flat", map_wrap=19)
    add("e_ret_ckpt_50_evict_btree", height=10_000, cadence=7, init_raw_keys=keys50, init_linked_keys=keys50, map_form="btree")
    add("e_ret_ckpt_50_dup_no_evict_btree", height=10_000, cadence=7, init_raw_keys=list(range(9_970, 10_020)), init_linked_keys=list(range(9_970, 10_020)), map_form="btree")
    add("e_ret_ckpt_50_old_evicts_self_btree", height=10_000, cadence=7, init_raw_keys=list(range(20_000, 20_050)), init_linked_keys=list(range(20_000, 20_050)), map_form="btree")
    add("e_ret_skip_preserves_50_btree", height=151, cadence=50, init_raw_keys=keys50, init_linked_keys=keys50, map_form="btree")

    # Group F: Real #115 BLAKE3 linked digest payload sizes & visor_abci_state snapshot fields
    for pkind in ("empty", "one", "state12", "len63", "len64", "len65", "len128", "len1025"):
        add(
            f"f_linked_blake3_{pkind}",
            height=10_000,
            cadence=7,
            payload_kind=pkind,
            raw_seed=len(cases) + 11,
            initial_height=100 + len(cases),
            hardfork_version=200 + len(cases),
            consensus_time=(20260505, 43210, 987654),
            now=(20260506, 1800, 123456),
            last=(20260506, 1800, 123456),
        )
    add(
        "f_visor_with_freeze_eq",
        height=7_777,
        freeze_tag=1,
        freeze_height=7_777,
        cadence=100,
        initial_height=0x1122334455667788,
        hardfork_version=0x99AABBCCDDEEFF00,
        consensus_time=(20261220, 86399, 999999999),
        now=(20261220, 1200, 42),
        last=(20261220, 1200, 42),
    )

    # Group G: Post-checkpoint hour>=2 daily cleanup gate (0x5a080be..0x5a081e0 + 0x1567ad0 + 0x1563fc0)
    for cid, secs in (
        ("g_clean_sec0_h0_skip", 0),
        ("g_clean_sec3599_h0_skip", 3599),
        ("g_clean_sec3600_h1_skip", 3600),
        ("g_clean_sec7199_h1_skip", 7199),
        ("g_clean_sec7200_h2_run", 7200),
        ("g_clean_sec86399_h23_run", 86399),
        ("g_clean_sec86400_h24_leap_run", 86400),
        ("g_clean_sec89999_h24_leap_run", 89999),
        ("g_clean_sec90000_h25_panic", 90000),
        ("g_clean_sec921599_h255_panic", 921599),
        ("g_clean_sec921600_u8ovf_panic", 921600),
        ("g_clean_secu32max_u8ovf_panic", 0xFFFFFFFF),
    ):
        add(cid, height=10_000, chain_tag=2, aws_name=21, now=(20260102, secs, 5), last=(20260102, 7200, 5))
    # ChainName tags at hour>=2
    for ctag in (0, 1, 2, 3, 4, 255):
        add(f"g_clean_chain_{ctag}", height=10_000, chain_tag=ctag, aws_name=21, now=(20260102, 7200, 0), last=(20260102, 7200, 0))
    # AWS exempt tags {0, 5, 7, 19, 33} and boundary neighbors
    for aws in (0, 1, 4, 5, 6, 7, 8, 18, 19, 20, 32, 33, 34, 64, 255):
        add(f"g_clean_aws_{aws}", height=10_000, chain_tag=2, aws_name=aws, now=(20260102, 7200, 0), last=(20260102, 7200, 0))
    # RawOnly and Skip never run cleanup even at hour>=2, Testnet, non-exempt AWS
    add("g_clean_rawonly_never_runs", height=100, cadence=100, chain_tag=2, aws_name=21, now=(20260102, 7200, 0), last=(20260102, 7200, 0))
    add("g_clean_skip_never_runs", height=101, cadence=100, chain_tag=2, aws_name=21, now=(20260102, 7200, 0), last=(20260102, 7200, 0))

    # Group H: 3-hour / date-change EVM maintenance scheduler (0x5a08351..0x5a084f1)
    # Same date, same 3-hour bucket (0..=8) -> NO spawn, last untouched
    for bidx, (s_last, s_now) in enumerate(
        (
            (0, 7200),          # bucket 0: h0 -> h2
            (10800, 18000),     # bucket 1: h3 -> h5
            (21600, 28800),     # bucket 2: h6 -> h8
            (32400, 39600),     # bucket 3: h9 -> h11
            (43200, 50400),     # bucket 4: h12 -> h14
            (54000, 61200),     # bucket 5: h15 -> h17
            (64800, 72000),     # bucket 6: h18 -> h20
            (75600, 82800),     # bucket 7: h21 -> h23
            (86400, 89999),     # bucket 8: h24 -> h24 (leap second!)
        )
    ):
        add(f"h_maint_same_bucket_{bidx}", height=101, cadence=100, now=(20260102, s_now, 99), last=(20260102, s_last, 11), daily_flag=1)

    # Same date, cross 3-hour bucket forward & backward -> SPAWN, last updated
    for cid, s_last, s_now, dflag in (
        ("h_maint_cross_b0_to_b1", 7200, 10800, 0),
        ("h_maint_cross_b1_to_b2", 18000, 21600, 1),
        ("h_maint_cross_b2_to_b3", 28800, 32400, 0),
        ("h_maint_cross_b3_to_b4", 39600, 43200, 1),
        ("h_maint_cross_b4_to_b5", 50400, 54000, 0),
        ("h_maint_cross_b5_to_b6", 61200, 64800, 1),
        ("h_maint_cross_b6_to_b7", 72000, 75600, 0),
        ("h_maint_cross_b7_to_b8_leap", 82800, 86400, 1),
        ("h_maint_cross_backward_b1_to_b0", 10800, 7200, 1),
        ("h_maint_cross_backward_b8_to_b7", 86400, 82800, 0),
        ("h_maint_cross_backward_b7_to_b0", 75600, 0, 1),
    ):
        add(cid, height=101, cadence=100, now=(20260102, s_now, 77), last=(20260102, s_last, 11), daily_flag=dflag)

    # Different date (forward & backward) -> SPAWN without calling calendar_hour
    add("h_maint_date_forward_same_hour", height=101, cadence=100, now=(20260103, 3600, 55), last=(20260102, 3600, 11), daily_flag=1)
    add("h_maint_date_backward_same_hour", height=101, cadence=100, now=(20260101, 3600, 55), last=(20260102, 3600, 11), daily_flag=0)
    add("h_maint_date_diff_shortcircuits_bad_now_sec", height=101, cadence=100, now=(20260103, 90000, 1), last=(20260102, 3600, 1), daily_flag=1)
    add("h_maint_date_diff_shortcircuits_bad_last_sec", height=101, cadence=100, now=(20260103, 3600, 1), last=(20260102, 921600, 1), daily_flag=0)
    add("h_maint_date_diff_rawonly_shortcircuits_bad_sec", height=100, cadence=100, now=(20260103, 90000, 1), last=(20260102, 3600, 1), daily_flag=1)
    # Same date + invalid seconds on Skip / RawOnly -> calendar_hour panics!
    add("h_maint_same_date_bad_now_sec_panic", height=101, cadence=100, now=(20260102, 90000, 1), last=(20260102, 3600, 1))
    add("h_maint_same_date_bad_last_sec_panic", height=101, cadence=100, now=(20260102, 3600, 1), last=(20260102, 90000, 1))
    add("h_maint_same_date_u8ovf_now_sec_panic", height=100, cadence=100, now=(20260102, 921600, 1), last=(20260102, 3600, 1))
    # Maintenance triggered across RawOnly, Periodic, Freeze
    add("h_maint_on_rawonly_daily0", height=100, cadence=100, now=(20260102, 10800, 5), last=(20260102, 7200, 1), daily_flag=0)
    add("h_maint_on_periodic_daily1", height=10_000, cadence=7, now=(20260102, 10800, 5), last=(20260102, 7200, 1), daily_flag=1)
    add("h_maint_on_freeze_daily1", height=555, freeze_tag=1, freeze_height=555, cadence=7, now=(20260102, 10800, 5), last=(20260102, 7200, 1), daily_flag=1)
    # Spawn error & Arc strong-count overflow boundary (isize::MAX survives; isize::MAX+1 aborts ud2)
    add("h_maint_spawn_err_panic", height=101, cadence=100, now=(20260103, 3600, 5), last=(20260102, 3600, 1), spawn_err=True)
    add("h_maint_arc_isize_max_ok", height=101, cadence=100, now=(20260102, 3600, 5), last=(20260102, 3600, 5), init_arc=(1 << 63) - 1)
    add("h_maint_arc_overflow_ud2", height=101, cadence=100, now=(20260102, 3600, 5), last=(20260102, 3600, 5), init_arc=ARC_OVERFLOW_SENTINEL)

    return cases


def reference_model(case: dict) -> dict:
    """Independent Python specification of #115 0x5a07ec0 / 0x5a08720."""
    mode = case["mode"]
    height = case["height"]
    fixed = (height % 10_000) == 0
    active_freeze = case["freeze_tag"] == 1
    freeze_h = case["freeze_height"]
    cadence = case["cadence"]
    now = list(case["now"])
    last = list(case["last"])

    raw_keys = sorted(case["init_raw_keys"])
    lnk_keys = sorted(case["init_linked_keys"])

    def ret_insert(keys: list[int], k: int) -> list[int]:
        s = sorted(set(keys) | {k})
        if len(s) >= 51:
            cutoff = s[-50]
            s = [x for x in s if x >= cutoff]
        return s

    # 1. Pre-mode-2 freeze check (when !fixed)
    if not fixed and active_freeze and freeze_h < height:
        return {
            "outcome": "panic",
            "site_rel": "selector+0x6b6",
            "raw_len": len(raw_keys),
            "lnk_len": len(lnk_keys),
            "last": last,
        }

    # 2. Mode 2 bypass
    if mode == 2:
        return {
            "outcome": "ok",
            "sret_tag": "none",
            "ckpt_kind": None,
            "raw_keys": raw_keys,
            "lnk_keys": lnk_keys,
            "last": last,
            "spawn": None,
            "cleanup": None,
        }

    # 3. Post-mode-2 freeze check (when fixed)
    if active_freeze and freeze_h < height:
        return {
            "outcome": "panic",
            "site_rel": "selector+0x6cf",
            "raw_len": len(raw_keys),
            "lnk_len": len(lnk_keys),
            "last": last,
        }

    is_freeze = active_freeze and freeze_h == height
    should_ckpt = fixed or is_freeze

    # 4. Periodic cadence division when !should_ckpt
    compute_raw = should_ckpt
    if not should_ckpt:
        if cadence == 0:
            trap_off = "selector+0xf0" if ((height | cadence) >> 32) == 0 else "selector+0xdd"
            return {
                "outcome": "trap",
                "trap": f"division by zero at {trap_off}",
                "raw_len": len(raw_keys),
                "lnk_len": len(lnk_keys),
                "last": last,
            }
        compute_raw = (height % cadence) == 0

    def cal_hour(sec: int) -> tuple[int | None, str | None]:
        if sec >= 0xE1000:
            return None, "u8_overflow"
        h = sec // 3600
        if sec >= 0x15F90:
            return None, f"out_of_range:{h}"
        return h, None

    ckpt_kind = None
    cleanup = None
    if compute_raw:
        raw_keys = ret_insert(raw_keys, height)
        if should_ckpt:
            ckpt_kind = "freeze" if is_freeze else "periodic"
            h_now, h_err = cal_hour(now[1])
            if h_err is not None:
                return {
                    "outcome": "panic",
                    "cal_err": h_err,
                    "raw_keys": raw_keys,
                    "lnk_keys": lnk_keys,
                    "last": last,
                }
            require(h_now is not None, f"expected calendar_hour for {case['id']}")
            if h_now < 2:
                cleanup = "before_hour_2"
            elif case["chain_tag"] == 2 and not (case["aws_name"] <= 0x21 and ((EXEMPT_AWS_MASK >> case["aws_name"]) & 1)):
                cleanup = "remove_dir"
            else:
                cleanup = "skipped_gate"
            lnk_keys = ret_insert(lnk_keys, height)

    # 5. Arc strong-count overflow check at 0x5a0835c
    if case.get("init_arc", 5) == ARC_OVERFLOW_SENTINEL:
        return {
            "outcome": "trap",
            "trap": "unmodelled operation ud2 at selector+0x75d",
            "raw_keys": raw_keys,
            "lnk_keys": lnk_keys,
            "last": last,
        }

    # 6. 3-hour / date-change EVM maintenance scheduler
    if now[0] != last[0]:
        trigger = True
    else:
        hn, en = cal_hour(now[1])
        if en is not None:
            return {"outcome": "panic", "cal_err": en, "raw_keys": raw_keys, "lnk_keys": lnk_keys, "last": last}
        hl, el = cal_hour(last[1])
        if el is not None:
            return {"outcome": "panic", "cal_err": el, "raw_keys": raw_keys, "lnk_keys": lnk_keys, "last": last}
        require(hn is not None and hl is not None, f"expected calendar hours for {case['id']}")
        trigger = (hn // 3) != (hl // 3)

    if trigger and case.get("spawn_err", False):
        return {
            "outcome": "panic",
            "site_rel": "selector+0x757",
            "raw_keys": raw_keys,
            "lnk_keys": lnk_keys,
            "last": last,
        }

    new_last = now if trigger else last
    return {
        "outcome": "ok",
        "sret_tag": "some" if should_ckpt else "none",
        "ckpt_kind": ckpt_kind,
        "raw_keys": raw_keys,
        "lnk_keys": lnk_keys,
        "last": new_last,
        "spawn": case["daily_flag"] if trigger else None,
        "cleanup": cleanup,
    }


def check_against_model(case: dict, res: dict) -> None:
    want = reference_model(case)
    cid = case["id"]
    require(res["outcome"] == want["outcome"], f"{cid}: outcome {res['outcome']} != {want['outcome']}")
    if want["outcome"] == "ok":
        require(res["sret_tag"] == want["sret_tag"], f"{cid}: sret_tag {res['sret_tag']} != {want['sret_tag']}")
        require(res["raw_history_keys"] == want["raw_keys"], f"{cid}: raw_keys mismatch")
        require(res["linked_history_keys"] == want["lnk_keys"], f"{cid}: lnk_keys mismatch")
        require(res["last_after"] == want["last"], f"{cid}: last_after {res['last_after']} != {want['last']}")
        if want["ckpt_kind"] is not None:
            require(res["checkpoint"]["kind"] == want["ckpt_kind"], f"{cid}: ckpt_kind mismatch")
            require(res["checkpoint"]["height"] == case["height"], f"{cid}: ckpt height mismatch")
            require(res["checkpoint"]["raw_digest"] == digest_for(case["raw_seed"]).hex(), f"{cid}: raw_digest mismatch")
            require(res["visor"]["name"] == "visor_abci_state", f"{cid}: visor name mismatch")
            require(res["visor"]["loc"] == "l1/src/abci/engine.rs:316:46", f"{cid}: visor loc mismatch")
            require(res["visor"]["hardfork_version"] == case["hardfork_version"], f"{cid}: visor hardfork_version")
            require(res["visor"]["initial_height"] == case["initial_height"], f"{cid}: visor initial_height")
            require(res["visor"]["height"] == case["height"], f"{cid}: visor height")
            require(res["visor"]["freeze_tag"] == case["freeze_tag"], f"{cid}: visor freeze_tag")
            require(res["visor"]["freeze_height"] == case["freeze_height"], f"{cid}: visor freeze_height")
            require(res["visor"]["consensus_time"] == case["consensus_time"], f"{cid}: visor consensus_time")
            require(res["visor"]["wall_clock_time"] == case["now"], f"{cid}: visor wall_clock_time")
        if want["cleanup"] == "remove_dir":
            require("remove_dir" in res["events"], f"{cid}: expected remove_dir")
        else:
            require("remove_dir" not in res["events"], f"{cid}: unexpected remove_dir")
        if want["spawn"] is not None:
            require(res["spawn_daily_flag"] == want["spawn"], f"{cid}: spawn_daily_flag mismatch")
            require(res["spawn_arc_matches"] is True, f"{cid}: spawn_arc_matches != True")
            require(res["arc_delta"] == 1, f"{cid}: arc_delta != 1")
            require("pthread_detach" in res["events"], f"{cid}: missing pthread_detach")
        else:
            require("spawn_daily_flag" not in res, f"{cid}: unexpected spawn_daily_flag")
            require(res["arc_delta"] == 0, f"{cid}: arc_delta != 0")
    elif want["outcome"] == "panic":
        require(res["last_after"] == want["last"], f"{cid}: panic last_after mismatch")
        if "site_rel" in want:
            require(res["panic"]["site_rel"] == want["site_rel"], f"{cid}: panic site_rel {res['panic']} != {want}")
        if "raw_keys" in want:
            require(res["raw_history_keys"] == want["raw_keys"], f"{cid}: panic raw_keys mismatch")
            require(res["linked_history_keys"] == want["lnk_keys"], f"{cid}: panic lnk_keys mismatch")
        if "cal_err" in want:
            if want["cal_err"] == "u8_overflow":
                require(res["panic"]["site_rel"] == "0x1567b20", f"{cid}: expected 0x1567b20, got {res['panic']}")
            else:
                exp_h = int(want["cal_err"].split(":")[1])
                require(res["panic"]["site_rel"] == "0x1567b71", f"{cid}: expected 0x1567b71, got {res['panic']}")
                require(res["panic"]["bad_hour"] == exp_h, f"{cid}: bad_hour mismatch {res['panic']}")
    else:
        require(res["trap"] == want["trap"], f"{cid}: trap {res['trap']} != {want['trap']}")


def verify_fdes_and_twins(img: X.Image) -> None:
    for label, start, end in EXPECTED_FDES:
        s, e = img.exact_fde(start)
        require((s, e) == (start, end), f"FDE mismatch for {label}: {hex(s)}..{hex(e)} != {hex(start)}..{hex(end)}")
        raw = img.blob[img.offset(s) : img.offset(s) + (e - s)]
        h = hashlib.sha256(raw).hexdigest()[:16]
        print(f"FDE {label:24s} [{hex(s)}, {hex(e)}) {e - s:5d} B sha256={h}")

    # Twin structural shape check between 0x5a07ec0 and 0x5a08720
    r1 = X.decode_range(img, *img.exact_fde(VA_SELECTOR_1))
    r2 = X.decode_range(img, *img.exact_fde(VA_SELECTOR_2))
    require(len(r1) == 434 and len(r2) == 434, f"twin insn count mismatch: {len(r1)} vs {len(r2)}")
    offset_shifts = []
    callee_pairs = []
    for a, b in zip(r1, r2):
        require(a.op == b.op and a.size == b.size, f"twin insn mismatch at {hex(a.va)}: {a.op} vs {b.op}")
        if a.op == "call" and a.target != b.target:
            callee_pairs.append((hex(a.va), hex(a.target), hex(b.target)))
        for oa, ob in ((a.a, b.a), (a.b, b.b)):
            if oa and ob and oa[0] == "m" and ob[0] == "m" and oa[1] is not None and oa[4] != ob[4]:
                require(ob[4] - oa[4] == 0xB70, f"twin shift mismatch at {hex(a.va)}: {oa[4]} vs {ob[4]}")
                offset_shifts.append((hex(a.va), hex(oa[4]), hex(ob[4])))
    require(len(offset_shifts) == 9, f"expected 9 twin offset shifts, got {offset_shifts}")
    require(
        callee_pairs
        == [
            ("0x5a07fce", "0x548dad0", "0x548d8c0"),
            ("0x5a0801e", "0x5485a60", "0x5485f80"),
            ("0x5a08485", "0x56141f0", "0x56150d0"),
        ],
        f"unexpected twin callee_pairs: {callee_pairs}",
    )
    print("TWIN 0x5a07ec0~0x5a08720: 434 insns equal, 9 state-field +0xb70 shifts, 3 monomorphized callee pairs")


# 21 targeted ELF byte-patch mutation controls
ELF_CONTROLS = (
    ("M01_fixed10k_threshold", 0x5A07EF6, 0xCC, 0xCB, "a_fixed_largest10k_hit"),
    ("M02_first_freeze_jb", 0x5A07F14, 0x82, 0x83, "b_freeze_non10k_past_mode2_panics_first"),
    ("M03_mode2_cmp_active_freeze", 0x5A07F20, 0x02, 0x03, "c_mode_2_on_freeze_eq"),
    ("M04_mode2_cmp_fixed10k", 0x5A07F2B, 0x02, 0x03, "b_freeze_10k_past_mode2_bypasses_second"),
    ("M05_mode2_cmp_no_freeze", 0x5A07F45, 0x02, 0x03, "c_mode_2_on_skip"),
    ("M06_second_freeze_jb", 0x5A07F59, 0x82, 0x83, "b_freeze_10k_past_mode0_panics_second"),
    ("M07_bpl_bypass_cadence", 0x5A07F83, 0x75, 0x74, "a_fixed_10000_cad0_bypass"),
    ("M08_cadence_div64_jne", 0x5A07FA4, 0x85, 0x84, "d_div64_pow32_hit"),
    ("M09_cadence_div32_jne", 0x5A07FB6, 0x85, 0x84, "d_div32_cad100_hit"),
    ("M10_raw_only_skip_ckpt", 0x5A07FEE, 0x84, 0x85, "d_div32_cad100_hit"),
    ("M11_freeze_vs_periodic_cmov", 0x5A08016, 0x45, 0x44, "b_freeze_exact_10k_wins_over_periodic"),
    ("M12_cleanup_hour2_imm", 0x5A080D1, 0x02, 0x03, "g_clean_sec7200_h2_run"),
    ("M13_evm_maint_date_jne", 0x5A0839D, 0x85, 0x84, "h_maint_date_forward_same_hour"),
    ("M14_evm_maint_bucket_jne", 0x5A083D8, 0x75, 0x74, "h_maint_cross_b0_to_b1"),
    ("M15_evm_maint_div3_magic", 0x5A083BE, 0xAB, 0x80, "h_maint_cross_b0_to_b1"),
    ("M16_raw_history_51_imm", 0x5A03FC4, 0x33, 0x34, "e_ret_rawonly_50_evict_btree"),
    ("M17_linked_history_51_imm", 0x5A04714, 0x33, 0x34, "e_ret_ckpt_50_evict_btree"),
    ("M18_linked_blake3_iv", 0x457AE0, 0x67, 0x66, "f_linked_blake3_state12"),
    ("M19_calendar_hour_90000", 0x1567AF5, 0x90, 0x91, "g_clean_sec90000_h25_panic"),
    ("M20_cleanup_chain_tag", 0x1563FCC, 0x02, 0x03, "g_clean_chain_2"),
    ("M21_cleanup_aws_mask", 0x1563FE9, 0xA1, 0x81, "g_clean_aws_5"),
)


class PatchedImage:
    """Zero-parse view over an Image with selected ELF bytes mutated (covers both .text and .rodata)."""

    def __init__(self, base: X.Image, patches: dict[int, int]) -> None:
        buf = bytearray(base.blob)
        for va, val in patches.items():
            buf[base.offset(va)] = val
        self.blob = bytes(buf)
        self.sections = base.sections
        self.mapped = base.mapped
        self.named = base.named
        self.fde_ends = base.fde_ends
        self.starts = base.starts
        self.relative_map = base.relative_map

    def offset(self, va: int) -> int:
        return X.Image.offset(self, va)

    def fde(self, va: int) -> tuple[int, int]:
        return X.Image.fde(self, va)

    def exact_fde(self, va: int) -> tuple[int, int]:
        return X.Image.exact_fde(self, va)

    def location(self, slot: int, relative: dict[int, int]) -> tuple[str, int, int]:
        return X.Image.location(self, slot, relative)


def run_elf_controls(
    img: X.Image,
    rel: dict[int, int],
    slots_real: dict[int, int],
    by_id: dict[str, dict],
    baseline_results: dict[str, dict],
) -> None:
    for name, va, expect_byte, patch_byte, case_id in ELF_CONTROLS:
        off = img.offset(va)
        actual_byte = img.blob[off]
        require(
            actual_byte == expect_byte,
            f"{name}: at {hex(va)} got {hex(actual_byte)} != {hex(expect_byte)}",
        )
        case = by_id[case_id]
        base = baseline_results[case_id]
        pimg = PatchedImage(img, {va: patch_byte})
        mut = run_case(pimg, rel, slots_real, VA_SELECTOR_1, case, patches={va: patch_byte})
        require(mut != base, f"ELF control {name} did NOT alter outcome on {case_id}!")
        print(f"ELF_CONTROL {name:30s} va={hex(va)} {expect_byte:02x}->{patch_byte:02x} case={case_id} KILLED")


RUST_MUTANTS = (
    (
        "R01_past_freeze_before_mode2",
        "            && (!fixed || self.root_context_mode != 2)\n",
        "            && self.root_context_mode != 2\n",
    ),
    (
        "R02_mode2_check_imm",
        "        if self.root_context_mode == 2 {\n            return Ok(RootPlan::Skip);\n        }\n",
        "        if self.root_context_mode == 3 {\n            return Ok(RootPlan::Skip);\n        }\n",
    ),
    (
        "R03_freeze_vs_periodic_order",
        "        if self.state.hardfork_height == Some(height) {\n"
        "            return Ok(RootPlan::Checkpoint(CheckpointKind::Freeze));\n"
        "        }\n"
        "        if fixed {\n"
        "            return Ok(RootPlan::Checkpoint(CheckpointKind::Periodic));\n"
        "        }\n",
        "        if fixed {\n"
        "            return Ok(RootPlan::Checkpoint(CheckpointKind::Periodic));\n"
        "        }\n"
        "        if self.state.hardfork_height == Some(height) {\n"
        "            return Ok(RootPlan::Checkpoint(CheckpointKind::Freeze));\n"
        "        }\n",
    ),
    (
        "R04_cadence_zero_rawonly",
        "            Some(0) => Ok(RootPlan::RawOnly),\n            Some(_) => Ok(RootPlan::Skip),\n",
        "            Some(0) => Ok(RootPlan::Skip),\n            Some(_) => Ok(RootPlan::RawOnly),\n",
    ),
    (
        "R05_calendar_hour_leap24",
        "    if seconds_of_day >= 0x0001_5f90 {\n",
        "    if seconds_of_day >= 86_400 {\n",
    ),
    (
        "R06_calendar_hour_u8_limit",
        "    if seconds_of_day >= 0x000e_1000 {\n",
        "    if seconds_of_day >= 0x000e_1001 {\n",
    ),
    (
        "R07_cleanup_hour2_threshold",
        "    if hour < 2 {\n",
        "    if hour < 3 {\n",
    ),
    (
        "R08_cleanup_aws_exempt_mask",
        "pub const PERIODIC_ABCI_CLEANUP_EXEMPT_AWS_MASK: u64 = 0x0000_0002_0008_00a1;\n",
        "pub const PERIODIC_ABCI_CLEANUP_EXEMPT_AWS_MASK: u64 = 0x0000_0002_0008_0081;\n",
    ),
    (
        "R09_evm_maint_bucket_backward",
        "        if now_hour / 3 != last_hour / 3 {\n",
        "        if now_hour / 3 > last_hour / 3 {\n",
    ),
    (
        "R10_evm_maint_date_backward",
        "        if now.date_word != self.last_evm_maintenance_time.date_word {\n",
        "        if now.date_word > self.last_evm_maintenance_time.date_word {\n",
    ),
)


def run_rust_mutants() -> None:
    lib_rs = (ROOT / "src" / "node115-abci" / "src" / "lib.rs").read_text(encoding="utf-8")
    test_rs = (ROOT / "src" / "node115-abci" / "tests" / "eob_root_selector_115.rs").read_text(encoding="utf-8")
    require("#![forbid(unsafe_code)]" in lib_rs, "missing #![forbid(unsafe_code)] in src/node115-abci/src/lib.rs")
    require(
        "#![forbid(unsafe_code)]" in test_rs,
        "missing #![forbid(unsafe_code)] in src/node115-abci/tests/eob_root_selector_115.rs",
    )
    orig = ENGINE_RS.read_text(encoding="utf-8")
    for name, old, _ in RUST_MUTANTS:
        require(orig.count(old) == 1, f"Rust mutant {name} target not unique (count={orig.count(old)})")

    with tempfile.TemporaryDirectory(prefix="eob_root_mutants_") as td:
        tmp = pathlib.Path(td)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        tmp_abci = tmp_src / "node115-abci"
        shutil.copytree(
            ROOT / "src" / "node115-abci",
            tmp_abci,
            ignore=shutil.ignore_patterns("target"),
        )
        for entry in (ROOT / "src").iterdir():
            if entry.name != "node115-abci":
                (tmp_src / entry.name).symlink_to(entry)
        (tmp / "research").symlink_to(ROOT / "research")

        tmp_engine = tmp_abci / "src" / "engine.rs"
        cmd = [
            "cargo",
            "test",
            "--offline",
            "--locked",
            "--manifest-path",
            str(tmp_abci / "Cargo.toml"),
            "--test",
            "eob_root_selector_115",
        ]
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(tmp / "target")

        base = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True)
        require(
            base.returncode == 0 and "test result: ok." in base.stdout,
            f"Baseline Rust test failed: rc={base.returncode}\n{base.stdout}\n{base.stderr}",
        )
        print("RUST_BASELINE rc=0 test result: ok.")

        for name, old, new in RUST_MUTANTS:
            tmp_engine.write_text(orig.replace(old, new, 1), encoding="utf-8")
            proc = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True)
            combined = proc.stdout + "\n" + proc.stderr
            require(
                proc.returncode == 101 and "test result: FAILED." in combined,
                f"Rust mutant {name} NOT killed properly: rc={proc.returncode}\n{combined}",
            )
            print(f"RUST_MUTANT {name:30s} rc=101 test result: FAILED. KILLED")

    require(ENGINE_RS.read_text(encoding="utf-8") == orig, "tracked engine.rs changed unexpectedly")
    print(f"RUST_MUTANTS_OK {len(RUST_MUTANTS)}/{len(RUST_MUTANTS)} killed")


def main() -> int:
    if not __debug__:
        raise SystemExit("ERROR: run without -O so all verification assertions execute")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="write vectors.jsonl")
    ap.add_argument("--check", action="store_true", help="verify vectors.jsonl + FDEs + ELF & Rust controls")
    ap.add_argument("--rust-mutants", action="store_true", help="run only non-vacuous Rust mutation controls")
    ap.add_argument("--skip-rust-mutants", action="store_true", help="skip Rust mutation controls during --write/--check")
    args = ap.parse_args()

    if args.rust_mutants:
        run_rust_mutants()
        return 0

    img = X.load_image()
    rel = img.relative()
    slots_real = build_real_slots(img)
    print(f"TARGET artifacts/node/115/hl-node sha256={X.SHA256}")
    verify_fdes_and_twins(img)

    cases = build_cases()
    by_id = {c["id"]: c for c in cases}
    m1 = TracingMachine(img)
    m2 = TracingMachine(img)

    lines: list[str] = []
    baseline_results: dict[str, dict] = {}
    reached_1: set[int] = set()
    reached_2: set[int] = set()
    counts: dict[str, int] = {"ok": 0, "panic": 0, "trap": 0}

    for case in cases:
        m1.seen = set()
        m2.seen = set()
        r1 = run_case(img, rel, slots_real, VA_SELECTOR_1, case, machine=m1)
        r2 = run_case(img, rel, slots_real, VA_SELECTOR_2, case, machine=m2)
        reached_1 |= m1.seen
        reached_2 |= m2.seen
        require(r1 == r2, f"Twin disagreement on {case['id']}:\n  5a07ec0={r1}\n  5a08720={r2}")
        check_against_model(case, r1)
        baseline_results[case["id"]] = r1
        counts[r1["outcome"]] += 1
        rec = {"case": case, "observed": r1}
        lines.append(json.dumps(rec, sort_keys=True, separators=(",", ":")))

    s1_lo, s1_hi = img.exact_fde(VA_SELECTOR_1)
    s2_lo, s2_hi = img.exact_fde(VA_SELECTOR_2)
    sel1_insns = len([va for va in reached_1 if s1_lo <= va < s1_hi])
    sel2_insns = len([va for va in reached_2 if s2_lo <= va < s2_hi])
    reached_fdes = sorted({img.fde(va)[0] for va in reached_1})
    print(
        f"EMULATION vectors={len(cases)} ok={counts['ok']} panic={counts['panic']} trap={counts['trap']} "
        f"twin_disagreements=0 sel1_insns={sel1_insns}/434 sel2_insns={sel2_insns}/434 "
        f"reached_fdes={len(reached_fdes)}"
    )

    payload = "\n".join(lines) + "\n"
    vec_sha = hashlib.sha256(payload.encode()).hexdigest()
    if args.write:
        VECTORS_PATH.write_text(payload, encoding="utf-8")
        print(f"WROTE vectors.jsonl sha256={vec_sha}")
    else:
        require(VECTORS_PATH.is_file(), f"missing {VECTORS_PATH}")
        committed = VECTORS_PATH.read_text(encoding="utf-8")
        require(committed == payload, "vectors.jsonl mismatch vs live #115 emulation")
        print(f"VECTORS_OK count={len(cases)} sha256={vec_sha}")

    run_elf_controls(img, rel, slots_real, by_id, baseline_results)
    if not args.skip_rust_mutants:
        run_rust_mutants()
        print(
            f"ALL_OK vectors={len(cases)} elf_controls={len(ELF_CONTROLS)}/{len(ELF_CONTROLS)} "
            f"rust_mutants={len(RUST_MUTANTS)}/{len(RUST_MUTANTS)}"
        )
    else:
        print(f"ALL_OK vectors={len(cases)} elf_controls={len(ELF_CONTROLS)}/{len(ELF_CONTROLS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
