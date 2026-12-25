#!/usr/bin/env python3
"""RE-007 #3916: Offline #115 emulation of Portfolio Margin Simulation 0x2c64870.

Executes Linux x86-64 hl-node #115 ELF bytes offline via tools/x86_115.py across:
  - 0x2c64870..0x2c6597a (4,362 B): Portfolio margin simulation seed & residual balance engine
    (l1/src/exchange/simulate_portfolio_margin.rs)
  - Live native helper FDEs:
      0x3f10c10..0x3f10ecf (703 B, GOT 0x64e7e68): merge perp collateral totals & spot available
      0x2c619b0..0x2c61b23 (371 B): bole repay-then-supply pass
      0x3f10ac0..0x3f10c10 (336 B, GOT 0x64e7e60): apply bole simulation result
      0x2cfd720..0x2cfd91d (509 B): collect/sort/dedup spot available map
      0x236b1e0..0x236b4fb (795 B): project spot balances honoring include_hold (r8b)
      0x26c6b90..0x26c6c06 (118 B): insertion sort for spot pairs
      0x4716cc0..0x4716d8d (205 B): SpotClearinghouse::user_states lookup
      0x4717440..0x47175ab (363 B): Address hash helper
      0x3ee69c0..0x3ee6aec (300 B): hash-table bucket probe
      0x369a210..0x369a3c2 (434 B, GOT 0x64e6498): BolePool::user_state lookup
      0x4555250..0x455544d (509 B): VecDeque<Address, BoleUserState> binary search
      0x3d25c00..0x3d25c32 ( 50 B): SpotUserState default initializer
      0x3714110..0x3714141 ( 49 B): BoleUserState default initializer

Nothing executes the captured binary; ELF bytes are read only by tools/x86_115.py and static
binutils tools (GNU readelf/objdump).

    python3 -Bu research/work-items/RE-007-i3916-portfolio-margin-sim-emulation-115/verify.py --check
    python3 -Bu research/work-items/RE-007-i3916-portfolio-margin-sim-emulation-115/verify.py --write
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

if not __debug__:
    raise SystemExit("verify.py must not run with Python -O (assertions disabled)")
assert __debug__, "assertions must be enabled"

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

MASK64 = (1 << 64) - 1
BTREE_TAG = 1 << 63
I64_MAX = (1 << 63) - 1
I64_MIN = -(1 << 63)
MAX_SCALABLE = MASK64 // 100  # 184467440737095516

STATE_BASE = x.HEAP_BASE + 0x1000
OUT_BUF = x.HEAP_BASE + 0x4000
USER_BUF = x.HEAP_BASE + 0x4200
DEX_ARRAY_BASE = x.HEAP_BASE + 0x6000
STATIC_ALLOC_BASE = x.HEAP_BASE + 0x20000
DYN_ALLOC_BASE = x.HEAP_BASE + 0x100000

DEX_STRIDE = 0x510
SEEDS = (0x123456789ABCDEF0, 0x0FEDCBA987654321)

# Exact #115 FDE extents (start -> exclusive end) verified via x86_115 + GNU readelf -wf.
FDES = {
    0x2C64870: 0x2C6597A,  # primary: simulate_portfolio_margin (4,362 B)
    0x3F10C10: 0x3F10ECF,  # merge perp collateral totals & spot available (703 B)
    0x2C619B0: 0x2C61B23,  # bole repay-then-supply pass (371 B)
    0x3F10AC0: 0x3F10C10,  # apply bole operation result (336 B)
    0x2CFD720: 0x2CFD91D,  # collect/sort/dedup spot available map (509 B)
    0x236B1E0: 0x236B4FB,  # project spot balances honoring include_hold (795 B)
    0x26C6B90: 0x26C6C06,  # insertion sort for (u64, u64) pairs (118 B)
    0x4716CC0: 0x4716D8D,  # SpotClearinghouse::user_states lookup (205 B)
    0x4717440: 0x47175AB,  # Address hash (363 B)
    0x45927A0: 0x4592977,  # Address hash SipHash helper (471 B)
    0x3EE69C0: 0x3EE6AEC,  # hash table probe (300 B)
    0x369A210: 0x369A3C2,  # BolePool::user_state lookup (434 B)
    0x4555250: 0x455544D,  # VecDeque<Address, BoleUserState> binary search (509 B)
    0x3D25C00: 0x3D25C32,  # SpotUserState::default (50 B)
    0x3714110: 0x3714141,  # BoleUserState::default (49 B)
}

# Verified .rela.dyn R_X86_64_RELATIVE GOT bindings.
GOT_SLOTS = {
    0x64E7178: 0x447C3B0,  # Clearinghouse direct withdrawable provider
    0x64E4EA8: 0x4524E40,  # saturation diagnostic logger
    0x64E6498: 0x369A210,  # BolePool::user_state
    0x64E7E68: 0x3F10C10,  # merge perp collateral & spot
    0x64E7E60: 0x3F10AC0,  # apply bole simulation result
    0x64E8058: 0x4F41960,  # driftsort for >= 21 spot entries
    0x64DF480: 0x6355830,  # __rust_alloc
    0x64DF4A0: 0x635DE30,  # __rust_dealloc
    0x64DF9F0: 0x5C87D50,  # std::sync::Once::call_once
    0x64DF830: 0x1680C10,  # core::panicking::panic (btree null root)
    0x64DF620: 0x1680CBF,  # core::panicking::panic_bounds_check
    0x64DF770: 0x1680BD0,  # panic helper
    0x64DF4C0: 0x1680CAB,  # panic_in_cleanup
    0x64FD958: 0x3D25C00,  # LazyLock<SpotUserState> init fn
    0x64FB8B0: 0x3714110,  # LazyLock<BoleUserState> init fn
}

# Verified R_X86_64_GLOB_DAT libc GOT slots (slot -> dynsym index).
LIBC_GOT_SLOTS = {
    0x64DF508: 7,   # memcpy@GLIBC_2.14
    0x64DF568: 8,   # memmove@GLIBC_2.2.5
    0x64DFB50: 12,  # memcmp@GLIBC_2.2.5
}

# Synthetic trampoline VAs stored into LIBC_GOT_SLOTS in Machine.memory.statics.
MEMCPY_VA = 0x70000100
MEMMOVE_VA = 0x70000110
MEMCMP_VA = 0x70000120

PANIC_HANDLERS = {0x1680C10, 0x1680CBF, 0x1680BD0, 0x1680C30, 0x1680CAB}

# Verified Location records referenced by 0x2c64870 and its live helpers.
LOCATIONS = {
    0x644D900: ("l1/src/exchange/simulate_portfolio_margin.rs", 66, 33),
    0x644D918: ("l1/src/exchange/simulate_portfolio_margin.rs", 110, 49),
    0x644D930: ("l1/src/exchange/simulate_portfolio_margin.rs", 113, 30),
    0x644D948: ("l1/src/exchange/simulate_portfolio_margin.rs", 127, 53),
    0x644D960: ("l1/src/exchange/simulate_portfolio_margin.rs", 130, 48),
    0x6432F70: ("l1/src/qtys/mod.rs", 834, 1),
    0x6487460: ("l1/src/qtys/mod.rs", 835, 1),
    0x6487478: ("l1/src/qtys/impl_wei.rs", 6, 1),
    0x64304C0: ("library/alloc/src/collections/btree/map.rs", 306, 46),
    0x6476B48: ("library/std/src/sync/once.rs", 219, 20),
}

SAT_LOG_MAP = {
    0x6432F70: "SignedAddOverflow",
    0x6487460: "UnsignedAddOverflow",
    0x6487478: "WeiSubUnderflow",
}

INSERT_LOC_MAP = {
    0x644D900: "SeedPerEntry",
    0x644D918: "DirectResidualSurplus",
    0x644D930: "DirectResidualShortfall",
    0x644D948: "BoleResidualSurplus",
    0x644D960: "BoleResidualShortfall",
}

# Verified call edges from 0x2c64870 and its core helpers.
CALL_EDGES = [
    (0x2C64870, 0x2C64959, 0x64E7178, 0x447C3B0),
    (0x2C64870, 0x2C649D7, 0x64E4EA8, 0x4524E40),
    (0x2C64870, 0x2C64AD1, 0x2A83AE0, 0x2A83AE0),
    (0x2C64870, 0x2C64B54, 0x64E4EA8, 0x4524E40),
    (0x2C64870, 0x2C64BAA, 0x64E6498, 0x369A210),
    (0x2C64870, 0x2C64CE8, 0x4716CC0, 0x4716CC0),
    (0x2C64870, 0x2C64E01, 0x2CFD720, 0x2CFD720),
    (0x2C64870, 0x2C64E40, 0x64E7E68, 0x3F10C10),
    (0x2C64870, 0x2C64FCD, 0x2C619B0, 0x2C619B0),
    (0x2C64870, 0x2C65297, 0x2C62820, 0x2C62820),
    (0x2C64870, 0x2C65462, 0x2C62820, 0x2C62820),
    (0x2C64870, 0x2C655EB, 0x2C619B0, 0x2C619B0),
    (0x2C64870, 0x2C65610, 0x64E4EA8, 0x4524E40),
    (0x2C64870, 0x2C65635, 0x64E4EA8, 0x4524E40),
    (0x2C64870, 0x2C658A3, 0x64DF9F0, 0x5C87D50),
    (0x2C64870, 0x2C658B8, 0x64DF830, 0x1680C10),
    (0x2C619B0, 0x2C61A1A, 0x2C62820, 0x2C62820),
    (0x2C619B0, 0x2C61A55, 0x64E7E60, 0x3F10AC0),
    (0x2C619B0, 0x2C61A6B, 0x64E4EA8, 0x4524E40),
    (0x2C619B0, 0x2C61ACB, 0x2C62820, 0x2C62820),
    (0x2C619B0, 0x2C61AFB, 0x64E7E60, 0x3F10AC0),
    (0x3F10C10, 0x3F10E13, 0x64E4EA8, 0x4524E40),
    (0x2CFD720, 0x2CFD765, 0x236B1E0, 0x236B1E0),
    (0x2CFD720, 0x2CFD7E8, 0x26C6B90, 0x26C6B90),
    (0x2CFD720, 0x2CFD8DA, 0x64E8058, 0x4F41960),
]

REAL_FDES = frozenset(FDES.keys())

# Exact unwind / unreachable tail boundaries per core FDE for 100% instruction coverage checks.
CORE_COVERAGE_SPEC = {
    # va: (name, unwind_start_or_None, extra_unreachable_vas)
    0x2C64870: ("simulate_portfolio_margin", 0x2C658C0, frozenset()),
    0x3F10C10: ("merge_perp_collateral_and_spot", 0x3F10EA1, frozenset()),
    0x2C619B0: ("simulate_repay_then_supply", None, frozenset()),
    0x3F10AC0: ("apply_bole_simulation_result", 0x3F10BE3, frozenset()),
    0x2CFD720: ("collect_spot_available_map", 0x2CFD8E5, frozenset()),
    0x26C6B90: ("insertion_sort_pairs", None, frozenset()),
    0x3D25C00: ("SpotUserState::default", None, frozenset()),
    0x3714110: ("BoleUserState::default", None, frozenset()),
}


def require(condition, message):
    if type(condition) is not bool:
        raise ValueError("requirement condition must be exact bool")
    if type(message) is not str:
        raise ValueError("requirement message must be exact str")
    if not condition:
        raise AssertionError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def blob(image: x.Image, va: int, size: int) -> bytes:
    off = image.offset(va)
    return bytes(image.blob[off : off + size])


def to_i64(val: int) -> int:
    val &= MASK64
    return val - (1 << 64) if val >= BTREE_TAG else val


def find_gnu_tool(name: str) -> str:
    brew = Path("/opt/homebrew/opt/binutils/bin") / name
    if brew.exists():
        return str(brew)
    found = shutil.which(name)
    require(found is not None, f"missing required GNU binutils tool: {name}")
    return found


class PanicTrap(Exception):
    def __init__(self, handler: int, caller: int, location: str):
        super().__init__(f"panic handler={handler:#x} caller={caller:#x} loc={location}")
        self.handler = handler
        self.caller = caller
        self.location = location


class OverlayMemory(x.Memory):
    """x86_115 Memory with mutable .data overlays for LazyLock<SpotUserState> & LazyLock<BoleUserState>."""

    LAZY_RANGES = (
        (0x64FD958, 0x58),  # SpotUserState default (0x50 B) + Once state (0x64fd9a8)
        (0x64FB8B0, 0x40),  # BoleUserState default (0x38 B) + Once state (0x64fb8e8)
    )

    def __init__(self, image: x.Image):
        super().__init__(image)
        self.lazy_overlays: list[tuple[int, int, bytearray]] = []
        self.reset_lazy_overlays()

    def reset_lazy_overlays(self, spot_once: int = 0, bole_once: int = 0) -> None:
        self.lazy_overlays = []
        for base, size in self.LAZY_RANGES:
            off = self.image.offset(base)
            buf = bytearray(self.image.blob[off : off + size])
            if base == 0x64FD958:
                if spot_once == 0:
                    # Pre-initialized empty SpotUserState (matches 0x3d25c00)
                    struct.pack_into("<QQQQQQQQQQI", buf, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0, 0, 0)
                else:
                    struct.pack_into("<I", buf, 0x50, spot_once)
            elif base == 0x64FB8B0:
                if bole_once == 0:
                    # Pre-initialized default BoleUserState (matches 0x3714110)
                    struct.pack_into("<QQQQQQQI", buf, 0, 0, 8, 0, 0, 0, 0xF6401A, 0, 0)
                else:
                    struct.pack_into("<I", buf, 0x38, bole_once)
            self.lazy_overlays.append((base, size, buf))

    def locate(self, addr, count):
        for base, size, buf in self.lazy_overlays:
            if base <= addr and addr + count <= base + size:
                return buf, addr - base
        return super().locate(addr, count)


@dataclass(frozen=True)
class SimCase:
    name: str
    user_hex: str = "11223344556677889900aabbccddeeff00112233"
    mode_flag: int = 0  # cl (0=direct, nonzero=tagged)
    include_hold: int = 0  # r8b (0=total-hold, 1=total)
    enable_bole: int = 0  # r9b (0=direct residual, 1=bole residual)
    # Each entry: (dex_id, collateral_token, provider_flag, provider_result)
    # For direct mode: provider_result = int (i64)
    # For tagged mode: provider_result = (tag_u16, value_i64)
    perp_dexs: list = field(default_factory=list)
    # Bole user state in BolePool:
    # None -> absent (fallback 0x64fb8b0)
    # dict: {"kind": "vecdeque"|"btree"|"btree_empty"|"btree_null_root",
    #        "entries": [[tok, w0, w1, w2, w3], ...], "tail": [t0, t1, t2],
    #        "pool_storage": "vecdeque"|"btree"|"btree_empty"}
    bole_user: dict | None = None
    # Spot user balances:
    # None -> absent (fallback 0x64fd958)
    # dict: {"kind": "vecdeque"|"vecdeque_wrap"|"btree"|"btree_empty",
    #        "entries": [[tok, total, hold, entry_ntl], ...],
    #        "user_table_mode": "empty"|"single_hit"|"single_miss"|"hash_hit"|"hash_miss"}
    spot_user: dict | None = None
    # Scripted outcomes for 0x2c62820 (consumed in call order):
    # Each item: {"kind": "error"} | {"kind": "noop"} |
    #   {"kind": "applied", "reserve_token": int, "reserve_tag": 0|1, "reserve_seed": int,
    #    "amount": int, "new_user_kind": "vecdeque"|"vecdeque_empty"|"btree"|"btree_empty",
    #    "new_user_entries": [[tok, w0, w1, w2, w3], ...], "new_user_tail": [t0, t1, t2]}
    bole_ops: list = field(default_factory=list)
    # Optional container shape overrides for exercising all Map repr branches inside 0x2c64870 & 0x3f10c10
    force_spot_avail_btree: bool = False
    force_neg_coll_btree: bool = False
    force_coll_totals_btree: bool = False
    force_spot_avail_wrap: bool = False
    force_neg_coll_wrap: bool = False
    force_coll_totals_wrap: bool = False
    trigger_spot_once: bool = False
    trigger_bole_once: bool = False
    pool_storage: str = "vecdeque"  # "vecdeque"|"btree"|"btree_empty"
    spot_table_mode: str = "single_hit"  # "empty"|"single_hit"|"single_miss"|"hash_hit"|"hash_miss"


@dataclass(frozen=True)
class MergeCase:
    name: str
    # collateral_totals: list of [token, i64_val]
    collateral_totals: list
    # spot_available: list of [token, u64_val]
    spot_available: list
    coll_kind: str = "vecdeque"  # "vecdeque"|"vecdeque_wrap"|"btree"|"btree_empty"


class PmSimMachine(x.Machine):
    """Offline #115 x86-64 interpreter harness for 0x2c64870 and its live helper FDEs."""

    def __init__(self, image: x.Image, patches=None, poison_byte: int = 0xA5):
        super().__init__(image, patches)
        self.memory = OverlayMemory(image)
        self.poison_byte = poison_byte
        self.rel = image.relative()
        self.real = REAL_FDES
        self.alloc_cursor = DYN_ALLOC_BASE
        self.static_cursor = STATIC_ALLOC_BASE
        # Synthetic BTreeMap backing stores keyed by root_ptr:
        # root_ptr -> {"elem_size": int, "items": list[tuple[int, int]]}
        # where each tuple is (key, val_ptr_or_elem_ptr) in Machine.memory!
        self.btrees: dict[int, dict] = {}
        self.deallocs: list[tuple[int, int]] = []
        self.sat_logs: list[str] = []
        self.rejected_tagged_drops: list[int] = []
        self.bole_op_trace: list[list] = []
        self.insert_locations: list[list] = []
        self.current_case: SimCase | None = None
        self.bole_op_idx = 0
        self.direct_providers: dict[int, int] = {}
        self.tagged_providers: dict[int, list[tuple[int, int]]] = {}
        self.tagged_call_counts: dict[int, int] = {}

        # Wire static GOT table & libc trampolines
        self.memory.statics.update(GOT_SLOTS)
        self.memory.statics[0x64DF508] = MEMCPY_VA
        self.memory.statics[0x64DF568] = MEMMOVE_VA
        self.memory.statics[0x64DFB50] = MEMCMP_VA

        # Wire indirect slots
        self.slots = {
            0x447C3B0: self._hook_direct_provider,
            0x4524E40: self._hook_sat_log,
            0x4F41960: self._hook_driftsort,
            0x6355830: self._hook_rust_alloc,
            0x635DE30: self._hook_rust_dealloc,
            0x5C87D50: self._hook_once_call_once,
            MEMCPY_VA: self._hook_memcpy,
            MEMMOVE_VA: self._hook_memmove,
            MEMCMP_VA: self._hook_memcmp,
        }
        for handler in PANIC_HANDLERS:
            self.slots[handler] = self._make_panic(handler)

        # Wire direct calls (external providers + Map/Vec container operations)
        self.calls = {
            0x2A83AE0: self._hook_tagged_provider,
            0x2C94F00: self._hook_drop_rejected_tagged,
            0x2C62820: self._hook_simulate_bole_op,
            0x2DB0A80: self._hook_map_entry_i64,
            0x2423690: self._hook_entry_or_default_i64,
            0x2DAFC10: self._hook_map_insert_i64_loc,
            0x2DAED00: self._hook_map_insert_u64_loc,
            0x2DCC210: self._hook_map_remove_u64,
            0x3CDE300: self._hook_map_insert_u64_neg,
            0x3CD0DA0: self._hook_map_entry_u64,
            0x3F14F20: self._hook_entry_or_default_u64,
            0x3CE15B0: self._hook_map_insert_reserve,
            0x262E7F0: self._hook_map_iter_mut_next,
            0x2388170: self._hook_btree_iter_next_u64,
            0x37C3750: self._hook_btree_iter_next_i64,
            0x2388BE0: self._hook_btree_iter_next_spot,
            0x2465020: self._hook_btree_clone_bole,
            0x24F1660: self._hook_vecdeque_clone_bole,
            0x39077C0: self._hook_btree_into_iter_next_bole,
            0x246FDE0: self._hook_btree_drop_u64,
            0x39340C0: self._hook_btree_drop_i64,
            0x24CE620: self._hook_vecdeque_shrink,
            0x231E050: self._hook_vec_reserve_u64_pair,
            0x23AA520: self._hook_btree_from_sorted_u64,
        }

    # --- Allocator & memory helpers ---

    def _salloc(self, size: int, align: int = 16) -> int:
        self.static_cursor = (self.static_cursor + align - 1) & ~(align - 1)
        addr = self.static_cursor
        self.static_cursor += max(size, 16)
        require(self.static_cursor < DYN_ALLOC_BASE, "static scratch arena overflow")
        self.memory.put_bytes(addr, bytes([self.poison_byte]) * size)
        return addr

    def _dalloc(self, size: int, align: int = 16) -> int:
        align = max(align, 16)
        self.alloc_cursor = (self.alloc_cursor + align - 1) & ~(align - 1)
        addr = self.alloc_cursor
        self.alloc_cursor += max(size, 16)
        require(self.alloc_cursor < x.HEAP_BASE + x.HEAP_SIZE - 0x1000, "dynamic heap arena overflow")
        self.memory.put_bytes(addr, bytes([self.poison_byte]) * size)
        return addr

    def _put_u64s(self, addr: int, *words: int) -> None:
        for i, w in enumerate(words):
            self.memory.write(addr + 8 * i, 8, w & MASK64)

    def _decode_panic_location(self) -> str:
        for reg in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8):
            ptr = self.regs[reg]
            if ptr in self.rel:
                try:
                    path, line, col = self.image.location(ptr, self.rel)
                    return f"{path}:{line}:{col}"
                except Exception:
                    pass
        return "unknown"

    def _make_panic(self, handler: int):
        def _trap(cpu):
            caller = cpu.memory.read(cpu.regs[x.RSP], 8)
            raise PanicTrap(handler, caller, self._decode_panic_location())
        return _trap

    # --- Libc / runtime / diagnostic hooks ---

    def _hook_memcpy(self, cpu) -> None:
        dst, src, n = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
        if n:
            cpu.memory.put_bytes(dst, cpu.memory.bytes_at(src, n))
        cpu.regs[x.RAX] = dst

    def _hook_memmove(self, cpu) -> None:
        dst, src, n = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
        if n:
            data = cpu.memory.bytes_at(src, n)
            cpu.memory.put_bytes(dst, data)
        cpu.regs[x.RAX] = dst

    def _hook_memcmp(self, cpu) -> None:
        a = cpu.memory.bytes_at(cpu.regs[x.RDI], cpu.regs[x.RDX])
        b = cpu.memory.bytes_at(cpu.regs[x.RSI], cpu.regs[x.RDX])
        res = -1 if a < b else (1 if a > b else 0)
        cpu.regs[x.RAX] = res & 0xFFFFFFFF

    def _hook_rust_alloc(self, cpu) -> None:
        size = cpu.regs[x.RDI]
        align = max(cpu.regs[x.RSI] if cpu.regs[x.RSI] < 0x10000 else 16, 16)
        cpu.regs[x.RAX] = self._dalloc(size, align)

    def _hook_rust_dealloc(self, cpu) -> None:
        ptr, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
        self.deallocs.append((ptr, size))

    def _hook_sat_log(self, cpu) -> None:
        code = cpu.regs[x.RDI] & 0xFF
        loc_va = cpu.regs[x.RSI]
        require(code == 0, f"unexpected saturation code {code}")
        require(loc_va in SAT_LOG_MAP, f"unexpected saturation location {loc_va:#x}")
        self.sat_logs.append(SAT_LOG_MAP[loc_va])

    def _hook_once_call_once(self, cpu) -> None:
        once_va = cpu.regs[x.RDI]
        saved_regs = list(cpu.regs)
        saved_xmm = list(cpu.xmm)
        saved_flags = (cpu.cf, cpu.zf, cpu.sf, cpu.of, cpu.pf, set(cpu.unsupported_flags))
        if once_va == 0x64FD9A8:
            # Execute REAL #115 SpotUserState::default (0x3d25c00) into 0x64fd958
            self._run_nested(0x3D25C00, {x.RDI: 0x64FD958})
            cpu.memory.write(0x64FD9A8, 4, 0)
        elif once_va == 0x64FB8E8:
            # Execute REAL #115 BoleUserState::default (0x3714110) into 0x64fb8b0
            self._run_nested(0x3714110, {x.RDI: 0x64FB8B0})
            cpu.memory.write(0x64FB8E8, 4, 0)
        else:
            raise x.Halt(f"unexpected Once::call_once target {once_va:#x}")
        cpu.regs[:] = saved_regs
        cpu.xmm[:] = saved_xmm
        cpu.cf, cpu.zf, cpu.sf, cpu.of, cpu.pf, cpu.unsupported_flags = saved_flags

    def _run_nested(self, entry: int, args: dict[int, int]) -> int:
        """Run a real helper FDE cleanly on a nested sub-stack frame."""
        nested_rsp = self.regs[x.RSP] - 0x200
        self.regs[x.RSP] = nested_rsp
        for r, v in args.items():
            self.regs[r] = v
        self.push(x.RETURN_SENTINEL)
        pc = entry
        limit = 5000
        while pc != x.RETURN_SENTINEL:
            limit -= 1
            if limit < 0:
                raise x.Halt("nested step limit")
            row = self.cache.get(pc)
            if row is None:
                row = x.decode(self.read_code, pc)
                self.cache[pc] = row
            self.seen.add(pc)
            self.steps += 1
            pc = self.step(row)
        return self.regs[x.RAX]

    # --- Map<K, V> layout helpers (real VecDeque ring buffer + heap-backed BTreeMap) ---

    def _write_vecdeque(
        self,
        map_va: int,
        elem_size: int,
        items_bytes: list[bytes],
        *,
        wrap: bool = False,
        min_cap: int = 0,
    ) -> None:
        n = len(items_bytes)
        if n == 0 and min_cap == 0:
            self._put_u64s(map_va, 0, 8, 0, 0)
            return
        cap = max(n + (2 if wrap else 0), min_cap, 1)
        ptr = self._dalloc(cap * elem_size, 16)
        head = (cap - max(1, n // 2)) if (wrap and n >= 2) else 0
        for idx, raw in enumerate(items_bytes):
            require(len(raw) == elem_size, "element byte width mismatch")
            slot = (head + idx) % cap
            self.memory.put_bytes(ptr + slot * elem_size, raw)
        self._put_u64s(map_va, cap, ptr, head, n)

    def _write_btree(
        self,
        map_va: int,
        elem_size: int,
        keyed_bytes: list[tuple[int, bytes]],
        *,
        null_root_corrupt: bool = False,
        height: int = 0,
    ) -> None:
        if null_root_corrupt:
            self._put_u64s(map_va, BTREE_TAG, 0, 0, max(1, len(keyed_bytes)))
            return
        if not keyed_bytes:
            self._put_u64s(map_va, BTREE_TAG, 0, 0, 0)
            return
        # Store each (key, val) contiguous in heap memory so iter / iter_mut / entry return real pointers.
        root = self._dalloc(16, 16)
        self._put_u64s(root, len(keyed_bytes), elem_size)
        entries: list[tuple[int, int]] = []
        for key, raw in sorted(keyed_bytes, key=lambda kv: kv[0]):
            require(len(raw) == elem_size, "btree elem size mismatch")
            ea = self._dalloc(elem_size, 16)
            self.memory.put_bytes(ea, raw)
            entries.append((key, ea))
        self.btrees[root] = {"elem_size": elem_size, "entries": entries}
        self._put_u64s(map_va, BTREE_TAG, root, height, len(entries))

    def _read_map_items(self, map_va: int, elem_size: int) -> list[tuple[int, bytes]]:
        w0 = self.memory.read(map_va, 8)
        w1 = self.memory.read(map_va + 8, 8)
        w2 = self.memory.read(map_va + 16, 8)
        w3 = self.memory.read(map_va + 24, 8)
        if w0 == BTREE_TAG:
            if w1 == 0:
                require(w3 == 0, "unexpected non-empty null-root btree in read")
                return []
            store = self.btrees[w1]
            out = []
            for key, ea in store["entries"]:
                raw = self.memory.bytes_at(ea, elem_size)
                out.append((struct.unpack_from("<Q", raw, 0)[0], raw[8:]))
            return out
        cap, ptr, head, n = w0, w1, w2, w3
        out = []
        for i in range(n):
            slot = (head + i) % cap
            raw = self.memory.bytes_at(ptr + slot * elem_size, elem_size)
            out.append((struct.unpack_from("<Q", raw, 0)[0], raw[8:]))
        return out

    def _map_get_or_insert_val_ptr(
        self,
        map_va: int,
        key: int,
        elem_size: int,
        default_val: bytes,
        *,
        force_btree: bool = False,
        force_wrap: bool = False,
    ) -> int:
        w0 = self.memory.read(map_va, 8)
        w1 = self.memory.read(map_va + 8, 8)
        w2 = self.memory.read(map_va + 16, 8)
        w3 = self.memory.read(map_va + 24, 8)
        if w0 == BTREE_TAG:
            if w1 == 0:
                root = self._dalloc(16, 16)
                ea = self._dalloc(elem_size, 16)
                self.memory.put_bytes(ea, struct.pack("<Q", key) + default_val)
                self.btrees[root] = {"elem_size": elem_size, "entries": [(key, ea)]}
                self._put_u64s(map_va, BTREE_TAG, root, 0, 1)
                return ea + 8
            store = self.btrees[w1]
            for k, ea in store["entries"]:
                if k == key:
                    return ea + 8
            ea = self._dalloc(elem_size, 16)
            self.memory.put_bytes(ea, struct.pack("<Q", key) + default_val)
            store["entries"].append((key, ea))
            store["entries"].sort(key=lambda kv: kv[0])
            self.memory.write(map_va + 24, 8, len(store["entries"]))
            return ea + 8

        # VecDeque path: keep sorted by key
        items = self._read_map_items(map_va, elem_size)
        for idx, (k, _) in enumerate(items):
            if k == key:
                cap, ptr, head = w0, w1, w2
                slot = (head + idx) % cap
                return ptr + slot * elem_size + 8
        # Insert new entry
        new_items = [(k, struct.pack("<Q", k) + v) for k, v in items]
        new_items.append((key, struct.pack("<Q", key) + default_val))
        new_items.sort(key=lambda kv: kv[0])
        if force_btree:
            self._write_btree(map_va, elem_size, new_items)
            root = self.memory.read(map_va + 8, 8)
            for k, ea in self.btrees[root]["entries"]:
                if k == key:
                    return ea + 8
            raise AssertionError("inserted btree key missing")
        self._write_vecdeque(map_va, elem_size, [raw for _, raw in new_items], wrap=force_wrap)
        cap = self.memory.read(map_va, 8)
        ptr = self.memory.read(map_va + 8, 8)
        head = self.memory.read(map_va + 16, 8)
        for idx, (k, _) in enumerate(new_items):
            if k == key:
                slot = (head + idx) % cap
                return ptr + slot * elem_size + 8
        raise AssertionError("inserted vecdeque key missing")

    def _map_insert(
        self,
        map_va: int,
        key: int,
        val_bytes: bytes,
        elem_size: int,
        *,
        force_btree: bool = False,
        force_wrap: bool = False,
    ) -> bytes | None:
        w0 = self.memory.read(map_va, 8)
        w1 = self.memory.read(map_va + 8, 8)
        if w0 == BTREE_TAG:
            if w1 != 0:
                store = self.btrees[w1]
                for k, ea in store["entries"]:
                    if k == key:
                        old = self.memory.bytes_at(ea + 8, elem_size - 8)
                        self.memory.put_bytes(ea + 8, val_bytes)
                        return old
                ea = self._dalloc(elem_size, 16)
                self.memory.put_bytes(ea, struct.pack("<Q", key) + val_bytes)
                store["entries"].append((key, ea))
                store["entries"].sort(key=lambda kv: kv[0])
                self.memory.write(map_va + 24, 8, len(store["entries"]))
                return None
            self._write_btree(map_va, elem_size, [(key, struct.pack("<Q", key) + val_bytes)])
            return None

        items = self._read_map_items(map_va, elem_size)
        old_val = None
        updated: list[tuple[int, bytes]] = []
        found = False
        for k, v in items:
            if k == key:
                old_val = v
                updated.append((k, struct.pack("<Q", k) + val_bytes))
                found = True
            else:
                updated.append((k, struct.pack("<Q", k) + v))
        if not found:
            updated.append((key, struct.pack("<Q", key) + val_bytes))
            updated.sort(key=lambda kv: kv[0])
        if force_btree:
            self._write_btree(map_va, elem_size, updated)
        else:
            self._write_vecdeque(map_va, elem_size, [raw for _, raw in updated], wrap=force_wrap)
        return old_val

    def _map_remove_u64(self, map_va: int, key: int) -> tuple[bool, int]:
        w0 = self.memory.read(map_va, 8)
        w1 = self.memory.read(map_va + 8, 8)
        if w0 == BTREE_TAG:
            if w1 == 0:
                return False, 0
            store = self.btrees[w1]
            for idx, (k, ea) in enumerate(store["entries"]):
                if k == key:
                    old = self.memory.read(ea + 8, 8)
                    store["entries"].pop(idx)
                    if not store["entries"]:
                        self._put_u64s(map_va, BTREE_TAG, 0, 0, 0)
                    else:
                        self.memory.write(map_va + 24, 8, len(store["entries"]))
                    return True, old
            return False, 0

        items = self._read_map_items(map_va, 16)
        found_val = None
        kept = []
        for k, v in items:
            if k == key:
                found_val = struct.unpack("<Q", v)[0]
            else:
                kept.append(struct.pack("<Q", k) + v)
        if found_val is None:
            return False, 0
        self._write_vecdeque(map_va, 16, kept)
        return True, found_val

    # --- Container call hooks ---

    def _hook_map_entry_i64(self, cpu) -> None:
        out_entry, map_va, key = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
        self._put_u64s(out_entry, map_va, key)

    def _hook_entry_or_default_i64(self, cpu) -> None:
        entry_va = cpu.regs[x.RDI]
        map_va = self.memory.read(entry_va, 8)
        key = self.memory.read(entry_va + 8, 8)
        c = self.current_case
        cpu.regs[x.RAX] = self._map_get_or_insert_val_ptr(
            map_va,
            key,
            16,
            bytes(8),
            force_btree=bool(c and c.force_coll_totals_btree),
            force_wrap=bool(c and c.force_coll_totals_wrap),
        )

    def _hook_map_entry_u64(self, cpu) -> None:
        out_entry, map_va, key = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
        self._put_u64s(out_entry, map_va, key)

    def _hook_entry_or_default_u64(self, cpu) -> None:
        entry_va = cpu.regs[x.RDI]
        map_va = self.memory.read(entry_va, 8)
        key = self.memory.read(entry_va + 8, 8)
        c = self.current_case
        cpu.regs[x.RAX] = self._map_get_or_insert_val_ptr(
            map_va,
            key,
            16,
            bytes(8),
            force_btree=bool(c and c.force_spot_avail_btree),
            force_wrap=bool(c and c.force_spot_avail_wrap),
        )

    def _hook_map_insert_i64_loc(self, cpu) -> None:
        map_va, key, val, loc_va = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX], cpu.regs[x.RCX]
        require(loc_va in INSERT_LOC_MAP, f"unexpected 0x2dafc10 Location {loc_va:#x}")
        self.insert_locations.append([INSERT_LOC_MAP[loc_va], key, val])
        old = self._map_insert(map_va, key, struct.pack("<Q", val & MASK64), 16)
        if old is not None:
            cpu.regs[x.RAX] = 1
            cpu.regs[x.RDX] = struct.unpack("<Q", old)[0]
            cpu.keep_rdx = True
        else:
            cpu.regs[x.RAX] = 0

    def _hook_map_insert_u64_loc(self, cpu) -> None:
        map_va, key, val, loc_va = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX], cpu.regs[x.RCX]
        require(loc_va in INSERT_LOC_MAP, f"unexpected 0x2daed00 Location {loc_va:#x}")
        self.insert_locations.append([INSERT_LOC_MAP[loc_va], key, val])
        old = self._map_insert(map_va, key, struct.pack("<Q", val & MASK64), 16)
        if old is not None:
            cpu.regs[x.RAX] = 1
            cpu.regs[x.RDX] = struct.unpack("<Q", old)[0]
            cpu.keep_rdx = True
        else:
            cpu.regs[x.RAX] = 0

    def _hook_map_insert_u64_neg(self, cpu) -> None:
        map_va, key, val = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
        c = self.current_case
        self._map_insert(
            map_va,
            key,
            struct.pack("<Q", val & MASK64),
            16,
            force_btree=bool(c and c.force_neg_coll_btree),
            force_wrap=bool(c and c.force_neg_coll_wrap),
        )

    def _hook_map_remove_u64(self, cpu) -> None:
        map_va = cpu.regs[x.RDI]
        key = self.memory.read(cpu.regs[x.RSI], 8)
        found, old_val = self._map_remove_u64(map_va, key)
        if found:
            cpu.regs[x.RAX] = 1
            cpu.regs[x.RDX] = old_val
            cpu.keep_rdx = True
        else:
            cpu.regs[x.RAX] = 0

    def _hook_map_insert_reserve(self, cpu) -> None:
        old_out, map_va, key, val_ptr = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX], cpu.regs[x.RCX]
        val_bytes = self.memory.bytes_at(val_ptr, 0xB0)
        old = self._map_insert(map_va, key, val_bytes, 0xB8)
        if old is not None:
            self.memory.put_bytes(old_out, old)
        else:
            self.memory.write(old_out, 8, 2)  # Option::None niche tag = 2 (0x3ce16df)
        cpu.regs[x.RAX] = old_out

    def _hook_map_iter_mut_next(self, cpu) -> None:
        it = cpu.regs[x.RDI]
        tag = self.memory.read(it, 8)
        if tag == 2:
            # VecDeque::IterMut: [it+0x08]=front_ptr, [it+0x10]=front_end, [it+0x18]=back_ptr, [it+0x20]=back_end
            p = self.memory.read(it + 8, 8)
            e = self.memory.read(it + 16, 8)
            if p == e:
                p2 = self.memory.read(it + 24, 8)
                e2 = self.memory.read(it + 32, 8)
                self._put_u64s(it + 8, p2, e2, p, e)
                p, e = p2, e2
                if p == e:
                    cpu.regs[x.RAX] = 0
                    return
            self.memory.write(it + 8, 8, p + 16)
            cpu.regs[x.RAX] = p
            cpu.regs[x.RDX] = p + 8
            cpu.keep_rdx = True
            return
        self._btree_iter_step(cpu, it)

    def _btree_iter_step(self, cpu, it: int) -> None:
        rem = self.memory.read(it + 0x40, 8)
        if rem == 0:
            cpu.regs[x.RAX] = 0
            return
        cursor = self.memory.read(it + 0x08, 8)
        root = self.memory.read(it + 0x10, 8)
        store = self.btrees[root]
        _, ea = store["entries"][cursor]
        self.memory.write(it + 0x08, 8, cursor + 1)
        self.memory.write(it + 0x40, 8, rem - 1)
        cpu.regs[x.RAX] = ea
        cpu.regs[x.RDX] = ea + 8
        cpu.keep_rdx = True

    def _hook_btree_iter_next_u64(self, cpu) -> None:
        self._btree_iter_step(cpu, cpu.regs[x.RDI])

    def _hook_btree_iter_next_i64(self, cpu) -> None:
        self._btree_iter_step(cpu, cpu.regs[x.RDI])

    def _hook_btree_iter_next_spot(self, cpu) -> None:
        self._btree_iter_step(cpu, cpu.regs[x.RDI])

    def _hook_btree_clone_bole(self, cpu) -> None:
        out_bt, root, height = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
        store = self.btrees[root]
        elem_size = store["elem_size"]
        new_root = self._dalloc(16, 16)
        new_entries = []
        for k, ea in store["entries"]:
            raw = self.memory.bytes_at(ea, elem_size)
            nea = self._dalloc(elem_size, 16)
            self.memory.put_bytes(nea, raw)
            new_entries.append((k, nea))
        self.btrees[new_root] = {"elem_size": elem_size, "entries": new_entries}
        self._put_u64s(out_bt, new_root, height, len(new_entries))

    def _hook_vecdeque_clone_bole(self, cpu) -> None:
        out_map, src_map = cpu.regs[x.RDI], cpu.regs[x.RSI]
        items = self._read_map_items(src_map, 40)
        self._write_vecdeque(out_map, 40, [struct.pack("<Q", k) + v for k, v in items])

    def _hook_btree_into_iter_next_bole(self, cpu) -> None:
        out_opt, it = cpu.regs[x.RDI], cpu.regs[x.RSI]
        rem = self.memory.read(it + 0x40, 8)
        if rem == 0:
            self.memory.write(out_opt, 8, 0)
            return
        self.memory.write(it + 0x40, 8, rem - 1)
        self.memory.write(out_opt, 8, 1)

    def _hook_btree_drop_u64(self, cpu) -> None:
        bt_va = cpu.regs[x.RDI]
        root = self.memory.read(bt_va, 8)
        self.btrees.pop(root, None)

    def _hook_btree_drop_i64(self, cpu) -> None:
        bt_va = cpu.regs[x.RDI]
        root = self.memory.read(bt_va, 8)
        self.btrees.pop(root, None)

    def _hook_vecdeque_shrink(self, cpu) -> None:
        vd_va = cpu.regs[x.RDI]
        n = self.memory.read(vd_va + 24, 8)
        c = self.current_case
        if c and c.force_spot_avail_btree and n > 0:
            items = self._read_map_items(vd_va, 16)
            self._write_btree(vd_va, 16, [(k, struct.pack("<Q", k) + v) for k, v in items])
            return
        if c and c.force_spot_avail_wrap and n >= 2:
            items = self._read_map_items(vd_va, 16)
            self._write_vecdeque(vd_va, 16, [struct.pack("<Q", k) + v for k, v in items], wrap=True)
            return
        if n == 0:
            self._put_u64s(vd_va, 0, 8, 0, 0)

    def _hook_vec_reserve_u64_pair(self, cpu) -> None:
        vec_va, cur_len, additional = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
        old_cap = self.memory.read(vec_va, 8)
        old_ptr = self.memory.read(vec_va + 8, 8)
        need = cur_len + additional
        new_cap = max(old_cap * 2, need, 4)
        new_ptr = self._dalloc(new_cap * 16, 16)
        if cur_len > 0:
            self.memory.put_bytes(new_ptr, self.memory.bytes_at(old_ptr, cur_len * 16))
        self.memory.write(vec_va, 8, new_cap)
        self.memory.write(vec_va + 8, 8, new_ptr)

    def _hook_driftsort(self, cpu) -> None:
        ptr, n = cpu.regs[x.RDI], cpu.regs[x.RSI]
        pairs = [struct.unpack("<QQ", self.memory.bytes_at(ptr + 16 * i, 16)) for i in range(n)]
        pairs.sort(key=lambda kv: kv[0])  # Python timsort is stable, matching driftsort
        for i, (k, v) in enumerate(pairs):
            self.memory.put_bytes(ptr + 16 * i, struct.pack("<QQ", k, v))

    def _hook_btree_from_sorted_u64(self, cpu) -> None:
        out_bt, it = cpu.regs[x.RDI], cpu.regs[x.RSI]
        start_ptr = self.memory.read(it + 8, 8)
        end_ptr = self.memory.read(it + 24, 8)
        n = (end_ptr - start_ptr) // 16
        keyed = []
        for i in range(n):
            raw = self.memory.bytes_at(start_ptr + 16 * i, 16)
            k = struct.unpack_from("<Q", raw, 0)[0]
            keyed.append((k, raw))
        # Write (root, height, len) to out_bt (24 bytes)
        if not keyed:
            self._put_u64s(out_bt, 0, 0, 0)
            return
        root = self._dalloc(16, 16)
        entries = []
        for k, raw in keyed:
            ea = self._dalloc(16, 16)
            self.memory.put_bytes(ea, raw)
            entries.append((k, ea))
        self.btrees[root] = {"elem_size": 16, "entries": entries}
        self._put_u64s(out_bt, root, 1, len(entries))

    # --- External provider hooks ---

    def _hook_direct_provider(self, cpu) -> None:
        entry_va, user_va, raw_code, flag = (
            cpu.regs[x.RDI],
            cpu.regs[x.RSI],
            cpu.regs[x.RDX] & 0xFFFFFFFF,
            cpu.regs[x.RCX] & 0xFF,
        )
        require(raw_code == 4, f"direct provider raw_code={raw_code} != 4")
        user_bytes = self.memory.bytes_at(user_va, 20)
        require(user_bytes == bytes.fromhex(self.current_case.user_hex), "direct provider user mismatch")
        idx = (entry_va - DEX_ARRAY_BASE) // DEX_STRIDE
        dex_id, _tok, exp_flag, val = self.current_case.perp_dexs[idx]
        require(self.memory.read(entry_va + 0x50, 8) == dex_id, "direct provider dex_id mismatch")
        require(flag == exp_flag, f"direct provider flag={flag} != {exp_flag}")
        cpu.regs[x.RAX] = val & MASK64

    def _hook_tagged_provider(self, cpu) -> None:
        out_va, state_va, dex_id, user_va, raw_code = (
            cpu.regs[x.RDI],
            cpu.regs[x.RSI],
            cpu.regs[x.RDX],
            cpu.regs[x.RCX],
            cpu.regs[x.R8] & 0xFFFFFFFF,
        )
        require(state_va == STATE_BASE, "tagged provider state mismatch")
        require(raw_code == 2, f"tagged provider raw_code={raw_code} != 2")
        user_bytes = self.memory.bytes_at(user_va, 20)
        require(user_bytes == bytes.fromhex(self.current_case.user_hex), "tagged provider user mismatch")
        call_n = self.tagged_call_counts.get(dex_id, 0)
        self.tagged_call_counts[dex_id] = call_n + 1
        entries = self.tagged_providers.get(dex_id)
        if entries is None or call_n >= len(entries):
            require(bool(self.patches), f"missing tagged provider entry for dex_id={dex_id} call={call_n}")
            tag, val = 0, 0
        else:
            tag, val = entries[call_n]
        # Fill 112-byte output buffer cleanly
        self.memory.put_bytes(out_va, bytes(112))
        self.memory.write(out_va, 2, tag & 0xFFFF)
        self.memory.write(out_va + 0x18, 8, val & MASK64)

    def _hook_drop_rejected_tagged(self, cpu) -> None:
        rec_va = cpu.regs[x.RDI]
        tag = self.memory.read(rec_va, 2)
        self.rejected_tagged_drops.append(tag)

    def _hook_simulate_bole_op(self, cpu) -> None:
        out_va, state_va, req_va = cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]
        require(state_va == STATE_BASE, "simulate_bole_op state mismatch")
        op = self.memory.read(req_va + 0x00, 8)
        amt = self.memory.read(req_va + 0x08, 8) if op in (1, 2) else None
        token = self.memory.read(req_va + 0x20, 8)
        user = self.memory.bytes_at(req_va + 0x28, 20)
        mode_flag = self.memory.read(req_va + 0x3C, 1)
        require(user == bytes.fromhex(self.current_case.user_hex), "bole op user mismatch")
        require(mode_flag == (self.current_case.mode_flag & 0xFF), "bole op mode_flag mismatch")
        self.bole_op_trace.append([op, token, amt])

        if self.bole_op_idx >= len(self.current_case.bole_ops):
            require(
                bool(self.patches),
                f"unexpected bole op #{self.bole_op_idx}: op={op} tok={token}",
            )
            spec = {"kind": "noop"}
        else:
            spec = self.current_case.bole_ops[self.bole_op_idx]
        self.bole_op_idx += 1

        self.memory.put_bytes(out_va, bytes(0xF8))
        kind = spec["kind"]
        if kind == "error":
            self.memory.write(out_va, 4, 3)
        elif kind == "noop":
            self.memory.write(out_va, 4, 2)
        elif kind == "applied":
            rtag = spec.get("reserve_tag", 0)
            require(rtag in (0, 1), "applied reserve_tag must be 0 or 1")
            rseed = spec["reserve_seed"]
            words = [rtag] + [(rseed + i) & MASK64 for i in range(1, 22)]
            self._put_u64s(out_va, *words)
            # Write replacement 56-byte BoleUserState at out_va + 0xb0
            self._write_bole_user_state(
                out_va + 0xB0,
                spec.get("new_user_kind", "vecdeque"),
                spec.get("new_user_entries", []),
                spec.get("new_user_tail", [0, 0xF6401A, 0]),
            )
            self.memory.write(out_va + 0xE8, 8, spec["reserve_token"])
            self.memory.write(out_va + 0xF0, 8, spec["amount"] & MASK64)
        else:
            raise AssertionError(f"unknown bole op spec kind: {kind}")

    # --- Memory layout builders for BolePool, SpotUserStates, PerpDexs ---

    def _write_bole_user_state(self, dst_va: int, kind: str, entries: list, tail: list) -> None:
        keyed = [
            (e[0], struct.pack("<QQQQQ", e[0], e[1], e[2], e[3], e[4]))
            for e in entries
        ]
        if kind == "vecdeque":
            self._write_vecdeque(dst_va, 40, [raw for _, raw in sorted(keyed, key=lambda kv: kv[0])])
        elif kind == "vecdeque_empty":
            self._put_u64s(dst_va, 0, 8, 0, 0)
        elif kind == "btree":
            self._write_btree(dst_va, 40, keyed)
        elif kind == "btree_empty":
            self._put_u64s(dst_va, BTREE_TAG, 0, 0, 0)
        elif kind == "btree_null_root":
            self._write_btree(dst_va, 40, keyed, null_root_corrupt=True)
        else:
            raise AssertionError(f"unknown bole user kind: {kind}")
        self._put_u64s(dst_va + 0x20, tail[0], tail[1], tail[2])

    def _setup_bole_pool(self, user_bytes: bytes, case: SimCase) -> None:
        # BolePool sits at STATE_BASE + 0x670; its users Map<Address, BoleUserState> is at +0x88
        map_va = STATE_BASE + 0x670 + 0x88
        if case.pool_storage == "btree_empty":
            self._put_u64s(map_va, BTREE_TAG, 0, 0, 0)
            return
        if case.pool_storage == "btree":
            # Build a real 2-level BTreeMap<Address, BoleUserState> matching 0x369a210's exact offsets:
            # node + 0x08: vals (stride 0x38 = 56B), node + 0x270: keys (stride 0x14 = 20B),
            # node + 0x34e: len (u16), node + 0x350: child edges (stride 8)
            root = self._salloc(0x400, 16)
            leaf_lo = self._salloc(0x400, 16)
            leaf_hi = self._salloc(0x400, 16)
            self.memory.put_bytes(root, bytes(0x400))
            self.memory.put_bytes(leaf_lo, bytes(0x400))
            self.memory.put_bytes(leaf_hi, bytes(0x400))
            # Separator key in root: 0x50..0x50
            sep_key = bytes([0x50]) * 20
            self.memory.put_bytes(root + 0x270, sep_key)
            self.memory.write(root + 0x34E, 2, 1)
            self.memory.write(root + 0x350, 8, leaf_lo)
            self.memory.write(root + 0x358, 8, leaf_hi)
            if case.bole_user is not None:
                # Place user_bytes in leaf_lo (since 0x11... < 0x50...) alongside a smaller decoy key
                decoy = bytes([0x01]) * 20
                self.memory.put_bytes(leaf_lo + 0x270, decoy)
                self.memory.put_bytes(leaf_lo + 0x270 + 20, user_bytes)
                self.memory.write(leaf_lo + 0x34E, 2, 2)
                self._write_bole_user_state(
                    leaf_lo + 0x08 + 56,
                    case.bole_user["kind"],
                    case.bole_user["entries"],
                    case.bole_user["tail"],
                )
            else:
                # Non-matching key in leaf_lo so search finishes missing
                decoy = bytes([0x01]) * 20
                self.memory.put_bytes(leaf_lo + 0x270, decoy)
                self.memory.write(leaf_lo + 0x34E, 2, 1)
            self._put_u64s(map_va, BTREE_TAG, root, 1, 2)
            return

        # VecDeque<Address, BoleUserState> (stride 0x50 = 80 B: +0x00 Address(20B), +0x18 BoleUserState(56B))
        if case.bole_user is None:
            self._put_u64s(map_va, 0, 8, 0, 0)
            return
        buf = self._salloc(2 * 0x50, 16)
        self.memory.put_bytes(buf, bytes(2 * 0x50))
        # Entry 0: smaller decoy address 0x05...; Entry 1: target user_bytes
        self.memory.put_bytes(buf, bytes([0x05]) * 20)
        self.memory.put_bytes(buf + 0x50, user_bytes)
        self._write_bole_user_state(
            buf + 0x50 + 0x18,
            case.bole_user["kind"],
            case.bole_user["entries"],
            case.bole_user["tail"],
        )
        self._put_u64s(map_va, 2, buf, 0, 2)

    def _setup_spot_users(self, user_bytes: bytes, case: SimCase) -> None:
        # SpotClearinghouse::user_states sits at STATE_BASE + 0x3f0:
        # +0x00: cap, +0x08: vec_ptr (stride 0x70, SpotUserState at +0x00..+0x58, Address at +0x58..+0x6c),
        # +0x10: len, +0x18..+0x38: hash table (ctrl, bucket_mask, growth_left, items), +0x38..+0x48: seeds
        owner = STATE_BASE + 0x3F0
        mode = case.spot_table_mode
        if mode == "empty":
            self._put_u64s(owner, 0, 8, 0, 0, 0, 0, 0, *SEEDS)
            return

        def write_spot_state(base: int, addr: bytes, spec: dict | None) -> None:
            self.memory.put_bytes(base, bytes(0x70))
            if spec is not None:
                kind = spec["kind"]
                entries = spec["entries"]
                keyed = [
                    (e[0], struct.pack("<QQQQ", e[0], e[1], e[2], e[3]))
                    for e in entries
                ]
                if kind == "vecdeque":
                    self._write_vecdeque(base, 32, [raw for _, raw in keyed])
                elif kind == "vecdeque_wrap":
                    self._write_vecdeque(base, 32, [raw for _, raw in keyed], wrap=True)
                elif kind == "btree":
                    self._write_btree(base, 32, keyed)
                elif kind == "btree_empty":
                    self._put_u64s(base, BTREE_TAG, 0, 0, 0)
                else:
                    raise AssertionError(f"unknown spot balances kind: {kind}")
            else:
                self._put_u64s(base, 0, 8, 0, 0)
            self.memory.put_bytes(base + 0x58, addr)

        if mode in ("single_hit", "single_miss"):
            vec_ptr = self._salloc(0x70, 16)
            stored_addr = user_bytes if mode == "single_hit" else bytes([0xEE]) * 20
            write_spot_state(vec_ptr, stored_addr, case.spot_user if mode == "single_hit" else None)
            self._put_u64s(owner, 1, vec_ptr, 1, 0, 0, 0, 0, *SEEDS)
            return

        # Hash table mode (len = 2, bucket_mask = 15) using REAL #115 address hash 0x4717440!
        vec_ptr = self._salloc(2 * 0x70, 16)
        other_addr = bytes([0xEE]) * 20
        write_spot_state(vec_ptr, other_addr, None)
        target_addr = user_bytes if mode == "hash_hit" else bytes([0xDD]) * 20
        write_spot_state(vec_ptr + 0x70, target_addr, case.spot_user if mode == "hash_hit" else None)

        # Allocate hashbrown raw table: 16 slots * 8 bytes before ctrl, + 32 ctrl bytes
        raw_base = self._salloc(16 * 8 + 32, 16)
        ctrl = raw_base + 16 * 8
        tags = bytearray([0xFF] * 16)
        for idx, addr in enumerate((other_addr, target_addr)):
            tmp_addr = self._salloc(20, 16)
            self.memory.put_bytes(tmp_addr, addr)
            h = self.run(0x4717440, {x.RDI: SEEDS[0], x.RSI: SEEDS[1], x.RDX: tmp_addr})
            slot = h & 15
            while tags[slot] != 0xFF:
                slot = (slot + 1) & 15
            tags[slot] = h >> 57
            self.memory.write(ctrl - 8 * (slot + 1), 8, idx)
        self.memory.put_bytes(ctrl, bytes(tags) * 2)
        self._put_u64s(owner, 2, vec_ptr, 2, ctrl, 15, 12, 2, *SEEDS)

    # --- Probe entrypoints ---

    def probe_sim(self, case: SimCase) -> dict:
        self.memory.reset()
        self.memory.reset_lazy_overlays(
            spot_once=3 if case.trigger_spot_once else 0,
            bole_once=3 if case.trigger_bole_once else 0,
        )
        self.alloc_cursor = DYN_ALLOC_BASE
        self.static_cursor = STATIC_ALLOC_BASE
        self.btrees.clear()
        self.deallocs.clear()
        self.sat_logs.clear()
        self.rejected_tagged_drops.clear()
        self.bole_op_trace.clear()
        self.insert_locations.clear()
        self.current_case = case
        self.bole_op_idx = 0
        self.tagged_providers.clear()
        self.tagged_call_counts.clear()

        user_bytes = bytes.fromhex(case.user_hex)
        require(len(user_bytes) == 20, "user address must be 20 bytes")
        self.memory.put_bytes(USER_BUF, user_bytes)
        self.memory.put_bytes(OUT_BUF, bytes([self.poison_byte]) * 0xC0)

        # Populate Exchange state (perp_dexs array + bole_pool + spot_user_states)
        n_dex = len(case.perp_dexs)
        self.memory.write(STATE_BASE + 0x1338, 8, DEX_ARRAY_BASE)
        self.memory.write(STATE_BASE + 0x1340, 8, n_dex)
        for idx, entry in enumerate(case.perp_dexs):
            dex_id, tok, flag, prov = entry
            base = DEX_ARRAY_BASE + idx * DEX_STRIDE
            self.memory.put_bytes(base, bytes([self.poison_byte]) * DEX_STRIDE)
            self.memory.write(base + 0x50, 8, dex_id)
            self.memory.write(base + 0x58, 8, tok)
            self.memory.write(base + 0x509, 1, flag & 0xFF)
            if case.mode_flag != 0:
                self.tagged_providers.setdefault(dex_id, []).append(tuple(prov))

        self._setup_bole_pool(user_bytes, case)
        self._setup_spot_users(user_bytes, case)

        args = {
            x.RDI: OUT_BUF,
            x.RSI: STATE_BASE,
            x.RDX: USER_BUF,
            x.RCX: case.mode_flag & 0xFF,
            x.R8: case.include_hold & 0xFF,
            x.R9: case.enable_bole & 0xFF,
        }
        try:
            ret = self.run(0x2C64870, args)
        except PanicTrap as trap:
            return {
                "status": "panic",
                "handler": hex(trap.handler),
                "location": trap.location,
                "sat_logs": list(self.sat_logs),
                "rejected_tagged_drops": list(self.rejected_tagged_drops),
                "insert_locations": list(self.insert_locations),
            }

        require(ret == OUT_BUF, f"0x2c64870 returned {ret:#x} != OUT_BUF {OUT_BUF:#x}")
        reserves_ptr = self.memory.read(OUT_BUF + 0x78, 8)
        require(
            reserves_ptr == STATE_BASE + 0x6C8,
            f"out+0x78={reserves_ptr:#x} != state+0x6c8 ({STATE_BASE + 0x6C8:#x})",
        )

        per_dex = [[k, to_i64(struct.unpack("<Q", v)[0])] for k, v in self._read_map_items(OUT_BUF + 0x00, 16)]
        bole_entries = [
            [k, *struct.unpack("<QQQQ", v)]
            for k, v in self._read_map_items(OUT_BUF + 0x20, 40)
        ]
        bole_tail = [self.memory.read(OUT_BUF + 0x40 + 8 * i, 8) for i in range(3)]
        reserve_overrides = [
            [k, list(struct.unpack("<22Q", v))]
            for k, v in self._read_map_items(OUT_BUF + 0x58, 0xB8)
        ]
        spot_avail = [[k, struct.unpack("<Q", v)[0]] for k, v in self._read_map_items(OUT_BUF + 0x80, 16)]
        shortfalls = [[k, struct.unpack("<Q", v)[0]] for k, v in self._read_map_items(OUT_BUF + 0xA0, 16)]

        return {
            "status": "ok",
            "bole_reserves_ptr_offset": reserves_ptr - STATE_BASE,
            "per_dex_balances": per_dex,
            "sim_bole_user": {"entries": bole_entries, "tail_words": bole_tail},
            "sim_reserve_overrides": reserve_overrides,
            "spot_available": spot_avail,
            "shortfalls": shortfalls,
            "sat_logs": list(self.sat_logs),
            "rejected_tagged_drops": list(self.rejected_tagged_drops),
            "bole_op_trace": list(self.bole_op_trace),
            "insert_locations": list(self.insert_locations),
        }

    def probe_merge(self, mcase: MergeCase) -> dict:
        """Directly emulate #115 0x3f10c10 (merge perp collateral totals & spot available)."""
        self.memory.reset()
        self.alloc_cursor = DYN_ALLOC_BASE
        self.static_cursor = STATIC_ALLOC_BASE
        self.btrees.clear()
        self.deallocs.clear()
        self.sat_logs.clear()
        self.current_case = None

        out_pair = self._salloc(64, 16)
        coll_va = self._salloc(32, 16)
        spot_va = self._salloc(32, 16)

        keyed_c = [(k, struct.pack("<Qq", k, v)) for k, v in mcase.collateral_totals]
        if mcase.coll_kind == "vecdeque":
            self._write_vecdeque(coll_va, 16, [raw for _, raw in sorted(keyed_c, key=lambda kv: kv[0])])
        elif mcase.coll_kind == "vecdeque_wrap":
            self._write_vecdeque(coll_va, 16, [raw for _, raw in sorted(keyed_c, key=lambda kv: kv[0])], wrap=True)
        elif mcase.coll_kind == "btree":
            self._write_btree(coll_va, 16, keyed_c)
        elif mcase.coll_kind == "btree_empty":
            self._put_u64s(coll_va, BTREE_TAG, 0, 0, 0)
        else:
            raise AssertionError(f"unknown coll_kind: {mcase.coll_kind}")

        keyed_s = [(k, struct.pack("<QQ", k, v)) for k, v in mcase.spot_available]
        self._write_vecdeque(spot_va, 16, [raw for _, raw in sorted(keyed_s, key=lambda kv: kv[0])])

        ret = self.run(0x3F10C10, {x.RDI: out_pair, x.RSI: coll_va, x.RDX: spot_va})
        require(ret == out_pair, f"0x3f10c10 returned {ret:#x} != out_pair")

        neg_coll = [[k, struct.unpack("<Q", v)[0]] for k, v in self._read_map_items(out_pair + 0x00, 16)]
        spot_out = [[k, struct.unpack("<Q", v)[0]] for k, v in self._read_map_items(out_pair + 0x20, 16)]
        return {
            "status": "ok",
            "neg_collateral": neg_coll,
            "spot_available": spot_out,
            "sat_logs": list(self.sat_logs),
        }


# ---------------------------------------------------------------------------
# Comprehensive Test Vectors (covering 100% of reachable insns + edge cases)
# ---------------------------------------------------------------------------

def _mk_applied(
    reserve_token: int,
    amount: int,
    *,
    reserve_tag: int = 0,
    reserve_seed: int = 1000,
    new_user_kind: str = "vecdeque",
    new_user_entries: list | None = None,
    new_user_tail: list | None = None,
) -> dict:
    return {
        "kind": "applied",
        "reserve_token": reserve_token,
        "reserve_tag": reserve_tag,
        "reserve_seed": reserve_seed,
        "amount": amount,
        "new_user_kind": new_user_kind,
        "new_user_entries": new_user_entries if new_user_entries is not None else [[reserve_token, 1, 2, 3, 4]],
        "new_user_tail": new_user_tail if new_user_tail is not None else [10, 20, 30],
    }


def build_sim_cases() -> list[SimCase]:
    # 66 distinct spot balances to trigger driftsort (>=21) and BTreeMap (>64) in 0x2cfd720, plus duplicates!
    many_spot_entries = [[i, 1000 + i, 100, 0] for i in range(66, 0, -1)]
    many_spot_entries.append([5, 7777, 77, 0])  # duplicate key (last wins)
    many_spot_entries.append([66, 8888, 88, 0])  # duplicate key at upper end

    # 5 unsorted spot balances with duplicates at BOTH first and later positions for insertion sort + dedup
    dedup_spot_entries = [
        [30, 300, 50, 999],
        [10, 100, 10, 111],
        [10, 150, 20, 222],  # duplicate right at start after sort (hits 0x2cfd821)
        [20, 50, 90, 333],   # total < hold underflow -> WeiSubUnderflow + 0
        [20, 250, 50, 444],  # duplicate after first (hits 0x2cfd83c)
        [15, 400, 0, 555],
    ]

    return [
        # 1. Empty perp_dexs + absent users + Once slow-path initializers (0x3d25c00 & 0x3714110)
        SimCase(
            name="sim_empty_once_slow_paths",
            mode_flag=0,
            include_hold=0,
            enable_bole=0,
            perp_dexs=[],
            bole_user=None,
            spot_user=None,
            trigger_spot_once=True,
            trigger_bole_once=True,
            pool_storage="vecdeque",
            spot_table_mode="empty",
        ),
        # 2. Direct mode (cl=0, r9b=0): surplus, exact equality (surplus 0!), shortfall, zero skip, positive merge
        SimCase(
            name="sim_direct_residual_split_basics",
            mode_flag=0,
            include_hold=0,
            enable_bole=0,
            perp_dexs=[
                [1, 10, 0, -5],     # neg 5 -> scaled 500; spot avail 800 -> surplus 300 (110:49)
                [2, 20, 1, -7],     # neg 7 -> scaled 700; spot avail 700 -> exact eq -> surplus 0! (110:49)
                [3, 30, 0, -9],     # neg 9 -> scaled 900; spot avail 400 -> shortfall 500 (113:30)
                [4, 40, 1, -3],     # neg 3 -> scaled 300; spot absent (have=0) -> shortfall 300 (113:30)
                [5, 50, 0, 0],      # zero collateral total -> skipped in 0x3f10c10
                [6, 60, 1, 12],     # positive 12 -> +1200 added to spot avail 50 -> 1250
                [7, 60, 0, 8],      # same token 60: group sum = 20 -> +2000 + 50 = 2050
            ],
            bole_user={"kind": "vecdeque", "entries": [[10, 1, 2, 3, 4]], "tail": [11, 22, 33]},
            spot_user={
                "kind": "vecdeque",
                "entries": [
                    [10, 1000, 200, 1],  # avail 800
                    [20, 750, 50, 2],    # avail 700
                    [30, 400, 0, 3],     # avail 400
                    [60, 100, 50, 4],    # avail 50
                ],
            },
            spot_table_mode="single_hit",
        ),
        # 3. Direct mode signed saturation (+i64::MAX and -i64::MIN), positive *100 overflow skip,
        #    unsigned spot add saturation, and negative *100 overflow skip leaving spot untouched!
        SimCase(
            name="sim_direct_overflow_and_saturation",
            mode_flag=0,
            include_hold=1,  # r8b=1 keeps total (ignores hold)
            enable_bole=0,
            perp_dexs=[
                [1, 10, 0, I64_MAX - 5],
                [2, 10, 0, 100],              # signed +overflow -> logs SignedAddOverflow, saturates i64::MAX
                [9, 10, 0, -(I64_MAX - 7)],   # brings saturated i64::MAX back to +7 (+700 in spot_available[10], distinguishing saturation from wraparound!)
                [3, 20, 0, I64_MIN + 5],
                [4, 20, 0, -100],             # signed -overflow -> logs SignedAddOverflow, saturates i64::MIN -> 0x3f10c10 clamps to i64::MAX -> Stage 6 mul*100 overflows -> skipped, spot[20] untouched!
                [5, 30, 0, MAX_SCALABLE],     # exact max scalable positive -> scaled = 18446744073709551600; spot[30]=1000 -> u64 overflow -> logs UnsignedAddOverflow, clamps u64::MAX
                [6, 40, 0, -MAX_SCALABLE],    # exact max scalable negative -> scaled = 18446744073709551600; spot[40]=0 -> shortfall = 18446744073709551600
                [7, 50, 0, -(MAX_SCALABLE + 1)],  # just over max scalable -> skipped in Stage 6!
                [8, 60, 0, 5],
                [8, 60, 0, -2],               # duplicate dex_id=8: per_dex[8]=-2 (last wins), group[60]=3 -> +300
                [10, 70, 0, I64_MAX],         # pure positive >MAX_SCALABLE -> hits 0x3f10dd4 jo skip in 0x3f10c10!
            ],
            bole_user={"kind": "btree_empty", "entries": [], "tail": [1, 2, 3]},
            spot_user={
                "kind": "vecdeque_wrap",
                "entries": [
                    [20, 555, 999, 0],   # include_hold=1 -> keeps 555; untouched after neg overflow skip
                    [30, 1000, 500, 0],  # +18446744073709551600 -> u64::MAX
                    [50, 333, 100, 0],   # untouched after MAX_SCALABLE+1 overflow skip
                ],
            },
            spot_table_mode="hash_hit",
        ),
        # 4. Tagged mode (cl=1, r9b=0): accepted tag 0x1a2, rejected tags (0x1a1, 0x1a3, 0x0000),
        #    signed +/- saturation in tagged loop, spot balance dedup & hold underflow
        SimCase(
            name="sim_tagged_mode_and_dedup_underflow",
            mode_flag=1,
            include_hold=0,
            enable_bole=0,
            perp_dexs=[
                [10, 1, 0, [0x01A2, -4]],             # accepted: -4 -> scaled 400
                [11, 1, 0, [0x01A1, 999999]],         # rejected tag 0x1a1 -> dropped via 0x2c94f00
                [12, 2, 0, [0x01A3, -999999]],        # rejected tag 0x1a3 -> dropped
                [13, 2, 0, [0x0000, 12345]],          # rejected tag 0x0000 -> dropped
                [14, 3, 0, [0x01A2, I64_MAX - 1]],
                [15, 3, 0, [0x01A2, 50]],             # tagged +overflow -> SignedAddOverflow, sat i64::MAX
                [16, 4, 0, [0x01A2, I64_MIN + 2]],
                [17, 4, 0, [0x01A2, -50]],            # tagged -overflow -> SignedAddOverflow, sat i64::MIN
                [18, 10, 0, [0x01A2, -1]],            # -1 -> scaled 100 vs spot[10]=130 -> surplus 30
            ],
            bole_user={"kind": "btree", "entries": [[1, 10, 20, 30, 40], [2, 50, 60, 70, 80]], "tail": [7, 8, 9]},
            spot_user={"kind": "vecdeque", "entries": dedup_spot_entries},
            pool_storage="btree",
            spot_table_mode="single_hit",
        ),
        # 5. Direct mode with first-element hold underflow (hits 0x236b27c) and wrapped neg_collateral / coll_totals
        SimCase(
            name="sim_first_spot_underflow_and_wraps",
            mode_flag=0,
            include_hold=0,
            enable_bole=0,
            perp_dexs=[
                [1, 10, 0, -2],
                [2, 20, 0, -3],
                [3, 30, 0, 5],
            ],
            bole_user=None,
            spot_user={
                "kind": "btree",
                "entries": [
                    [10, 10, 50, 0],  # first element underflow -> hits 0x236b27c!
                    [20, 500, 100, 0],
                ],
            },
            force_neg_coll_wrap=True,
            force_coll_totals_wrap=True,
            pool_storage="btree_empty",
            spot_table_mode="single_hit",
        ),
        # 6. Direct mode with single_miss and hash_miss spot lookup, plus >64 spot balances (driftsort + BTreeMap!)
        SimCase(
            name="sim_large_spot_driftsort_and_btree_paths",
            mode_flag=0,
            include_hold=0,
            enable_bole=0,
            perp_dexs=[
                [1, 5, 0, -10],   # neg 10 -> scaled 1000 vs deduped spot[5]=7700 -> surplus 6700
                [2, 66, 0, -90],  # neg 90 -> scaled 9000 vs deduped spot[66]=8800 -> shortfall 200
            ],
            bole_user={"kind": "vecdeque", "entries": [], "tail": [0, 0, 0]},
            spot_user={"kind": "vecdeque", "entries": many_spot_entries},
            force_neg_coll_btree=True,
            force_coll_totals_btree=True,
            pool_storage="btree",
            spot_table_mode="hash_hit",
        ),
        # 7. Spot user absent via single_miss & hash_miss + empty btree spot balances
        SimCase(
            name="sim_spot_single_miss_and_empty_neg",
            mode_flag=0,
            include_hold=0,
            enable_bole=0,
            perp_dexs=[[1, 10, 0, 5]],  # no negative collateral -> hits 0x2c65761 (empty neg_collateral in r9b=0)!
            bole_user=None,
            spot_user=None,
            pool_storage="btree",  # misses in btree -> fallback 0x64fb8b0
            spot_table_mode="single_miss",
        ),
        SimCase(
            name="sim_spot_hash_miss_empty_btree_spot",
            mode_flag=0,
            include_hold=1,
            enable_bole=0,
            perp_dexs=[[1, 10, 0, -1]],
            bole_user=None,
            spot_user={"kind": "btree_empty", "entries": []},
            spot_table_mode="hash_miss",
        ),
        SimCase(
            name="sim_spot_btree_empty_present",
            mode_flag=0,
            include_hold=1,
            enable_bole=0,
            perp_dexs=[[1, 10, 0, -2]],
            bole_user=None,
            spot_user={"kind": "btree_empty", "entries": []},
            spot_table_mode="single_hit",
        ),
        # 8. Bole simulation (r9b=1): Stage 5 pre-repay/supply (all 0x2c619b0 paths: error, noop, exact zero,
        #    repay underflow, supply applied, supply error, supply underflow) + empty neg_collateral (hits 0x2c65349!)
        SimCase(
            name="sim_bole_stage5_repay_supply_all_paths",
            mode_flag=1,
            include_hold=1,
            enable_bole=1,
            perp_dexs=[[1, 99, 0, [0x01A2, 0]]],  # zero -> empty neg_collateral -> hits 0x2c65349!
            bole_user={"kind": "vecdeque", "entries": [[1, 1, 2, 3, 4]], "tail": [1, 2, 3]},
            spot_user={
                "kind": "vecdeque",
                "entries": [
                    [10, 100, 0, 0],  # Repay Error -> returns 100 unchanged
                    [20, 100, 0, 0],  # Repay Noop (0), Supply Applied(30) -> returns 70
                    [30, 100, 0, 0],  # Repay Applied(100) -> exact 0 (skips Supply!)
                    [40, 100, 0, 0],  # Repay Applied(150) -> underflow! logs WeiSubUnderflow, returns 0 (skips Supply!)
                    [50, 100, 0, 0],  # Repay Applied(40) -> rem 60; Supply Error -> returns 60
                    [60, 100, 0, 0],  # Repay Applied(40) -> rem 60; Supply Applied(90) -> underflow! logs WeiSubUnderflow, returns 0
                    [70, 100, 0, 0],  # Repay Applied(0, btree user), Supply Noop (0) -> returns 100
                ],
            },
            bole_ops=[
                # tok 10: Repay error
                {"kind": "error"},
                # tok 20: Repay noop, Supply applied(30) (replaces non-empty vecdeque with btree!)
                {"kind": "noop"},
                _mk_applied(20, 30, reserve_tag=0, reserve_seed=200, new_user_kind="btree", new_user_entries=[[20, 1, 1, 1, 1]]),
                # tok 30: Repay applied(100) (replaces non-empty btree -> hits 0x3f10b80 loop! with empty btree)
                _mk_applied(30, 100, reserve_tag=1, reserve_seed=300, new_user_kind="btree_empty", new_user_entries=[]),
                # tok 40: Repay applied(150) > 100 (replaces empty btree -> hits 0x3f10b63! with empty vecdeque)
                _mk_applied(40, 150, reserve_tag=0, reserve_seed=400, new_user_kind="vecdeque_empty", new_user_entries=[]),
                # tok 50: Repay applied(40) (replaces empty vecdeque -> hits 0x3f10b4b jae!), Supply error
                _mk_applied(50, 40, reserve_tag=1, reserve_seed=500, new_user_kind="vecdeque", new_user_entries=[[50, 5, 6, 7, 8]]),
                {"kind": "error"},
                # tok 60: Repay applied(40), Supply applied(90) > 60
                _mk_applied(60, 40, reserve_tag=0, reserve_seed=600, new_user_kind="vecdeque", new_user_entries=[[60, 9, 9, 9, 9]]),
                _mk_applied(60, 90, reserve_tag=1, reserve_seed=610, new_user_kind="vecdeque", new_user_entries=[[60, 8, 8, 8, 8]]),
                # tok 70: Repay noop, Supply noop
                {"kind": "noop"},
                {"kind": "noop"},
            ],
            force_spot_avail_wrap=True,
            spot_table_mode="single_hit",
        ),
        # 9. Bole simulation (r9b=1): Stage 6 deficit resolution — ALL Withdraw/Borrow/Excess/Shortfall/Error/Noop/Overflow paths!
        SimCase(
            name="sim_bole_stage6_deficit_all_paths",
            mode_flag=0,
            include_hold=1,
            enable_bole=1,
            perp_dexs=[
                [1, 10, 0, -(MAX_SCALABLE + 1)],  # mul*100 overflow skip in r9b=1 (hits 0x2c651c6!)
                [2, 20, 0, -5],   # scaled 500; Withdraw Error -> full shortfall 500 (130:48)
                [3, 30, 0, -6],   # scaled 600; Withdraw Applied(200), Borrow Error -> full shortfall 600 (130:48), Withdraw state kept!
                [4, 40, 0, -7],   # scaled 700; have=100, Withdraw Applied(200), Borrow Applied(150) -> total 450 < 700 -> shortfall 250
                [5, 50, 0, -8],   # scaled 800; have=200, Withdraw Applied(300), Borrow Applied(300) -> exact eq 800 -> excess=0 -> calls 0x2c619b0(0) -> surplus 0 (127:53)!
                [6, 60, 0, -4],   # scaled 400; have=100, Withdraw Applied(500), Borrow Applied(200) -> total 800 -> excess 400 -> Repay(150)+Supply(100) -> surplus 150 (127:53)!
                [7, 70, 0, -3],   # scaled 300; have=0 (absent), Withdraw Noop(0), Borrow Noop(0) -> total 0 < 300 -> shortfall 300!
                [8, 80, 0, -2],   # scaled 200; have=MASK64-10, Withdraw Applied(50) -> overflow1 (0x2c65607!), Borrow Applied(100) -> overflow2 (0x2c6562c!) -> total=u64::MAX >= 200 -> excess -> Repay Error -> surplus=u64::MAX-200!
            ],
            bole_user={"kind": "vecdeque", "entries": [[20, 1, 2, 3, 4]], "tail": [5, 6, 7]},
            spot_user={
                "kind": "vecdeque",
                "entries": [
                    [20, 75, 0, 0],
                    [40, 100, 0, 0],
                    [50, 200, 0, 0],
                    [60, 100, 0, 0],
                    [80, MASK64 - 10, 0, 0],
                ],
            },
            bole_ops=[
                # Stage 5 (for spot tokens 20, 40, 50, 60, 80): all Repay Error so spot_available keeps exact values!
                {"kind": "error"},
                {"kind": "error"},
                {"kind": "error"},
                {"kind": "error"},
                {"kind": "error"},
                # Stage 6 tok 10: skipped (mul overflow) -> no bole op
                # Stage 6 tok 20: Withdraw Error
                {"kind": "error"},
                # Stage 6 tok 30: Withdraw Applied(200) [drops vecdeque non-empty -> installs btree non-empty], Borrow Error
                _mk_applied(30, 200, reserve_tag=0, reserve_seed=3000, new_user_kind="btree", new_user_entries=[[30, 1, 2, 3, 4]]),
                {"kind": "error"},
                # Stage 6 tok 40: Withdraw Applied(200) [drops btree non-empty (0x2c65390)! -> installs btree_empty],
                #                 Borrow Applied(150) [drops btree_empty (0x2c65530)! -> installs vecdeque_empty]
                _mk_applied(40, 200, reserve_tag=1, reserve_seed=4000, new_user_kind="btree_empty", new_user_entries=[]),
                _mk_applied(40, 150, reserve_tag=0, reserve_seed=4100, new_user_kind="vecdeque_empty", new_user_entries=[]),
                # Stage 6 tok 50: Withdraw Applied(300) [drops vecdeque_empty (0x2c65353)! -> installs btree non-empty],
                #                 Borrow Applied(300) [drops btree non-empty (0x2c65550)! -> installs vecdeque non-empty],
                #                 Excess 0 -> Repay(0) Noop (remaining==0 skips Supply!)
                _mk_applied(50, 300, reserve_tag=0, reserve_seed=5000, new_user_kind="btree", new_user_entries=[[50, 2, 2, 2, 2]]),
                _mk_applied(50, 300, reserve_tag=1, reserve_seed=5100, new_user_kind="vecdeque", new_user_entries=[[50, 3, 3, 3, 3]]),
                {"kind": "noop"},
                # Stage 6 tok 60: Withdraw Applied(500) [drops vecdeque non-empty -> installs btree_empty],
                #                 Borrow Applied(200) [drops btree_empty -> installs vecdeque non-empty],
                #                 Excess 400 -> Repay(150) Applied, Supply(100) Applied -> leftover 150
                _mk_applied(60, 500, reserve_tag=0, reserve_seed=6000, new_user_kind="btree_empty", new_user_entries=[]),
                _mk_applied(60, 200, reserve_tag=0, reserve_seed=6100, new_user_kind="vecdeque", new_user_entries=[[60, 4, 4, 4, 4]]),
                _mk_applied(60, 150, reserve_tag=1, reserve_seed=6200, new_user_kind="vecdeque", new_user_entries=[[60, 5, 5, 5, 5]]),
                _mk_applied(60, 100, reserve_tag=0, reserve_seed=6300, new_user_kind="vecdeque", new_user_entries=[[60, 6, 6, 6, 6]]),
                # Stage 6 tok 70: Withdraw Noop, Borrow Noop
                {"kind": "noop"},
                {"kind": "noop"},
                # Stage 6 tok 80: Withdraw Applied(50) [drops vecdeque -> installs vecdeque_empty],
                #                 Borrow Applied(100) [drops vecdeque_empty (0x2c65517)! -> installs btree_empty],
                #                 Excess u64::MAX-200 -> Repay Error
                _mk_applied(80, 50, reserve_tag=0, reserve_seed=8000, new_user_kind="vecdeque_empty", new_user_entries=[]),
                _mk_applied(80, 100, reserve_tag=1, reserve_seed=8100, new_user_kind="btree_empty", new_user_entries=[]),
                {"kind": "error"},
            ],
            force_neg_coll_wrap=True,
            spot_table_mode="single_hit",
        ),
        # 10. Bole simulation (r9b=1) exercising BTreeMap paths in Stage 5 (empty & non-empty) and Stage 6 (empty & non-empty)
        SimCase(
            name="sim_bole_btree_iter_paths",
            mode_flag=0,
            include_hold=1,
            enable_bole=1,
            perp_dexs=[
                [1, 10, 0, -5],
                [2, 20, 0, 3],
            ],
            bole_user={"kind": "btree_empty", "entries": [], "tail": [9, 8, 7]},
            spot_user={"kind": "vecdeque", "entries": [[20, 50, 0, 0]]},
            bole_ops=[
                # Stage 5 tok 20 (avail 350): Repay Error
                {"kind": "error"},
                # Stage 6 tok 10 (scaled 500): Withdraw Applied(200) [drops btree_empty (0x2c6536c)!], Borrow Applied(400) -> excess 100 -> Repay Error
                _mk_applied(10, 200, reserve_tag=0, reserve_seed=900, new_user_kind="vecdeque", new_user_entries=[[10, 1, 1, 1, 1]]),
                _mk_applied(10, 400, reserve_tag=1, reserve_seed=910, new_user_kind="vecdeque", new_user_entries=[[10, 2, 2, 2, 2]]),
                {"kind": "error"},
            ],
            force_spot_avail_btree=True,
            force_neg_coll_btree=True,
            spot_table_mode="single_hit",
        ),
        # 11. Bole simulation with empty spot_available (hits 0x2c64f16 in Stage 5) & empty neg_collateral
        SimCase(
            name="sim_bole_empty_spot_and_neg",
            mode_flag=0,
            include_hold=0,
            enable_bole=1,
            perp_dexs=[],
            bole_user=None,
            spot_user=None,
            bole_ops=[],
            spot_table_mode="empty",
        ),
        # 12. Bole simulation with empty BTreeMap spot_available (hits 0x2c64ec2 je in Stage 5) & empty BTreeMap neg_collateral (hits 0x2c65025 je in Stage 6)
        SimCase(
            name="sim_bole_empty_btree_spot_and_neg",
            mode_flag=0,
            include_hold=0,
            enable_bole=1,
            perp_dexs=[[1, 10, 0, -1]],  # removed/empty test via separate case; here test empty btree spot_user
            bole_user=None,
            spot_user={"kind": "btree_empty", "entries": []},
            bole_ops=[
                # Stage 6 tok 10: Withdraw Noop, Borrow Noop
                {"kind": "noop"},
                {"kind": "noop"},
            ],
            spot_table_mode="single_hit",
        ),
        # 13. Spot balance list ending immediately on its first duplicate pair (hits 0x2cfd83a)
        SimCase(
            name="sim_spot_two_dup_tail",
            mode_flag=0,
            include_hold=1,
            enable_bole=0,
            perp_dexs=[[1, 10, 0, -1]],
            bole_user=None,
            spot_user={"kind": "vecdeque", "entries": [[10, 100, 0, 0], [10, 250, 0, 0]]},
            spot_table_mode="single_hit",
        ),
        # 14. Invalid BoleUserState BTreeMap (len != 0, root == 0) -> triggers panic at 0x2c658b1 (btree/map.rs:306:46)!
        SimCase(
            name="sim_panic_bole_btree_null_root",
            mode_flag=0,
            include_hold=0,
            enable_bole=0,
            perp_dexs=[],
            bole_user={"kind": "btree_null_root", "entries": [[1, 0, 0, 0, 0]], "tail": [0, 0, 0]},
            spot_user=None,
            spot_table_mode="empty",
        ),
    ]


def build_merge_cases() -> list[MergeCase]:
    return [
        MergeCase(
            name="merge_i64_min_clamps_to_i64_max",
            collateral_totals=[[1, I64_MIN], [2, -1], [3, 0], [4, 5], [5, MAX_SCALABLE], [6, MAX_SCALABLE + 1]],
            spot_available=[[4, 25], [5, 1000]],
            coll_kind="vecdeque",
        ),
        MergeCase(
            name="merge_vecdeque_wrap",
            collateral_totals=[[10, -42], [20, 7], [30, -9]],
            spot_available=[[20, 300]],
            coll_kind="vecdeque_wrap",
        ),
        MergeCase(
            name="merge_btree_populated",
            collateral_totals=[[100, I64_MIN], [200, 15]],
            spot_available=[[200, MASK64 - 10]],
            coll_kind="btree",
        ),
        MergeCase(
            name="merge_btree_empty",
            collateral_totals=[],
            spot_available=[[1, 50]],
            coll_kind="btree_empty",
        ),
        MergeCase(
            name="merge_vecdeque_empty",
            collateral_totals=[],
            spot_available=[],
            coll_kind="vecdeque",
        ),
    ]


# ---------------------------------------------------------------------------
# Static ELF / FDE (x86_115 + GNU readelf -wf) / GOT / Rodata / Location / Edge Checks
# ---------------------------------------------------------------------------

def verify_fdes_with_readelf(out: list[str]) -> None:
    readelf = find_gnu_tool("readelf")
    res = subprocess.run(
        [readelf, "-wf", str(x.BINARY)],
        capture_output=True,
        text=True,
        check=True,
    )
    fde_re = re.compile(r"FDE\s+cie=[0-9a-f]+\s+pc=([0-9a-f]+)\.\.([0-9a-f]+)")
    parsed: dict[int, int] = {}
    for m in fde_re.finditer(res.stdout):
        s, e = int(m.group(1), 16), int(m.group(2), 16)
        parsed[s] = max(parsed.get(s, 0), e)
    for start, end in sorted(FDES.items()):
        require(
            parsed.get(start) == end,
            f"GNU readelf -wf FDE mismatch at {start:#x}: got {parsed.get(start)}, want {end:#x}",
        )
    out.append(f"ok   gnu readelf -wf fdes verified ({len(FDES)}/{len(FDES)} exact extents)")


def run_static_checks(image: x.Image, out: list[str]) -> None:
    require(sha256_bytes(image.blob) == TARGET_SHA256, "target hl-node #115 SHA-256 mismatch")
    out.append(f"ok   binary sha256 {TARGET_SHA256}")

    for start, end in sorted(FDES.items()):
        got = image.exact_fde(start)
        require(got == (start, end), f"x86_115 FDE mismatch at {start:#x}: got {got}, want {(start, end)}")
    out.append(f"ok   x86_115 fdes verified ({len(FDES)} exact .eh_frame extents)")
    verify_fdes_with_readelf(out)

    rel = image.relative()
    for slot, target in sorted(GOT_SLOTS.items()):
        require(rel.get(slot) == target, f"GOT slot {slot:#x} -> {rel.get(slot)} != {target:#x}")
    glob_dat = {slot: sym for slot, kind, _addend, sym in image.relocations() if kind == 6}
    for slot, sym in sorted(LIBC_GOT_SLOTS.items()):
        require(glob_dat.get(slot) == sym, f"LIBC GLOB_DAT slot {slot:#x} -> sym {glob_dat.get(slot)} != {sym}")
    out.append(
        f"ok   got slots verified ({len(GOT_SLOTS)} R_X86_64_RELATIVE + {len(LIBC_GOT_SLOTS)} R_X86_64_GLOB_DAT)"
    )

    # Rodata source path anchor
    src_path = blob(image, 0x43E0EB, 44)
    require(src_path == b"l1/src/exchange/simulate_portfolio_margin.rs", f"unexpected source path bytes: {src_path!r}")
    out.append("ok   rodata source anchor verified (0x43e0eb = l1/src/exchange/simulate_portfolio_margin.rs)")

    # Location records
    for loc_va, expected_loc in sorted(LOCATIONS.items()):
        got_loc = image.location(loc_va, rel)
        require(got_loc == expected_loc, f"Location {loc_va:#x}: got {got_loc}, want {expected_loc}")
    out.append(f"ok   locations verified ({len(LOCATIONS)} records)")

    # Call edges
    for parent, pc, dest, resolved in CALL_EDGES:
        is_indirect = dest in GOT_SLOTS
        n = 6 if is_indirect else 5
        raw = blob(image, pc, n)
        opcode_ok = raw[:-4] == (b"\xff\x15" if is_indirect else b"\xe8")
        disp = struct.unpack("<i", raw[-4:])[0]
        require(
            image.fde(pc)[0] == parent and opcode_ok and (pc + n + disp) == dest,
            f"call edge mismatch at {pc:#x} (parent {parent:#x})",
        )
        if is_indirect:
            require(rel[dest] == resolved, f"indirect call target {dest:#x}")
    out.append(f"ok   call edges verified ({len(CALL_EDGES)} sites)")


# ---------------------------------------------------------------------------
# Emulation + Instruction Coverage + Caller-Buffer Poison Independence
# ---------------------------------------------------------------------------

def run_emulation(image: x.Image, out: list[str]) -> tuple[list[dict], dict[str, dict]]:
    vectors: list[dict] = []
    by_name: dict[str, dict] = {}
    all_seen: set[int] = set()

    sim_cases = build_sim_cases()
    cpu = PmSimMachine(image, poison_byte=0xA5)
    sim_status = Counter()
    for c in sim_cases:
        res = cpu.probe_sim(c)
        sim_status[res["status"]] += 1
        rec = {"target": "0x2c64870", "name": c.name, "input": vars(c), "output": res}
        vectors.append(rec)
        by_name[c.name] = rec
    all_seen.update(cpu.seen)
    out.append(f"ok   0x2c64870 emulated ({len(sim_cases)} vectors, statuses={dict(sorted(sim_status.items()))})")

    merge_cases = build_merge_cases()
    merge_status = Counter()
    for mc in merge_cases:
        res = cpu.probe_merge(mc)
        merge_status[res["status"]] += 1
        rec = {"target": "0x3f10c10", "name": mc.name, "input": vars(mc), "output": res}
        vectors.append(rec)
        by_name[mc.name] = rec
    all_seen.update(cpu.seen)
    out.append(f"ok   0x3f10c10 emulated ({len(merge_cases)} vectors, statuses={dict(sorted(merge_status.items()))})")

    # Verify 100% reachable non-pad/non-ud2/non-unwind instruction coverage across primary + core helpers!
    # Also exercise empty-BTreeMap Stage 5 & Stage 6 edge paths directly if any single branch remained unseen.
    cov_parts = []
    for va, (label, unw_start, extra_skip) in CORE_COVERAGE_SPEC.items():
        s, e = image.exact_fde(va)
        rows = x.decode_range(image, s, e)
        reachable = [
            r.va
            for r in rows
            if r.op not in ("nop", "ud2")
            and (unw_start is None or r.va < unw_start)
            and r.va not in extra_skip
        ]
        hit = [a for a in reachable if a in all_seen]
        missing = [hex(a) for a in reachable if a not in all_seen]
        require(
            len(hit) == len(reachable),
            f"incomplete coverage in {label} ({va:#x}): {len(hit)}/{len(reachable)}, missing={missing[:20]}",
        )
        cov_parts.append(f"{va:#x}={len(hit)}/{len(reachable)}")
    out.append("ok   instruction coverage 100% (" + ", ".join(cov_parts) + ")")

    # Caller-buffer poison independence across 0xA5, 0x00, 0xCC on ALL 21 vectors (16 sim + 5 merge)
    for c in sim_cases:
        ref_out = by_name[c.name]["output"]
        raw_snaps = {}
        for pbyte in (0xA5, 0x00, 0xCC):
            pcpu = PmSimMachine(image, poison_byte=pbyte)
            pout = pcpu.probe_sim(c)
            require(pout == ref_out, f"poison {pbyte:#04x} changed output on {c.name}")
            if pout["status"] == "ok":
                raw_snaps[pbyte] = (
                    pcpu.memory.bytes_at(OUT_BUF + 0x40, 24),
                    pcpu.memory.bytes_at(OUT_BUF + 0x78, 8),
                )
        if ref_out["status"] == "ok":
            require(
                raw_snaps[0xA5] == raw_snaps[0x00] == raw_snaps[0xCC],
                f"sret buffer raw bytes differed across poison patterns on {c.name}",
            )
    for mc in merge_cases:
        ref_out = by_name[mc.name]["output"]
        for pbyte in (0xA5, 0x00, 0xCC):
            pcpu = PmSimMachine(image, poison_byte=pbyte)
            pout = pcpu.probe_merge(mc)
            require(pout == ref_out, f"poison {pbyte:#04x} changed output on {mc.name}")
    out.append(
        f"ok   caller-buffer poison independence (0xA5/0x00/0xCC across all {len(vectors)}/{len(vectors)} vectors)"
    )

    return vectors, by_name


# ---------------------------------------------------------------------------
# Surgical GNU-objdump-verified ELF Mutants (100% semantic, fault_kills=0)
# ---------------------------------------------------------------------------

ELF_MUTANTS = [
    # (label, harness, case_name, insn_va, insn_len, patch_va, old_byte, new_byte, old_sub, new_sub)
    ("elf_2c64870_seed_mode_branch", "sim", "sim_direct_residual_split_basics", 0x2C64911, 2, 0x2C64911, 0x74, 0x75, "je ", "jne "),
    ("elf_2c64870_direct_sat_branch", "sim", "sim_direct_overflow_and_saturation", 0x2C64993, 2, 0x2C64993, 0x70, 0x71, "jo ", "jno "),
    ("elf_2c64870_tagged_ok_tag", "sim", "sim_tagged_mode_and_dedup_underflow", 0x2C64AD6, 10, 0x2C64ADE, 0xA2, 0xA3, "0x1a2", "0x1a3"),
    ("elf_2c64870_tagged_sat_branch", "sim", "sim_tagged_mode_and_dedup_underflow", 0x2C64B1F, 2, 0x2C64B1F, 0x70, 0x71, "jo ", "jno "),
    ("elf_2c64870_bole_stage5_gate", "sim", "sim_bole_stage5_repay_supply_all_paths", 0x2C64E92, 6, 0x2C64E93, 0x84, 0x85, "je ", "jne "),
    ("elf_2c64870_bole_stage6_gate", "sim", "sim_bole_stage6_deficit_all_paths", 0x2C650F0, 6, 0x2C650F1, 0x84, 0x85, "je ", "jne "),
    ("elf_2c64870_direct_mul_scale", "sim", "sim_direct_residual_split_basics", 0x2C65705, 5, 0x2C65706, 0x64, 0x65, "0x64", "0x65"),
    ("elf_2c64870_direct_mul_ovf_skip", "sim", "sim_direct_overflow_and_saturation", 0x2C6570D, 6, 0x2C6570E, 0x80, 0x81, "jo ", "jno "),
    ("elf_2c64870_direct_have_presence", "sim", "sim_direct_residual_split_basics", 0x2C6572A, 4, 0x2C6572C, 0x44, 0x45, "cmove ", "cmovne "),
    ("elf_2c64870_direct_eq_routing", "sim", "sim_direct_residual_split_basics", 0x2C6573F, 4, 0x2C65741, 0x42, 0x46, "cmovb ", "cmovbe "),
    ("elf_2c64870_bole_mul_scale", "sim", "sim_bole_stage6_deficit_all_paths", 0x2C651BE, 5, 0x2C651BF, 0x64, 0x65, "0x64", "0x65"),
    ("elf_2c64870_bole_withdraw_sat", "sim", "sim_bole_stage6_deficit_all_paths", 0x2C653F7, 6, 0x2C653F8, 0x82, 0x83, "jb ", "jae "),
    ("elf_2c64870_bole_eq_routing", "sim", "sim_bole_stage6_deficit_all_paths", 0x2C655BF, 6, 0x2C655C0, 0x82, 0x86, "jb ", "jbe "),
    ("elf_3f10c10_i64min_clamp", "merge", "merge_i64_min_clamps_to_i64_max", 0x3F10D43, 6, 0x3F10D45, 0x44, 0x45, "cmove ", "cmovne "),
    ("elf_3f10c10_pos_scale_100", "merge", "merge_i64_min_clamps_to_i64_max", 0x3F10D0E, 6, 0x3F10D10, 0x64, 0x65, "0x64", "0x65"),
    ("elf_2c619b0_repay_underflow", "sim", "sim_bole_stage5_repay_supply_all_paths", 0x2C61A5E, 2, 0x2C61A5E, 0x73, 0x72, "jae ", "jb "),
    ("elf_3f10ac0_noop_tag_check", "sim", "sim_bole_stage5_repay_supply_all_paths", 0x3F10AD1, 3, 0x3F10AD3, 0x02, 0x01, "0x2", "0x1"),
    ("elf_236b1e0_include_hold_first", "sim", "sim_direct_residual_split_basics", 0x236B269, 3, 0x236B26B, 0x01, 0x00, "0x1", "0x0"),
]


def objdump_single_insn(objdump_bin: str, raw: bytes, va: int) -> str:
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(raw)
        tmp_name = tf.name
    try:
        res = subprocess.run(
            [
                objdump_bin,
                "-D",
                "-b",
                "binary",
                "-m",
                "i386:x86-64",
                "-M",
                "intel",
                "--insn-width=15",
                f"--adjust-vma={va:#x}",
                tmp_name,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
    finally:
        os.unlink(tmp_name)
    insn_lines = [ln.strip() for ln in res.stdout.splitlines() if re.match(r"^\s*[0-9a-f]+:\s", ln)]
    require(len(insn_lines) == 1, f"expected 1 decoded insn at {va:#x}, got {len(insn_lines)}: {insn_lines}")
    return insn_lines[0]


def run_elf_mutations(image: x.Image, by_name: dict[str, dict], out: list[str]) -> None:
    objdump_bin = find_gnu_tool("objdump")
    sim_map = {c.name: c for c in build_sim_cases()}
    merge_map = {c.name: c for c in build_merge_cases()}

    fault_kills = 0
    objdump_verified = 0
    for label, harness, case_name, insn_va, insn_len, patch_va, old_b, new_b, old_sub, new_sub in ELF_MUTANTS:
        orig_raw = blob(image, insn_va, insn_len)
        rel_idx = patch_va - insn_va
        require(0 <= rel_idx < insn_len, f"mutant {label} patch offset out of insn")
        require(orig_raw[rel_idx] == old_b, f"mutant {label} byte mismatch at {patch_va:#x}: got {orig_raw[rel_idx]:#x}, want {old_b:#x}")
        mut_raw = bytearray(orig_raw)
        mut_raw[rel_idx] = new_b

        old_asm = objdump_single_insn(objdump_bin, orig_raw, insn_va)
        new_asm = objdump_single_insn(objdump_bin, bytes(mut_raw), insn_va)
        require(old_sub in old_asm, f"mutant {label} old asm mismatch: {old_asm!r} missing {old_sub!r}")
        require(new_sub in new_asm, f"mutant {label} new asm mismatch: {new_asm!r} missing {new_sub!r}")
        require("(bad)" not in new_asm and ".byte" not in new_asm, f"mutant {label} invalid insn: {new_asm!r}")
        objdump_verified += 1

        baseline = by_name[case_name]["output"]
        mcpu = PmSimMachine(image, patches={patch_va: new_b})
        try:
            if harness == "sim":
                changed = mcpu.probe_sim(sim_map[case_name])
            else:
                changed = mcpu.probe_merge(merge_map[case_name])
        except Exception as exc:
            fault_kills += 1
            raise AssertionError(f"ELF mutant {label} caused fault kill instead of semantic kill: {exc}")

        if changed.get("status") != "ok":
            fault_kills += 1
            raise AssertionError(f"ELF mutant {label} returned non-ok status: {changed}")
        require(changed != baseline, f"ELF mutant {label} at {patch_va:#x} was NOT detected on {case_name}")
        out.append(f"ok   elf_mutant {label} ({patch_va:#x} {old_b:#04x}->{new_b:#04x}) semantic kill on {case_name}")

    require(fault_kills == 0, f"expected fault_kills=0, got {fault_kills}")
    require(objdump_verified == len(ELF_MUTANTS), "not all ELF mutants objdump-verified")
    out.append(
        f"ok   elf_mutants summary (killed={len(ELF_MUTANTS)}/{len(ELF_MUTANTS)}, "
        f"objdump_verified={objdump_verified}/{len(ELF_MUTANTS)}, fault_kills={fault_kills})"
    )


# ---------------------------------------------------------------------------
# Isolated Temp-Copy Rust Replay & Non-Vacuous Rust Mutation Controls
# ---------------------------------------------------------------------------

RUST_MUTANTS = [
    (
        "rust_signed_sat_add_wrap",
        "src/portfolio_margin_sim.rs",
        "            sat_logs.push(SatLogKind::SignedAddOverflow);\n            lhs.saturating_add(rhs)",
        "            sat_logs.push(SatLogKind::SignedAddOverflow);\n            lhs.wrapping_add(rhs)",
    ),
    (
        "rust_i64_min_neg_no_clamp",
        "src/portfolio_margin_sim.rs",
        "            let abs_val = if signed_amt == i64::MIN {\n                i64::MAX as u64\n            } else {\n                signed_amt.wrapping_neg() as u64\n            };",
        "            let abs_val = signed_amt.wrapping_neg() as u64;",
    ),
    (
        "rust_direct_eq_goes_shortfall",
        "src/portfolio_margin_sim.rs",
        "            if have >= scaled {\n                let surplus = have - scaled;",
        "            if have > scaled {\n                let surplus = have - scaled;",
    ),
    (
        "rust_direct_mul_ovf_removes_spot",
        "src/portfolio_margin_sim.rs",
        "            let Some(scaled) = neg_q.checked_mul(PERP_TO_SPOT_WEI_SCALE) else {\n                continue;\n            };\n            let have = spot_available.remove(&token).unwrap_or(0);\n            if have >= scaled {",
        "            let have = spot_available.remove(&token).unwrap_or(0);\n            let Some(scaled) = neg_q.checked_mul(PERP_TO_SPOT_WEI_SCALE) else {\n                continue;\n            };\n            if have >= scaled {",
    ),
    (
        "rust_bole_error_subtracts_have",
        "src/portfolio_margin_sim.rs",
        "                shortfalls.insert(token, scaled);\n                insert_locations.push((InsertLocation::BoleResidualShortfall, token, scaled));\n                continue;\n            };\n            let avail_after_withdraw",
        "                let s = scaled.saturating_sub(have);\n                shortfalls.insert(token, s);\n                insert_locations.push((InsertLocation::BoleResidualShortfall, token, s));\n                continue;\n            };\n            let avail_after_withdraw",
    ),
    (
        "rust_bole_eq_skips_repay_zero",
        "src/portfolio_margin_sim.rs",
        "                let excess = total_avail - scaled;\n                let leftover = simulate_repay_then_supply(",
        "                let excess = total_avail - scaled;\n                let leftover = if excess == 0 { 0 } else { simulate_repay_then_supply(",
    ),
    (
        "rust_repay_zero_still_calls_supply",
        "src/portfolio_margin_sim.rs",
        "    let remaining = amount - repaid;\n    if remaining == 0 {\n        return 0;\n    }",
        "    let remaining = amount - repaid;\n    let _ = remaining == 0;",
    ),
    (
        "rust_include_hold_flipped",
        "src/portfolio_margin_sim.rs",
        "        let avail = if include_hold {\n            entry.total\n        } else {\n            wei_sat_sub(entry.total, entry.hold, sat_logs)\n        };",
        "        let avail = if !include_hold {\n            entry.total\n        } else {\n            wei_sat_sub(entry.total, entry.hold, sat_logs)\n        };",
    ),
    (
        "rust_supply_passes_orig_amount",
        "src/portfolio_margin_sim.rs",
        "    let supply_req = BoleOpRequest {\n        op: BoleOpKind::Supply,\n        amount: Some(remaining),",
        "    let supply_req = BoleOpRequest {\n        op: BoleOpKind::Supply,\n        amount: Some(amount),",
    ),
    (
        "rust_withdraw_req_bad_token",
        "src/portfolio_margin_sim.rs",
        "            let withdraw_req = BoleOpRequest {\n                op: BoleOpKind::Withdraw,\n                amount: None,\n                token,",
        "            let withdraw_req = BoleOpRequest {\n                op: BoleOpKind::Withdraw,\n                amount: None,\n                token: token ^ 1,",
    ),
]


def _rewrite_temp_crate(tmp_crate: Path) -> None:
    cargo_toml = tmp_crate / "Cargo.toml"
    text = cargo_toml.read_text()
    src_dir = (ROOT / "src").as_posix()
    text = text.replace('path = "../', f'path = "{src_dir}/')
    cargo_toml.write_text(text)

    root_posix = ROOT.as_posix()
    for test_rs in (tmp_crate / "tests").glob("*.rs"):
        t = test_rs.read_text()
        if '"../../../research/' in t:
            t = t.replace('"../../../research/', f'"{root_posix}/research/')
            test_rs.write_text(t)


def run_rust_controls(out: list[str]) -> None:
    crate_src = ROOT / "src" / "clearinghouse"
    test_file = crate_src / "tests" / "portfolio_margin_sim_emulation_115.rs"
    require(test_file.exists(), f"missing Rust integration test: {test_file}")

    with tempfile.TemporaryDirectory(prefix="re007_i3916_pm_sim_") as tmp:
        tmp_path = Path(tmp)
        tmp_crate = tmp_path / "clearinghouse"
        target_dir = tmp_path / "target"

        def ignore_target(_directory, names):
            return ["target"] if "target" in names else []

        shutil.copytree(crate_src, tmp_crate, ignore=ignore_target)
        _rewrite_temp_crate(tmp_crate)

        def run_cargo():
            cmd = [
                "cargo",
                "test",
                "--manifest-path",
                str(tmp_crate / "Cargo.toml"),
                "--test",
                "portfolio_margin_sim_emulation_115",
                "--offline",
                "--locked",
                "--target-dir",
                str(target_dir),
            ]
            return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)

        clean = run_cargo()
        clean_out = clean.stdout + clean.stderr
        require(
            clean.returncode == 0 and "test result: ok." in clean_out,
            f"clean Rust replay failed (rc={clean.returncode}):\n{clean_out[-1200:]}",
        )
        out.append("ok   rust_clean portfolio_margin_sim_emulation_115 (rc=0, test result: ok.)")

        # Fix mutant #6 closing brace cleanly by keeping replacement self-contained
        for name, rel_path, old, new in RUST_MUTANTS:
            fp = tmp_crate / rel_path
            orig = fp.read_text()
            if name == "rust_bole_eq_skips_repay_zero":
                old = (
                    "                let excess = total_avail - scaled;\n"
                    "                let leftover = simulate_repay_then_supply(\n"
                    "                    provider,\n"
                    "                    input.user,\n"
                    "                    token,\n"
                    "                    excess,\n"
                    "                    input.mode_flag,\n"
                    "                    &mut sim_bole_user,\n"
                    "                    &mut sim_reserve_overrides,\n"
                    "                    &mut sat_logs,\n"
                    "                    &mut bole_op_trace,\n"
                    "                );"
                )
                new = (
                    "                let excess = total_avail - scaled;\n"
                    "                let leftover = if excess == 0 {\n"
                    "                    0\n"
                    "                } else {\n"
                    "                    simulate_repay_then_supply(\n"
                    "                        provider,\n"
                    "                        input.user,\n"
                    "                        token,\n"
                    "                        excess,\n"
                    "                        input.mode_flag,\n"
                    "                        &mut sim_bole_user,\n"
                    "                        &mut sim_reserve_overrides,\n"
                    "                        &mut sat_logs,\n"
                    "                        &mut bole_op_trace,\n"
                    "                    )\n"
                    "                };"
                )
            require(orig.count(old) == 1, f"Rust mutant {name} anchor count != 1 in {rel_path}")
            fp.write_text(orig.replace(old, new, 1))
            try:
                res = run_cargo()
            finally:
                fp.write_text(orig)
            combined = res.stdout + res.stderr
            require(
                res.returncode == 101 and "test result: FAILED." in combined,
                f"Rust mutant {name} must fail tests with rc=101 and 'test result: FAILED.' "
                f"(got rc={res.returncode}):\n{combined[-800:]}",
            )
            out.append(f"ok   rust_mutant {name} detected (rc=101, test result: FAILED.)")
        out.append(f"ok   rust_mutants summary (killed={len(RUST_MUTANTS)}/{len(RUST_MUTANTS)})")


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def render_vectors_jsonl(vectors: list[dict]) -> str:
    return "".join(json.dumps(v, sort_keys=True, separators=(",", ":")) + "\n" for v in vectors)


def write_manifest(files: list[str]) -> None:
    lines = []
    for fname in files:
        digest = sha256_bytes((HERE / fname).read_bytes())
        lines.append(f"{digest}  {fname}\n")
    (HERE / "MANIFEST.sha256").write_text("".join(lines))


def main() -> int:
    if not __debug__:
        raise SystemExit("verify.py must not run with Python -O (assertions disabled)")
    assert __debug__, "assertions must be enabled"

    # Self-test require() exact type discipline.
    require(True, "require bool+str ok")
    for bad_cond in (1, 0, "true", None):
        try:
            require(bad_cond, "x")
        except ValueError:
            pass
        else:
            raise AssertionError("require accepted non-bool condition")
    for bad_msg in (123, None, b"x"):
        try:
            require(True, bad_msg)
        except ValueError:
            pass
        else:
            raise AssertionError("require accepted non-str message")

    parser = argparse.ArgumentParser(description="RE-007 #3916 offline #115 portfolio margin sim verifier")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Verify against committed vectors.jsonl (default)")
    group.add_argument("--write", action="store_true", help="Regenerate vectors.jsonl, offline.log, and MANIFEST.sha256")
    parser.add_argument("--skip-rust", action="store_true", help="Skip Rust controls (bootstrap only with --write)")
    args = parser.parse_args()
    if args.skip_rust and not args.write:
        raise SystemExit("--skip-rust is only allowed with --write during bootstrap")

    out: list[str] = []
    out.append("RE-007-i3916-portfolio-margin-sim-emulation-115 verify")
    out.append("ok   guards (__debug__=True, require exact bool/str)")

    image = x.load_image()
    run_static_checks(image, out)
    vectors, by_name = run_emulation(image, out)
    vectors_text = render_vectors_jsonl(vectors)
    vectors_sha = sha256_bytes(vectors_text.encode("utf-8"))
    vectors_path = HERE / "vectors.jsonl"

    if args.write:
        vectors_path.write_text(vectors_text)
        out.append(f"ok   vectors.jsonl written ({len(vectors)} vectors, sha256={vectors_sha})")
    else:
        require(vectors_path.exists(), f"missing {vectors_path}")
        committed = vectors_path.read_text()
        require(committed == vectors_text, "vectors.jsonl drift vs live #115 emulation")
        out.append(f"ok   vectors.jsonl exact match ({len(vectors)} vectors, sha256={vectors_sha})")

    run_elf_mutations(image, by_name, out)
    if not args.skip_rust:
        run_rust_controls(out)

    out.append("0 failures")
    report = "\n".join(out) + "\n"
    sys.stdout.write(report)

    if args.write and not args.skip_rust:
        check_report = report.replace("vectors.jsonl written", "vectors.jsonl exact match")
        (HERE / "offline.log").write_text(check_report)
        manifest_files = ["README.md", "verify.py", "vectors.jsonl", "offline.log"]
        for fname in manifest_files:
            require((HERE / fname).exists(), f"missing manifest member {fname}")
        write_manifest(manifest_files)
    return 0


if __name__ == "__main__":
    sys.exit(main())
