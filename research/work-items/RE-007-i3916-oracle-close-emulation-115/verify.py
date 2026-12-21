#!/usr/bin/env python3
"""RE-007 #3916: Offline #115 emulation of Clearinghouse 0x3c0c8b0, 0x44859a0, and 0x447fe90.

Executes Linux x86-64 hl-node #115 ELF bytes offline via tools/x86_115.py across:
  - 0x447fe90 (Clearinghouse::max_trade_sz_with_and_without_margin_table_sz)
  - 0x44859a0 (Clearinghouse::apply_trade)
  - 0x3c0c8b0 (SpotClearinghouse::apply_trade)

Coverage focuses on stale/missing/zero/negative oracle prices and partial/full/flip/underwater
closes (cross & isolated), then cross-checks every emulated vector byte-for-byte against
src/clearinghouse and runs non-vacuous ELF and Rust mutation controls.

Nothing executes the captured binary; ELF bytes are read only by tools/x86_115.py.

    python3 -Bu research/work-items/RE-007-i3916-oracle-close-emulation-115/verify.py --check
    python3 -Bu research/work-items/RE-007-i3916-oracle-close-emulation-115/verify.py --write
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, replace
import hashlib
import io
import json
import os
from pathlib import Path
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

MAX = (1 << 64) - 1
LIMIT = 1 << 63
HI = LIMIT - 1
STATE = x.HEAP_BASE
SEEDS = (123, 987)

PRIVILEGED_HEX = "010461c14e146ac35fe42271bdc1134ee31c703a"
PRIVILEGED_BYTES = bytes.fromhex(PRIVILEGED_HEX)
STD_USER = bytes(range(20))
PERP_USERS = [
    bytes([0x11]) * 20,
    bytes([0x22]) * 20,
    PRIVILEGED_BYTES,
    bytes([0x33]) * 20,
]
SPOT_USERS = [bytes([i + 1]) * 20 for i in range(4)]

# Exact #115 FDE extents (start -> end) verified against .eh_frame.
FDES = {
    # Primary targets
    0x447FE90: 0x44810CF,  # Clearinghouse::max_trade_sz_with_and_without_margin_table_sz
    0x44859A0: 0x448678D,  # Clearinghouse::apply_trade
    0x3C0C8B0: 0x3C0DAEE,  # SpotClearinghouse::apply_trade
    # Live helper FDEs for 0x447fe90
    0x42051D0: 0x420536A,  # position-or-default lookup
    0x421A520: 0x421A67B,  # 8-address privileged check
    0x3C43150: 0x3C432F4,  # margin table resolution
    0x38B4F80: 0x38B52FF,  # tier_for_leverage
    0x38B4E20: 0x38B4F7A,  # first_tier
    0x38B54B0: 0x38B55F3,  # maintenance_margin
    0x38B5300: 0x38B54A9,  # backstop_margin
    0x3BEB980: 0x3BEBD62,  # cross_margin_totals
    0x3BEB700: 0x3BEB972,  # available_margin
    0x448B800: 0x448B967,  # Position::margin_summary
    0x4483920: 0x4483BAA,  # open-order margin debit
    0x14CA350: 0x14CA3E4,  # safe non-negative float division
    0x63EFF80: 0x63EFFD5,  # trunc
    0x63EFEC0: 0x63EFF7E,  # __udivti3
    0x4716BE0: 0x4716CB6,  # user account lookup
    0x47171F0: 0x47172BD,  # open-order user lookup
    0x455CB20: 0x455CC3C,  # binary search in position vec
    0x420ADB0: 0x420AF49,  # perp asset/meta helper
    0x3CD80D0: 0x3CD8292,  # margin table btree search
    0x4550EE0: 0x4550FC4,  # btree search helper
    0x4717440: 0x47175AB,  # address hash
    0x45927A0: 0x4592977,  # open-order map lookup
    0x47172C0: 0x4717433,  # asset key hash
    # Live helper FDEs for 0x44859a0
    0x42020F0: 0x4202455,  # per-side fee debit & default position materialization
    0x4472010: 0x4472B92,  # position update, recent_oi, post-trade margin invariant
    0x42040F0: 0x42044CC,  # position apply wrapper
    0x448BC30: 0x448C925,  # Position::apply_trade
    0x4206F70: 0x4207104,  # nonzero_count & absolute_sizes update
    0x4483500: 0x4483860,  # open-order position size change
    0x44831A0: 0x44834F3,  # open-order leverage aggregate update
    0x3CD25C0: 0x3CD29A3,  # position map entry insert/search
    0x4546900: 0x4546A15,  # position vec binary search
    0x3C15BA0: 0x3C16675,  # perp fee quote
    0x3C17390: 0x3C17590,  # fee tier lookup
    0x3C15810: 0x3C15B93,  # perp fee rate helper
    0x3C154D0: 0x3C15802,  # referral/builder fee helper
    0x4561F70: 0x4561FD6,  # volume tier binary search
    # Live helper FDEs for 0x3c0c8b0
    0x3C479C0: 0x3C47AD5,  # spot base wei scale & checked gross notional
    0x3C4B280: 0x3C4B30C,  # 10^(wei_decimals - sz_decimals)
    0x3D4E450: 0x3D4E558,  # spot fee class / class-2 exemption
    0x3D4E560: 0x3D4E8FF,  # SpotFillDeltaAccumulator::record_side_fill
    0x3D4E900: 0x3D4EB5E,  # deployer fee share
    0x3C11DE0: 0x3C12005,  # spot fee quote wrapper
    0x3C16680: 0x3C17390,  # spot fee quote core
    0x3C07600: 0x3C077A0,  # spot deployer share lookup
    0x4556D70: 0x4556E91,  # btree search (u64)
    0x45584B0: 0x45585D1,  # spot balance binary search
    0x3876D40: 0x3877246,  # spot pair metadata helper
}

# Verified .rela.dyn R_X86_64_RELATIVE GOT bindings.
GOT_SLOTS = {
    0x64E7B48: 0x42051D0,
    0x64E5AE8: 0x421A520,
    0x64E6DC0: 0x3C43150,
    0x64E9500: 0x38B4F80,
    0x64E94F8: 0x38B4E20,
    0x64E6D20: 0x3BEB980,
    0x64E8BB0: 0x3BEB700,
    0x64E0058: 0x14CA350,
    0x64EAAC8: 0x63EFF80,
    0x64E8B38: 0x4483920,
    0x64E8BA8: 0x38B54B0,
    0x64E9508: 0x38B5300,
    0x64E95D8: 0x448B800,
    0x64E4EA8: 0x4524E40,
    0x64E7918: 0x4479590,
    0x64E4EF8: 0x3C479C0,
    0x64E4EB0: 0x3D4E900,
    0x64E4EC8: 0x3C07600,
    0x64E6DA8: 0x3C17390,
    0x64E9640: 0x3C15810,
    0x64E9638: 0x3C154D0,
    0x64DFAF8: 0x63EFEC0,
    0x64DF480: 0x6355830,
    0x64DF4A0: 0x635DE30,
    0x64DF9F0: 0x5C87D50,
    0x64DF830: 0x1680C10,
    0x64DF620: 0x1680CBF,
    0x64DF6A0: 0x1680C30,
    0x64DF770: 0x1680BD0,
    0x64DF4C0: 0x1680CAB,
}

PANIC_HANDLERS = {0x1680C10, 0x1680CBF, 0x1680C30, 0x1680BD0, 0x1680CAB}

PANIC_LOCATIONS = {
    0x648BA20: ("l1/src/clearinghouse/oracle/oracle.rs", 433, 18),
    0x648BE00: ("l1/src/clearinghouse/position.rs", 204, 57),
    0x6483EB0: ("l1/src/clearinghouse/clearinghouse.rs", 1537, 109),
    0x648BA98: ("l1/src/clearinghouse/clearinghouse.rs", 1545, 110),
    0x64768A8: ("l1/src/perp_meta.rs", 163, 38),
    0x6476570: ("l1/src/clearinghouse/user_state.rs", 89, 60),
    0x648BA38: ("l1/src/qtys/mod.rs", 847, 1),
}

CALL_EDGES = [
    (0x447FE90, 0x447FF1A, 0x64E7B48, 0x42051D0),
    (0x447FE90, 0x447FF23, 0x64E5AE8, 0x421A520),
    (0x447FE90, 0x447FF66, 0x64E6DC0, 0x3C43150),
    (0x447FE90, 0x447FF7B, 0x64E9500, 0x38B4F80),
    (0x447FE90, 0x4480322, 0x64E6D20, 0x3BEB980),
    (0x447FE90, 0x44806EF, 0x64E8BB0, 0x3BEB700),
    (0x447FE90, 0x44807B9, 0x64E0058, 0x14CA350),
    (0x447FE90, 0x4480904, 0x64EAAC8, 0x63EFF80),
    (0x447FE90, 0x4480C14, 0x64E8B38, 0x4483920),
    (0x44859A0, 0x4485D69, 0x3C15BA0, 0x3C15BA0),
    (0x44859A0, 0x4486085, 0x42020F0, 0x42020F0),
    (0x44859A0, 0x448637D, 0x4472010, 0x4472010),
    (0x44859A0, 0x4486584, 0x64E7918, 0x4479590),
    (0x4472010, 0x447255B, 0x42040F0, 0x42040F0),
    (0x42040F0, 0x42043B1, 0x448BC30, 0x448BC30),
    (0x3C0C8B0, 0x3C0C926, 0x64E4EF8, 0x3C479C0),
    (0x3C0C8B0, 0x3C0D091, 0x3D4E450, 0x3D4E450),
    (0x3C0C8B0, 0x3C0D1E3, 0x3C11DE0, 0x3C11DE0),
    (0x3C0C8B0, 0x3C0D3C8, 0x3D4E560, 0x3D4E560),
    (0x3C0C8B0, 0x3C0D736, 0x64E4EB0, 0x3D4E900),
]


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


def put_u64s(mem: x.Memory, addr: int, *words: int) -> None:
    for idx, word in enumerate(words):
        mem.write(addr + 8 * idx, 8, word & MAX)


def to_i64(val: int) -> int:
    val &= MAX
    return val - (1 << 64) if val >= LIMIT else val


def write_oracle_row(
    mem: x.Memory,
    base: int,
    mark_px: int,
    *,
    spot_px: int = 0,
    ext_px: int = 0,
    ts_word: int = 0x12345678,
) -> None:
    """Populate a full 96-byte #115 OracleRow (mark_px lives at +0x20)."""
    # +0x00..+0x1f: spot px + timestamps/metadata
    put_u64s(mem, base + 0x00, spot_px, 0)
    mem.put_bytes(base + 0x10, struct.pack("<IIII", ts_word, ts_word ^ 0x55, 7, 1))
    # +0x20..+0x3f: mark px (+0x20) + timestamps/metadata (+0x30..+0x3f)
    put_u64s(mem, base + 0x20, mark_px, 0)
    mem.put_bytes(base + 0x30, struct.pack("<IIII", ts_word, ts_word ^ 0xAA, 9, 1))
    # +0x40..+0x5f: ext px + timestamps/metadata
    put_u64s(mem, base + 0x40, ext_px, 0)
    mem.put_bytes(base + 0x50, struct.pack("<IIII", ts_word, ts_word ^ 0xFF, 11, 1))


def write_hash_map(mem: x.Memory, owner: int, values: int, control: int, hashed: int | None) -> None:
    count = int(hashed is not None)
    put_u64s(mem, owner, 2, values, count, control, 15, 14 - count, count, *SEEDS)
    tags = bytearray([255] * 16)
    if count:
        slot = hashed & 15
        tags[slot] = hashed >> 57
        mem.write(control - 8 * (slot + 1), 8, 0)
    mem.put_bytes(control, bytes(tags) * 2)


class PanicTrap(Exception):
    def __init__(self, handler: int, caller: int, location: str):
        super().__init__(f"panic handler={handler:#x} caller={caller:#x} loc={location}")
        self.handler = handler
        self.caller = caller
        self.location = location


def decode_panic_location(image: x.Image, rel: dict[int, int], regs: list[int]) -> str:
    for reg in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8):
        ptr = regs[reg]
        if ptr in rel:
            try:
                path, line, col = image.location(ptr, rel)
                return f"{path}:{line}:{col}"
            except Exception:
                pass
    return "unknown"


# ---------------------------------------------------------------------------
# Harness 1: 0x447fe90 (Clearinghouse::max_trade_sz_with_and_without_margin_table_sz)
# ---------------------------------------------------------------------------

LIM_CH, LIM_META, LIM_PRICES, LIM_ACCOUNT, LIM_POSITIONS, LIM_TABLES, LIM_TIERS = [
    STATE + o for o in (0x1000, 0x1800, 0x1900, 0x1B00, 0x2000, 0x2500, 0x2900)
]
LIM_INDEX, LIM_USERS, LIM_ASSET_CTRL, LIM_ENTRY, LIM_USER, LIM_ARG = [
    STATE + o for o in (0x2A00, 0x2C00, 0x2E00, 0x3000, 0x3200, 0x3300)
]

LIMIT_REAL = frozenset({
    0x447FE90, 0x42051D0, 0x421A520, 0x3C43150, 0x38B4F80, 0x38B4E20,
    0x38B54B0, 0x38B5300, 0x3BEB980, 0x3BEB700, 0x448B800, 0x4483920,
    0x14CA350, 0x63EFF80, 0x4716BE0, 0x47171F0, 0x455CB20, 0x420ADB0,
    0x3CD80D0, 0x4550EE0, 0x4717440, 0x45927A0, 0x47172C0,
})


@dataclass(frozen=True)
class LimitCase:
    name: str
    asset: int = 0
    side: int = 0
    kind: int = 1  # 0=Match, 1=Resting
    reduce_only: int = 0
    quantity: int = 1000
    price: int = 50000
    oracle_present: int = 1
    oracle_mark: int = 50000
    oracle_spot: int = 50000
    oracle_ext: int = 50000
    oracle_ts: int = 0x67000000
    pos: int = -20
    leverage: int = 10  # -2=no account, -1=no pos, >=1=leverage
    isolated: int = 0
    raw_usd: int = 1200000
    cash: int = 3000000
    tier: int = 25
    cap: int = 10000000  # -1 = None
    tier2: int = 0
    threshold: int = 500000
    cap2: int = -1
    deduction: int = 0
    old_mark: int = 48000
    bid_ntl: int = 0
    ask_ntl: int = 0
    bid_sz: int = 0
    ask_sz: int = 0
    old_pos: int = 0
    old_lev: int = 10
    aggregate: int = 0
    oo_present: int = -1  # -1=no user, 0=user no asset, 1=asset entry
    fee_rate: float = 0.0
    extra_margin: int = 0
    stale_table: int = 0
    peer_pos: int = 0
    peer_mark: int = 10000
    privileged: int = 0
    default_max_lev: int = 5


class LimitMachine(x.Machine):
    def __init__(self, image: x.Image, patches=None):
        super().__init__(image, patches)
        self.rel = image.relative()
        self.real = LIMIT_REAL
        self.memory.statics.update(GOT_SLOTS)
        self.memory.statics.update({0x64FDAF8: 0, 0x64FDA80: 0, 0x64FDA88: 0})
        self.calls = {0x44E0810: self._note_sat}
        self.slots = {0x4524E40: self._diag_log}
        for handler in PANIC_HANDLERS:
            self.slots[handler] = self._make_panic(handler)
        self.memory.put_bytes(LIM_USER, STD_USER)
        self.user_hash = self.run(0x4717440, {x.RDI: SEEDS[0], x.RSI: SEEDS[1], x.RDX: LIM_USER})
        self.memory.put_bytes(LIM_USER, PRIVILEGED_BYTES)
        self.priv_hash = self.run(0x4717440, {x.RDI: SEEDS[0], x.RSI: SEEDS[1], x.RDX: LIM_USER})
        self.asset_hashes = {
            k: self.run(0x47172C0, {x.RDI: SEEDS[0], x.RSI: SEEDS[1], x.RDX: k})
            for k in (0, 1, 10000, 10001)
        }
        self.logs: list[int] = []
        self.cur_fee_bits = 0
        self.last_pc = 0

    def _note_sat(self, _c):
        self.logs.append(0xC3)

    def _diag_log(self, c):
        self.logs.append(c.regs[x.RSI])

    def _make_panic(self, handler: int):
        def _trap(c):
            loc = decode_panic_location(self.image, self.rel, c.regs)
            raise PanicTrap(handler, self.last_pc, loc)
        return _trap

    def step_vector(self, row, op):
        if row.va in (0x448071C, 0x4480853):
            r = x.RAX if row.va == 0x448071C else x.RCX
            expected = bytes.fromhex("f20f2ac0" if r == x.RAX else "f20f2ac1")
            require(bytes(self.read_code(row.va, 4)) == expected, f"cvtsi2sd bytes at {row.va:#x}")
            self.set_low(0, x.to_bits(float(self.regs[r] & 0xFFFFFFFF)))
            return
        super().step_vector(row, op)

    def step(self, row):
        self.last_pc = row.va
        if row.va == 0x44808AD:
            require(bytes(self.read_code(0x44808B1, 5)) == bytes.fromhex("f20fc2c003"), "cmpunordsd bytes")
            super().step(row)
            val = x.to_float(self.xmm[0] & MAX)
            self.set_low(0, MAX if val != val else 0)
            return 0x44808B6
        if row.va == 0x447FE90:
            self.xmm[0] = self.cur_fee_bits
        return super().step(row)

    def probe(self, c: LimitCase) -> dict:
        m = self.memory
        self.logs = []
        self.cur_fee_bits = x.to_bits(float(c.fee_rate))
        m.reset(0x5000)
        m.put_bytes(STATE, bytes(0x4000))
        dex, local = divmod(c.asset, 10000)
        put_u64s(m, LIM_CH, 2, LIM_META, 2)
        put_u64s(m, LIM_CH + 0x50, dex)
        oracle_len = 2 if c.oracle_present else 0
        put_u64s(m, LIM_CH + 0x148, oracle_len, LIM_PRICES, oracle_len)
        if c.oracle_present:
            write_oracle_row(
                m, LIM_PRICES + 96 * local, c.oracle_mark,
                spot_px=c.oracle_spot, ext_px=c.oracle_ext, ts_word=c.oracle_ts,
            )
            write_oracle_row(
                m, LIM_PRICES + 96 * (1 - local), c.peer_mark,
                spot_px=c.peer_mark, ext_px=c.peer_mark, ts_word=c.oracle_ts,
            )
        m.write(LIM_CH + 0x509, 1, c.default_max_lev)
        m.write(LIM_META + 32 * local + 0x18, 4, 50)
        m.write(LIM_META + 32 * local + 0x1C, 1, c.isolated)
        m.write(LIM_META + 32 * (1 - local) + 0x18, 4, 50)
        # Margin tables 50 (active) and 51 (stale)
        put_u64s(m, LIM_CH + 0x30, LIMIT, LIM_TABLES, 0, 2)
        m.write(LIM_TABLES + 0x2F6, 2, 2)
        m.write(LIM_TABLES + 0x2C8, 4, 50)
        m.write(LIM_TABLES + 0x2CC, 4, 51)
        # Table 51: 1 tier, max_lev=7, cap=2_500_000
        put_u64s(m, LIM_TABLES + 64 + 0x18, 1, LIM_TIERS + 80, 0, 1)
        put_u64s(m, LIM_TIERS + 80, 0, 1, 2500000, 0, 7)
        # Table 50: 1 or 2 tiers
        n_tiers = 1 + int(c.tier2 > 0)
        put_u64s(m, LIM_TABLES + 0x18, n_tiers, LIM_TIERS, 0, n_tiers)
        put_u64s(m, LIM_TIERS, 0, int(c.cap >= 0), max(0, c.cap), 0, c.tier)
        if n_tiers == 2:
            put_u64s(m, LIM_TIERS + 40, c.threshold, int(c.cap2 >= 0), max(0, c.cap2), c.deduction, c.tier2)
        user = PRIVILEGED_BYTES if c.privileged else STD_USER
        put_u64s(m, LIM_CH + 0x60, 1, LIM_ACCOUNT, int(c.leverage != -2))
        m.put_bytes(LIM_ACCOUNT + 0x80, user)
        positions = []
        if c.leverage >= 0:
            positions.append((c.asset, (c.leverage << 32) | c.isolated, c.raw_usd, c.pos, 0, 0, 0, 0, 50 + c.stale_table))
        if c.peer_pos != 0:
            positions.append((c.asset ^ 1, 8 << 32, 0, c.peer_pos, 0, 0, 0, 0, 50))
        put_u64s(m, LIM_ACCOUNT, 4, LIM_POSITIONS, 0, len(positions))
        for idx, row in enumerate(sorted(positions)):
            put_u64s(m, LIM_POSITIONS + 72 * idx, *row)
        put_u64s(m, LIM_ACCOUNT + 0x48, c.cash)
        u_hash = self.priv_hash if c.privileged else self.user_hash
        write_hash_map(m, LIM_CH + 0xA8, LIM_INDEX, LIM_USERS, u_hash if c.oo_present >= 0 else None)
        m.put_bytes(LIM_INDEX + 0x58, user)
        write_hash_map(
            m, LIM_INDEX, LIM_ENTRY, LIM_ASSET_CTRL,
            self.asset_hashes[c.asset] if c.oo_present > 0 else None,
        )
        put_u64s(m, LIM_INDEX + 0x48, c.aggregate if c.oo_present >= 0 else 0)
        if c.oo_present > 0:
            put_u64s(
                m, LIM_ENTRY, c.old_mark, c.bid_ntl, c.ask_ntl, c.bid_sz, c.ask_sz,
                c.old_pos, c.old_lev, self.asset_hashes[c.asset], c.asset,
            )
        m.put_bytes(LIM_USER, user)
        put_u64s(m, LIM_ARG, c.kind | (c.reduce_only << 8), c.quantity)
        try:
            with_cap = self.run(
                0x447FE90,
                {x.RDI: LIM_CH, x.RSI: c.asset, x.RDX: LIM_USER, x.RCX: c.side, x.R8: c.price, x.R9: LIM_ARG},
                (int(c.extra_margin != 0), c.extra_margin & MAX),
            )
            without_cap = self.regs[x.RDX]
            return {
                "status": "ok",
                "with_cap": with_cap,
                "without_cap": without_cap,
            }
        except PanicTrap as trap:
            return {
                "status": "panic",
                "location": trap.location,
                "caller": hex(trap.caller),
            }
        except x.Halt as halt:
            msg = str(halt)
            if msg.startswith("division by zero at "):
                return {
                    "status": "div_zero",
                    "pc": msg.split()[-1],
                }
            raise


# ---------------------------------------------------------------------------
# Harness 2: 0x44859a0 (Clearinghouse::apply_trade)
# ---------------------------------------------------------------------------

PA_CH, PA_META, PA_PRICES, PA_TABLES, PA_TIERS = [
    STATE + o for o in (0x1000, 0x1800, 0x1900, 0x1B00, 0x1F00)
]
PA_ACCOUNT, PA_POSITIONS, PA_FILL, PA_TRACKER, PA_FEE_TIERS = [
    STATE + o for o in (0x2000, 0x2400, 0x2A00, 0x2E00, 0x3100)
]
PA_ACTIVE_FEE, PA_REF_FEE, PA_DEV_FEE, PA_VOL_MAP, PA_SHARES, PA_ALLOC = [
    STATE + o for o in (0x3200, 0x3400, 0x3600, 0x3800, 0x3A00, 0x3C00)
]
PA_VOLUME, PA_ABSOLUTE, PA_IDX_SLOTS, PA_INDEX_BASE = (
    STATE + 0x3F00,
    STATE + 0x3F08,
    STATE + 0x3F20,
    STATE + 0x4100,
)

PERP_APPLY_REAL = frozenset({
    0x44859A0, 0x42020F0, 0x4472010, 0x42040F0, 0x448BC30, 0x4206F70,
    0x4483500, 0x44831A0, 0x3CD25C0, 0x4546900,
    0x3C15BA0, 0x3C17390, 0x3C15810, 0x3C154D0, 0x4561F70,
    0x3BEB980, 0x3BEB700, 0x448B800, 0x38B54B0, 0x38B5300,
    0x3C43150, 0x42051D0, 0x421A520, 0x3CD80D0, 0x4550EE0,
    0x4716BE0, 0x455CB20, 0x420ADB0, 0x4717440, 0x45927A0, 0x47172C0,
})


@dataclass(frozen=True)
class PerpApplyCase:
    name: str
    asset: int = 0
    price: int = 50000
    lots: int = 10
    taker_side: int = 1  # 0=Bid, 1=Ask
    mode: int = 0
    oracle_present: int = 1
    oracle_mark: int = 50000
    oracle_spot: int = 50000
    oracle_ext: int = 50000
    oracle_ts: int = 0x67000000
    # Side 0 (Bid) & Side 1 (Ask)
    bid_user: int = 0  # index into PERP_USERS (2 = privileged)
    ask_user: int = 1
    bid_szi: int = -20
    ask_szi: int = 20
    bid_isolated: int = 0
    ask_isolated: int = 0
    bid_pos_raw: int = 1200000
    ask_pos_raw: int = 200000
    bid_cash: int = 5000000
    ask_cash: int = 5000000
    bid_lev: int = 10
    ask_lev: int = 10
    bid_missing_pos: int = 0
    ask_missing_pos: int = 0
    # Fee tracker parameters
    cross_rate: float = 0.00045
    add_rate: float = 0.0001
    use_referral: int = 0
    builder_fee: int = -1  # -1=None, >=0 bps
    # Open-order index & global aggregates
    aggregate: int = 1000000
    old_size: int = 17
    old_leverage: int = 9
    init_abs_sizes: int = 800
    init_recent_oi: int = 123000000
    init_fee_pool: int = 0
    init_zero_fee_vol: int = 0
    tier_max_lev: int = 25
    default_max_lev: int = 5
    hip3_has_table: int = 0


class PerpApplyMachine(x.Machine):
    def __init__(self, image: x.Image, patches=None):
        super().__init__(image, patches)
        self.rel = image.relative()
        self.real = PERP_APPLY_REAL
        self.memory.statics.update(GOT_SLOTS)
        self.memory.statics.update({
            0x64DF508: 0x64DF508,
            0x64DFB50: 0x64DFB50,
            0x64FDAF8: 0,
            0x64FDA80: 0,
            0x64FDA88: 0,
            0x64F01D8: 0,
        })
        self.calls = {
            0x4716F00: self._fee_lookup,
            0x3EE6740: self._user_exists,
            0x4717ED0: self._account_ptr,
            0x3708FC0: self._btree_insert,
            0x3903190: self._btree_remove,
            0x3CCAF90: self._asset_map_abs,
            0x3F15DB0: self._return_abs,
            0x3CD1D80: self._asset_map_vol,
            0x3F15FF0: self._return_vol,
            0x4717860: self._oo_index,
            0x45729B0: self._shift_empty,
            0x44E0810: self._note_sat,
        }
        self.slots = {
            0x4479590: self._distribute,
            0x4524E40: self._diag_log,
            0x64DF508: self._memcpy,
            0x64DFB50: self._memcmp,
            0x6355830: self._alloc,
            0x635DE30: self._free,
            0x5C87D50: self._once,
        }
        for handler in PANIC_HANDLERS:
            self.slots[handler] = self._make_panic(handler)
        self.cur_case: PerpApplyCase | None = None
        self.cur_user = b""
        self.rows: dict[bytes, int] = {}
        self.indices: dict[bytes, int] = {}
        self.touched: set[bytes] = set()
        self.active: set[bytes] = set()
        self.dist_amounts: list[int] = []
        self.fee_quotes: list[dict | None] = [None, None]
        self.fee_scale_args: list[tuple[int, float, bool] | None] = [None, None]
        self.cur_side_idx = 0
        self.logs: list[int] = []
        self.last_pc = 0

    def _fee_lookup(self, c):
        require(c.regs[x.RDI] == PA_TRACKER + 0xB0, "perp fee tracker lookup")
        who = c.memory.bytes_at(c.regs[x.RSI], 20)
        if who == bytes([7]) * 20:
            c.regs[x.RAX] = PA_REF_FEE
        elif who == bytes([8]) * 20:
            c.regs[x.RAX] = PA_DEV_FEE
        elif self.cur_case and self.cur_case.use_referral:
            c.regs[x.RAX] = PA_ACTIVE_FEE
        else:
            c.regs[x.RAX] = 0

    def _user_exists(self, c):
        who = c.memory.bytes_at(c.memory.read(c.regs[x.RDX], 8), 20)
        idx = self.user_order.get(who)
        c.regs[x.RAX] = (PA_IDX_SLOTS + 8 * (idx + 1)) if idx is not None else 0

    def _account_ptr(self, c):
        c.regs[x.RAX] = self.rows[self.cur_user]

    def _btree_insert(self, c):
        dest = c.memory.read(c.regs[x.RSI], 8)
        if dest == PA_CH + 0x128:
            self.touched.add(self.cur_user)
        else:
            require(dest == PA_CH + 0x110, "active_users insert target")
            self.active.add(self.cur_user)

    def _btree_remove(self, c):
        require(c.regs[x.RDI] == PA_CH + 0x110, "active_users remove target")
        self.active.discard(self.cur_user)

    def _asset_map_abs(self, c):
        require(c.regs[x.RDX] == self.cur_case.asset and c.regs[x.RSI] == PA_CH + 0xF0, "abs map key")

    def _return_abs(self, c):
        c.regs[x.RAX] = PA_ABSOLUTE

    def _asset_map_vol(self, c):
        require(c.regs[x.RDX] == self.cur_case.asset and c.regs[x.RSI] == PA_CH + 0x380, "vol map key")

    def _return_vol(self, c):
        c.regs[x.RAX] = PA_VOLUME

    def _oo_index(self, c):
        require(c.regs[x.RDI] == PA_CH + 0xA8, "oo leverage index map")
        who = c.memory.bytes_at(c.regs[x.RSI], 20)
        c.regs[x.RAX] = self.indices[who]

    def _shift_empty(self, c):
        require(c.regs[x.RDX] == 0, "shift_empty len==0")

    def _note_sat(self, _c):
        self.logs.append(0xC3)

    def _diag_log(self, c):
        self.logs.append(c.regs[x.RSI])

    def _distribute(self, c):
        self.dist_amounts = [to_i64(c.regs[x.RSI]), to_i64(c.regs[x.RDX])]

    def _memcpy(self, c):
        dst, src, n = c.regs[x.RDI], c.regs[x.RSI], c.regs[x.RDX]
        c.memory.copy(dst, src, n)
        c.regs[x.RAX] = dst

    def _memcmp(self, c):
        a = c.memory.bytes_at(c.regs[x.RDI], c.regs[x.RDX])
        b = c.memory.bytes_at(c.regs[x.RSI], c.regs[x.RDX])
        c.regs[x.RAX] = 0 if a == b else (MAX if a < b else 1)

    def _alloc(self, c):
        c.regs[x.RAX] = PA_ALLOC

    def _free(self, _c):
        pass

    def _once(self, _c):
        pass

    def _make_panic(self, handler: int):
        def _trap(c):
            loc = decode_panic_location(self.image, self.rel, c.regs)
            raise PanicTrap(handler, self.last_pc, loc)
        return _trap

    def step(self, row):
        self.last_pc = row.va
        if row.va == 0x4485B20:
            self.cur_side_idx = self.regs[x.RCX] & 1
            self.cur_user = self.memory.bytes_at(PA_FILL + 0x120 * self.cur_side_idx + 0xF8, 20)
        elif row.va == 0x4485D69:
            # Capture exact fee-scale arguments passed by 0x44859a0 to 0x3c15ba0 at 0x80(%rsp)..0x90(%rsp).
            req = self.regs[x.RDX]
            m = self.memory
            fs_tag = m.read(req + 0x00, 8)
            fs_mult = x.to_float(m.read(req + 0x08, 8)) if fs_tag != 0 else 0.0
            fs_reduced = bool(m.read(req + 0x10, 1)) if fs_tag != 0 else False
            self.fee_scale_args[self.cur_side_idx] = (fs_tag, fs_mult, fs_reduced)
        elif row.va == 0x4485D6E:
            # Capture exact 0x3c15ba0 fee quote written to 0x2a0(%rsp) before 0x44859a0 consumes it.
            base = self.regs[x.RSP] + 0x2A0
            m = self.memory
            ref_tag = m.read(base + 0x00, 8)
            referral = m.read(base + 0x08, 8) if (ref_tag & 1) else 0
            builder_tag = m.read(base + 0x28, 8)
            builder = m.read(base + 0x40, 8) if builder_tag != LIMIT else 0
            debit = m.read(base + 0x60, 8)
            rebate = m.read(base + 0x68, 8)
            trial = m.read(base + 0x70, 8)
            d0 = to_i64(m.read(base + 0x78, 8))
            d1 = to_i64(m.read(base + 0x80, 8))
            fs = self.fee_scale_args[self.cur_side_idx]
            require(fs is not None, "missing fee_scale capture at 0x4485d69")
            self.fee_quotes[self.cur_side_idx] = {
                "debit": debit,
                "rebate": rebate,
                "trial": trial,
                "referral": referral,
                "builder": builder,
                "dist": [d0, d1],
                "fee_scale_multiplier": fs[1],
                "fee_scale_reduced": fs[2],
            }
        return super().step(row)

    def probe(self, c: PerpApplyCase) -> dict:
        self.cur_case = c
        self.touched = set()
        self.active = set()
        self.rows = {}
        self.user_order = {}
        self.indices = {}
        self.dist_amounts = []
        self.fee_quotes = [None, None]
        self.fee_scale_args = [None, None]
        self.logs = []
        m = self.memory
        m.reset(0x5000)
        m.put_bytes(STATE, bytes(0x4800))

        dex, local = divmod(c.asset, 10000)
        put_u64s(m, PA_CH, 2, PA_META, 2)
        put_u64s(m, PA_CH + 0x50, dex)
        oracle_len = 2 if c.oracle_present else 0
        put_u64s(m, PA_CH + 0x148, oracle_len, PA_PRICES, oracle_len)
        if c.oracle_present:
            write_oracle_row(
                m, PA_PRICES + 96 * local, c.oracle_mark,
                spot_px=c.oracle_spot, ext_px=c.oracle_ext, ts_word=c.oracle_ts,
            )
            write_oracle_row(
                m, PA_PRICES + 96 * (1 - local), 10000,
                spot_px=10000, ext_px=10000, ts_word=c.oracle_ts,
            )
        m.write(PA_CH + 0x509, 1, c.default_max_lev)
        m.write(PA_META + 32 * local + 0x18, 4, 50)
        # Main DEX: CH+0x378 = LIMIT (no HIP-3 fee scale), CH+0x408 = LIMIT+1;
        # HIP-3 DEX: CH+0x378 = 0, CH+0x408 = LIMIT+1 if table present else 0.
        put_u64s(m, PA_CH + 0x378, LIMIT if dex == 0 else 0)
        put_u64s(m, PA_CH + 0x408, (LIMIT + 1) if (dex == 0 or c.hip3_has_table) else 0)
        put_u64s(m, PA_CH + 0x4A8, c.init_fee_pool)
        put_u64s(m, PA_CH + 0x4E8, c.init_zero_fee_vol)
        put_u64s(m, PA_CH + 0x98, SEEDS[0], SEEDS[1])

        # Margin table 50
        put_u64s(m, PA_CH + 0x30, LIMIT, PA_TABLES, 0, 1)
        m.write(PA_TABLES + 0x2F6, 2, 1)
        m.write(PA_TABLES + 0x2C8, 4, 50)
        put_u64s(m, PA_TABLES + 0x18, 1, PA_TIERS, 0, 1)
        put_u64s(m, PA_TIERS, 0, 0, 0, 0, c.tier_max_lev)

        # Fee tracker
        put_u64s(m, PA_TRACKER + 0x38, PA_FEE_TIERS, 3)
        m.put_bytes(PA_FEE_TIERS, struct.pack("<dddddd", 0.5, 0.125, 1.0, 0.25, 2.0, 0.375))
        m.put_bytes(PA_TRACKER + 0x68, struct.pack("<dd", c.cross_rate, c.add_rate))
        m.put_bytes(PA_TRACKER + 0x88, struct.pack("<dd", 0.125, 0.2))
        m.put_bytes(PA_ACTIVE_FEE, struct.pack("<Qdd", 1, c.cross_rate, c.add_rate))
        m.put_bytes(PA_ACTIVE_FEE + 0x28, struct.pack("<d", 0.0))
        m.put_bytes(PA_ACTIVE_FEE + 0x50, struct.pack("<dd", c.cross_rate, c.add_rate))
        m.put_bytes(PA_ACTIVE_FEE + 0x70, struct.pack("<Qd", 0, 1.0))
        put_u64s(m, PA_ACTIVE_FEE + 0xA0, 2, PA_VOL_MAP, 0, 1)
        m.put_bytes(PA_ACTIVE_FEE + 0xC4, struct.pack("<B20s", c.use_referral, bytes([7]) * 20))
        for other in (PA_REF_FEE, PA_DEV_FEE):
            put_u64s(m, other, 1)
            m.put_bytes(other + 0x28, struct.pack("<d", 1.0))

        # Two accounts (Bid = 0, Ask = 1)
        sides = [
            (PERP_USERS[c.bid_user], c.bid_szi, c.bid_isolated, c.bid_pos_raw, c.bid_cash, c.bid_lev, c.bid_missing_pos),
            (PERP_USERS[c.ask_user], c.ask_szi, c.ask_isolated, c.ask_pos_raw, c.ask_cash, c.ask_lev, c.ask_missing_pos),
        ]
        put_u64s(m, PA_CH + 0x60, 2, PA_ACCOUNT, 2)
        put_u64s(m, PA_IDX_SLOTS, 0, 1)
        for i, (who, szi, iso, pos_raw, cash, lev, missing_pos) in enumerate(sides):
            acc = PA_ACCOUNT + 0x98 * i
            pos_addr = PA_POSITIONS + 0x100 * i
            self.rows[who] = acc
            self.user_order[who] = i
            m.put_bytes(acc + 0x80, who)
            put_u64s(m, acc + 0x48, cash)
            present = 0 if missing_pos else 1
            put_u64s(m, acc, 4, pos_addr, 0, present)
            if present:
                put_u64s(m, pos_addr, c.asset, (lev << 32) | iso, pos_raw, szi, 71 + i, 81 + i, 91 + i, 101 + i, 50)
            nz = int(present and szi != 0)
            put_u64s(m, acc + 0x20, nz)
            if nz:
                self.active.add(who)
            # Open-order index
            idx_addr = PA_INDEX_BASE + 0x200 * i
            self.indices[who] = idx_addr
            put_u64s(m, idx_addr, 1, idx_addr + 0x80, 1)
            put_u64s(m, idx_addr + 0x48, c.aggregate)
            put_u64s(
                m, idx_addr + 0x80, 48000, 10203040, 4000123, 175, 80,
                c.old_size * (1 - 2 * i), c.old_leverage, 0, c.asset,
            )

            # Fill side slot
            fside = PA_FILL + 0x120 * i
            put_u64s(m, fside, 1, 100 + i)
            put_u64s(m, fside + 0x30, 2)  # fee_info = None initially
            if c.builder_fee >= 0:
                put_u64s(m, fside + 0xB8, 0, PA_SHARES, 0, c.builder_fee)
                m.put_bytes(fside + 0xD8, bytes([8]) * 20)
            else:
                put_u64s(m, fside + 0xB8, LIMIT)
            m.put_bytes(fside + 0xF8, who)

        # If a side is missing a position, set META only_isolated for that side's default
        if c.bid_missing_pos or c.ask_missing_pos:
            iso_flag = c.bid_isolated if c.bid_missing_pos else c.ask_isolated
            m.write(PA_META + 32 * local + 0x1C, 1, iso_flag)

        notional = (c.price * c.lots) & MAX
        put_u64s(m, PA_FILL + 0x240, c.price, c.asset, c.lots, notional)
        m.write(PA_FILL + 0x274, 1, c.taker_side)
        put_u64s(m, PA_VOLUME, c.init_recent_oi, c.init_abs_sizes)

        try:
            self.run(0x44859A0, {x.RDI: PA_CH, x.RSI: c.mode, x.RDX: PA_FILL, x.RCX: PA_TRACKER})
            out_sides = []
            for i, (who, _, _, _, _, _, _) in enumerate(sides):
                acc = self.rows[who]
                pos_ptr = m.read(acc + 8, 8) + 72 * m.read(acc + 16, 8)
                idx_addr = self.indices[who]
                is_iso = m.read(pos_ptr + 8, 1)
                lev_out = m.read(pos_ptr + 12, 4)
                pos_raw = to_i64(m.read(pos_ptr + 16, 8)) if is_iso else 0
                out_sides.append({
                    "cash": to_i64(m.read(acc + 0x48, 8)),
                    "nonzero_count": m.read(acc + 0x20, 8),
                    "active": who in self.active,
                    "touched": who in self.touched,
                    "is_isolated": bool(is_iso),
                    "leverage": lev_out,
                    "pos_raw_usd": pos_raw,
                    "szi": to_i64(m.read(pos_ptr + 24, 8)),
                    "entry_ntl": m.read(pos_ptr + 32, 8),
                    "word20": to_i64(m.read(pos_ptr + 40, 8)),
                    "word28": to_i64(m.read(pos_ptr + 48, 8)),
                    "margin_table_id": m.read(pos_ptr + 64, 4),
                    "oo_aggregate": m.read(idx_addr + 0x48, 8),
                    "oo_pos_szi": to_i64(m.read(idx_addr + 0xA8, 8)),
                    "oo_pos_lev": m.read(idx_addr + 0xB0, 4),
                    "fee_quote": self.fee_quotes[i],
                })
            return {
                "status": "ok",
                "fee_pool": to_i64(m.read(PA_CH + 0x4A8, 8)),
                "zero_fee_volume": m.read(PA_CH + 0x4E8, 8),
                "abs_sizes": m.read(PA_ABSOLUTE, 8),
                "recent_oi": to_i64(m.read(PA_VOLUME, 8)),
                "dist": self.dist_amounts,
                "sides": out_sides,
            }
        except PanicTrap as trap:
            # Capture side-0 cash at panic time to prove 0x42020f0 fee debit happened before 0x4472010 oracle panic!
            s0_cash = to_i64(m.read(self.rows[sides[0][0]] + 0x48, 8))
            return {
                "status": "panic",
                "location": trap.location,
                "caller": hex(trap.caller),
                "side0_cash_at_panic": s0_cash,
                "fee_quotes": self.fee_quotes,
            }


# ---------------------------------------------------------------------------
# Harness 3: 0x3c0c8b0 (SpotClearinghouse::apply_trade)
# ---------------------------------------------------------------------------

SP_CH, SP_TRACKER, SP_ACTIVE, SP_VOLUME, SP_PAIRS, SP_HALT, SP_FIXED = [
    STATE + o for o in (0x1000, 0x1800, 0x1B00, 0x1D00, 0x1F00, 0x2000, 0x2200)
]
SP_PAIR, SP_META, SP_ROWS, SP_BALANCES, SP_POOL, SP_ORACLE_POISON = [
    STATE + o for o in (0x2400, 0x2800, 0x2E00, 0x3400, 0x3800, 0x3C00)
]

SPOT_REAL = frozenset({
    0x3C0C8B0, 0x3C479C0, 0x3C4B280, 0x3D4E450, 0x3D4E560, 0x3D4E900,
    0x3C11DE0, 0x3C16680, 0x3C07600, 0x4556D70, 0x45584B0, 0x3876D40,
    0x63EFEC0, 0x3C17390, 0x3C15810, 0x3C154D0, 0x4561F70,
})


@dataclass(frozen=True)
class SpotApplyCase:
    name: str
    taker_side: int = 0  # 0=Bid, 1=Ask
    price: int = 50000
    lots: int = 10
    decimals: int = 3  # wei_decimals - sz_decimals
    bid_quote: int = 500001
    ask_base: int = 10002
    bid_hold: int = 500000
    ask_hold: int = 10000
    cross_rate: float = 0.00045
    add_rate: float = 0.0001
    bid_builder: int = -1
    ask_builder: int = -1
    mode: int = 1
    fixed_class2: int = 0
    quote_halted: int = 0
    base_share_units: int = -1  # -1=None, else units / 100_000
    quote_share_units: int = -1
    init_pool: int = 0
    init_recipient: int = 0
    halted_tree: int = 0
    missing_user: int = 0  # 0=none, 1=bid, 2=ask
    overlap_recipient: int = 0
    start_other: int = 23
    trial: int = 0
    referral: int = 0
    # Poisoned oracle state (to prove 0x3c0c8b0 performs zero oracle reads!)
    oracle_mark_poison: int = 50000
    oracle_ts_poison: int = 0x67000000


class SpotApplyMachine(x.Machine):
    def __init__(self, image: x.Image, patches=None):
        super().__init__(image, patches)
        self.rel = image.relative()
        self.real = SPOT_REAL
        self.memory.statics.update(GOT_SLOTS)
        self.memory.statics.update({
            0x64DF508: 0x64DF508,
            0x64FD9A8: 0,
            0x64FD958: 0,
            0x64FD960: 8,
            0x64FD968: 0,
            0x64FD970: 0,
        })
        self.calls = {
            0x4716CC0: self._spot_lookup,
            0x4716F00: self._tracker_lookup,
            0x4717440: self._hash_user,
            0x3EE69C0: self._resolve_user,
            0x4717FB0: self._account_row,
            0x3CCABB0: self._select_token,
            0x3F16820: self._balance_ptr,
            0x3C003C0: self._record_credit,
            0x3CD0DA0: self._select_pool,
            0x3F14F20: self._pool_ptr,
        }
        self.slots = {
            0x64DF508: self._memcpy,
            0x4524E40: self._diag_log,
            0x635DE30: self._free,
        }
        for handler in PANIC_HANDLERS:
            self.slots[handler] = self._make_panic(handler)
        self.cur_case: SpotApplyCase | None = None
        self.cur_user_idx = 0
        self.cur_cell = 0
        self.credits = 0
        self.pools = 0
        self.deficits = 0
        self.logs: list[str] = []
        self.fee_quotes: list[dict | None] = [None, None]
        self.fee_call_idx = 0
        self.last_pc = 0

    def _spot_lookup(self, c):
        require(c.regs[x.RDI] == SP_CH + 0x370, "spot user lookup")
        i = SPOT_USERS.index(c.memory.bytes_at(c.regs[x.RSI], 20))
        c.regs[x.RAX] = 0 if self.cur_case.missing_user == i + 1 else SP_ROWS + 0x80 * i

    def _tracker_lookup(self, c):
        require(c.regs[x.RDI] == SP_TRACKER + 0xB0, "spot fee tracker lookup")
        user = c.memory.bytes_at(c.regs[x.RSI], 20)
        c.regs[x.RAX] = SP_ACTIVE if user in SPOT_USERS[:2] and (self.cur_case.trial or self.cur_case.referral) else 0

    def _hash_user(self, c):
        self.cur_user_idx = SPOT_USERS.index(c.memory.bytes_at(c.regs[x.RDX], 20))
        c.regs[x.RAX] = self.cur_user_idx + 1

    def _resolve_user(self, c):
        require(c.regs[x.RDI] == SP_CH + 0x388 and c.regs[x.RSI] == self.cur_user_idx + 1, "spot resolve")
        ptr = c.memory.read(c.regs[x.RDX], 8)
        require(c.memory.bytes_at(ptr, 20) == SPOT_USERS[self.cur_user_idx], "spot resolve addr")
        c.regs[x.RAX] = 1

    def _account_row(self, c):
        c.regs[x.RAX] = SP_ROWS + 0x80 * self.cur_user_idx

    def _select_token(self, c):
        require(c.regs[x.RSI] == SP_ROWS + 0x80 * self.cur_user_idx, "spot balance row")
        token = c.regs[x.RDX]
        require(token in (0, 1), "spot token id")
        self.cur_cell = SP_BALANCES + self.cur_user_idx * 0x80 + 32 * token + 8

    def _balance_ptr(self, c):
        c.regs[x.RAX] = self.cur_cell

    def _record_credit(self, c):
        i = SPOT_USERS.index(c.memory.bytes_at(c.regs[x.RSI], 20))
        require(c.regs[x.RDI] == SP_CH + 0x590 and i == self.cur_user_idx, "spot credit track")
        self.credits |= 1 << (i * 2 + c.regs[x.RDX])

    def _select_pool(self, c):
        token = c.regs[x.RDX]
        require(c.regs[x.RSI] == SP_CH + 0x530 and token in (0, 1), "spot fee pool")
        self.cur_cell = SP_POOL + 8 * token
        self.pools |= 1 << token

    def _pool_ptr(self, c):
        c.regs[x.RAX] = self.cur_cell

    def _memcpy(self, c):
        dst, src, n = c.regs[x.RDI], c.regs[x.RSI], c.regs[x.RDX]
        c.memory.copy(dst, src, n)
        c.regs[x.RAX] = dst

    def _free(self, _c):
        pass

    def _diag_log(self, c):
        if c.regs[x.RSI] == 0x64766C0:
            self.deficits |= 1 << c.regs[x.R13]
            return
        self.logs.append({0x6487478: "s", 0x6487460: "a"}[c.regs[x.RSI]])

    def _make_panic(self, handler: int):
        def _trap(c):
            loc = decode_panic_location(self.image, self.rel, c.regs)
            raise PanicTrap(handler, self.last_pc, loc)
        return _trap

    def step(self, row):
        self.last_pc = row.va
        if row.va == 0x3C0D1E3:
            self.fee_out_ptr = self.regs[x.RDI]
        elif row.va == 0x3C0D1E8:
            # Capture exact 0x3c11de0 SpotFeeQuote returned to 0x3c0c8b0.
            m = self.memory
            at = self.fee_out_ptr
            ref_tag = m.read(at + 0x00, 8)
            referral = m.read(at + 0x08, 8) if ref_tag == 1 else None
            b_tag = m.read(at + 0x28, 8)
            builder = m.read(at + 0x40, 8) if b_tag != LIMIT else None
            debit = m.read(at + 0x60, 8)
            rebate = m.read(at + 0x68, 8)
            trial = m.read(at + 0x70, 8)
            idx = self.fee_call_idx
            self.fee_call_idx += 1
            if idx < 2:
                self.fee_quotes[idx] = {
                    "debit": debit,
                    "rebate": rebate,
                    "referral": referral,
                    "builder": builder,
                    "trial": trial,
                }
        return super().step(row)

    def probe(self, c: SpotApplyCase) -> dict:
        self.cur_case = c
        self.credits = self.pools = self.deficits = 0
        self.logs = []
        self.fee_quotes = [None, None]
        self.fee_call_idx = 0
        m = self.memory
        m.reset(0x5000)
        m.put_bytes(STATE, bytes(0x4000))

        # Write poisoned oracle row in unused heap region; verify untouched after run.
        write_oracle_row(
            m, SP_ORACLE_POISON, c.oracle_mark_poison,
            spot_px=c.oracle_mark_poison, ext_px=c.oracle_mark_poison, ts_word=c.oracle_ts_poison,
        )
        oracle_snapshot = m.bytes_at(SP_ORACLE_POISON, 96)

        put_u64s(m, SP_CH + 0x10, 1, SP_PAIRS, 1, 2, SP_META, 2)
        put_u64s(m, SP_PAIRS, 1, 0)  # base=1, quote=0
        m.put_bytes(SP_META + 0x158 + 0x48, bytes((0, c.decimals)))
        m.put_bytes(SP_TRACKER + 0x78, struct.pack("<dd", c.cross_rate, c.add_rate))
        m.put_bytes(SP_TRACKER + 0x88, struct.pack("<dd", 0.125, 0.2))
        put_u64s(m, SP_ACTIVE, 1)
        m.put_bytes(SP_ACTIVE + 0x18, struct.pack("<dd", c.cross_rate, c.add_rate))
        m.put_bytes(SP_ACTIVE + 0x60, struct.pack("<ddQd", 0.002, 0.001, c.trial, 1.0))
        put_u64s(m, SP_ACTIVE + 0xA0, 1, SP_VOLUME, 0, 0)
        m.write(SP_ACTIVE + 0xC4, 1, c.referral)
        m.put_bytes(SP_ACTIVE + 0xC5, bytes([7]) * 20)
        m.put_bytes(SP_CH + 0x1C8, struct.pack("<d", 1.5))

        if c.fixed_class2:
            put_u64s(m, SP_CH + 0x210, SP_FIXED, 0, 1)
            m.write(SP_FIXED + 0x62, 2, 1)
            put_u64s(m, SP_FIXED + 8, 1)
        if c.halted_tree:
            put_u64s(m, SP_CH + 0x2F8, LIMIT, SP_HALT, 0, 1 + c.quote_halted)
            m.write(SP_HALT + 0x62, 2, 1 + c.quote_halted)
            put_u64s(m, SP_HALT + 8, 0, 1)
        else:
            put_u64s(m, SP_CH + 0x2F8, 2, SP_HALT, 0, 1 + c.quote_halted)
            put_u64s(m, SP_HALT, 0, 0, 1, 0)

        for tok, units in enumerate((c.quote_share_units, c.base_share_units)):
            tmeta = SP_META + tok * 0x158
            if units >= 0:
                put_u64s(m, tmeta + 0x118, units)
                m.write(tmeta + 0x142, 1, 1)
                m.put_bytes(tmeta + 0x143, SPOT_USERS[1 - tok if c.overlap_recipient else 2 + tok])
            put_u64s(m, SP_POOL + 8 * tok, c.init_pool)

        for i in range(4):
            at = SP_BALANCES + i * 0x80
            put_u64s(m, SP_ROWS + i * 0x80, 2, at, 0, 2)
            for tok in range(2):
                total = (c.ask_base if i else c.bid_quote) if i == tok else (c.init_recipient if i > 1 else c.start_other)
                hold = (c.ask_hold if i else c.bid_hold) if i == tok else 0
                put_u64s(m, at + 32 * tok, tok, total, hold, 59 + i)

        for i, bfee in enumerate((c.bid_builder, c.ask_builder)):
            at = SP_PAIR + 0x128 * i
            put_u64s(m, at, 1)
            put_u64s(m, at + 0x38, 2)
            put_u64s(m, at + 0xC0, LIMIT if bfee < 0 else 0, 8, 0, max(0, bfee))
            m.put_bytes(at + 0xE0, bytes([8]) * 20)
            m.put_bytes(at + 0x100, SPOT_USERS[i])

        put_u64s(m, SP_PAIR + 0x250, c.price, 0, c.lots, (c.price * c.lots) & MAX)
        m.write(SP_PAIR + 0x284, 1, c.taker_side)

        self.run(0x3C0C8B0, {x.RDI: SP_CH, x.RSI: c.mode, x.RDX: SP_PAIR, x.RCX: SP_TRACKER})
        require(m.bytes_at(SP_ORACLE_POISON, 96) == oracle_snapshot, "spot apply untouched oracle")

        users_out = []
        for i in range(4):
            if c.missing_user == i + 1:
                users_out.append(None)
                continue
            toks = []
            for tok in range(2):
                at = SP_BALANCES + i * 0x80 + tok * 32
                require(m.read(at + 24, 8) == 59 + i, "spot entry_ntl preserved")
                toks.append([m.read(at + 8, 8), m.read(at + 16, 8)])
            users_out.append(toks)

        return {
            "status": "ok",
            "pool_mask": self.pools,
            "credit_mask": self.credits,
            "deficit_mask": self.deficits,
            "logs": "".join(self.logs),
            "users": users_out,
            "pools": [m.read(SP_POOL, 8), m.read(SP_POOL + 8, 8)],
            "fee_quotes": self.fee_quotes,
        }


# ---------------------------------------------------------------------------
# Curated Vector Suites (Oracle Freshness/Staleness/Missing/Zero/Neg + Closes)
# ---------------------------------------------------------------------------

def build_limit_cases() -> list[LimitCase]:
    return [
        # 1. Fresh vs Stale timestamps + poisoned spot/ext prices (must match bit-for-bit!)
        LimitCase("lim_fresh_cross_open", kind=0, pos=0, side=0, price=50000, oracle_mark=50000, oracle_spot=50000, oracle_ext=50000, oracle_ts=0x67000100, cash=3000000),
        LimitCase("lim_stale_ts_cross_open", kind=0, pos=0, side=0, price=50000, oracle_mark=50000, oracle_spot=9999999, oracle_ext=1, oracle_ts=0x00000001, cash=3000000),
        LimitCase("lim_fresh_iso_partial_close", kind=0, pos=20, side=1, isolated=1, raw_usd=200000, price=50000, oracle_mark=50000, oracle_ts=0x67000100),
        LimitCase("lim_stale_ts_iso_partial_close", kind=0, pos=20, side=1, isolated=1, raw_usd=200000, price=50000, oracle_mark=50000, oracle_spot=0, oracle_ext=0, oracle_ts=0),
        # 2. Diverged stale mark price (mark far below / above fill price)
        LimitCase("lim_stale_mark_low_cross_flip", kind=0, pos=-20, side=0, price=60000, oracle_mark=40000, cash=1200000, fee_rate=0.00035),
        LimitCase("lim_stale_mark_high_iso_close", kind=0, pos=-20, side=0, isolated=1, raw_usd=1050000, price=52000, oracle_mark=55000),
        LimitCase("lim_stale_mark_low_iso_long_underwater", kind=0, pos=20, side=1, isolated=1, raw_usd=-900000, price=46000, oracle_mark=44000),
        # 3. Missing oracle row -> exact panic at oracle.rs:433:18
        LimitCase("lim_missing_oracle_cross", kind=0, oracle_present=0, pos=-20, side=0),
        LimitCase("lim_missing_oracle_resting_reduce", kind=1, reduce_only=1, oracle_present=0, pos=-20, side=0),
        # 4. Zero oracle price (mark_px == 0)
        LimitCase("lim_zero_oracle_cap_some_div0", kind=0, oracle_mark=0, cap=10000000, pos=0, side=0),
        LimitCase("lim_zero_oracle_resting_div0", kind=1, reduce_only=0, oracle_mark=0, cap=-1, pos=-20, side=0),
        LimitCase("lim_zero_oracle_resting_reduce_div0", kind=1, reduce_only=1, oracle_mark=0, cap=-1, pos=-20, side=0),
        LimitCase("lim_zero_oracle_resting_priv_div0", kind=1, reduce_only=0, privileged=1, oracle_mark=0, cap=-1, pos=-20, side=0),
        LimitCase("lim_zero_oracle_match_bid_open", kind=0, oracle_mark=0, cap=-1, pos=0, side=0, price=50000, cash=1000000),
        LimitCase("lim_zero_oracle_match_ask_zero", kind=0, oracle_mark=0, cap=-1, pos=0, side=1, price=50000, cash=1000000),
        LimitCase("lim_zero_oracle_match_long_full_close", kind=0, oracle_mark=0, cap=-1, pos=20, side=1, price=50000, cash=1000000),
        LimitCase("lim_zero_oracle_match_short_flip", kind=0, oracle_mark=0, cap=-1, pos=-20, side=0, price=50000, cash=2000000),
        LimitCase("lim_zero_oracle_match_short_underwater_losing", kind=0, oracle_mark=0, cap=-1, pos=-20, side=0, price=50000, cash=500000),
        LimitCase("lim_zero_oracle_match_iso_long_underwater", kind=0, oracle_mark=0, cap=-1, isolated=1, pos=20, side=1, raw_usd=-1, price=50000),
        # 5. Negative oracle price (mark_px < 0)
        LimitCase("lim_neg_oracle_cross_pos_panic", kind=0, oracle_mark=-50000, cap=-1, pos=-20, side=0, cash=2000000),
        LimitCase("lim_neg_oracle_iso_pos_zero", kind=0, oracle_mark=-50000, cap=-1, isolated=1, pos=20, side=1, raw_usd=2000000, price=50000),
        LimitCase("lim_neg_oracle_zero_szi_pos_panic", kind=0, oracle_mark=-50000, cap=-1, pos=0, leverage=10, side=0, cash=2000000, price=50000),
        LimitCase("lim_neg_oracle_no_pos_cross_match", kind=0, oracle_mark=-50000, cap=-1, pos=0, leverage=-1, side=0, cash=2000000, price=50000),
        # 6. Partial close, exact full close, close-and-flip, reduce_only (cross & isolated)
        LimitCase("lim_cross_reduce_only_partial", kind=1, reduce_only=1, pos=-50, side=0, quantity=25, cash=3000000),
        LimitCase("lim_cross_reduce_only_exact_full", kind=1, reduce_only=1, pos=-50, side=0, quantity=50, cash=3000000),
        LimitCase("lim_cross_reduce_only_clamped", kind=1, reduce_only=1, pos=-50, side=0, quantity=80, cash=3000000),
        LimitCase("lim_cross_long_exact_full_and_flip", kind=0, pos=20, side=1, price=50000, oracle_mark=50000, cash=100000, leverage=10, cap=-1),
        LimitCase("lim_iso_long_reduce_only_full", kind=1, reduce_only=1, isolated=1, pos=20, side=1, raw_usd=100000, quantity=30),
        LimitCase("lim_iso_short_match_flip", kind=0, isolated=1, pos=-20, side=0, raw_usd=1400000, cash=200000, price=50000, oracle_mark=50000, leverage=10, cap=-1),
        # 7. Underwater & margin-constrained closes (cross: Initial vs Maintenance vs Backstop vs Deep)
        LimitCase("lim_cross_initial_losing_close_short", kind=0, pos=-20, side=0, cash=1150000, price=60000, oracle_mark=50000, fee_rate=0.0, tier=25, cap=10000000),
        LimitCase("lim_cross_maint_pos_losing_close_short", kind=0, pos=-20, side=0, cash=1025000, price=51500, oracle_mark=50000, fee_rate=0.0, tier=25, cap=10000000),
        LimitCase("lim_cross_backstop_losing_close_short", kind=0, pos=-20, side=0, cash=1016000, price=51000, oracle_mark=50000, fee_rate=0.00035, tier=25, cap=10000000),
        LimitCase("lim_cross_deep_underwater_zero", kind=0, pos=-20, side=0, cash=990000, price=50000, oracle_mark=50000, tier=25, cap=10000000),
        LimitCase("lim_cross_maint_losing_close_long_rebate", kind=0, pos=20, side=1, cash=-979999, price=49100, oracle_mark=50000, fee_rate=-0.002, tier=25, cap=10000000),
        LimitCase("lim_cross_backstop_losing_close_long", kind=0, pos=20, side=1, cash=-985000, price=49000, oracle_mark=50000, fee_rate=0.00035, tier=25, cap=10000000),
        # 8. Isolated underwater early zero vs isolated slippage losing_close
        LimitCase("lim_iso_underwater_immediate_zero", kind=0, isolated=1, pos=-20, side=0, raw_usd=999999, cash=5000000, price=50000, oracle_mark=50000),
        LimitCase("lim_iso_positive_eq_maint_losing_close", kind=0, isolated=1, pos=-20, side=0, raw_usd=1150000, cash=400000, price=60000, oracle_mark=50000, fee_rate=0.0),
        LimitCase("lim_iso_positive_eq_backstop_losing_close", kind=0, isolated=1, pos=-20, side=0, raw_usd=1016000, cash=400000, price=51000, oracle_mark=50000, fee_rate=0.00035),
        LimitCase("lim_iso_long_slippage_losing_close", kind=0, isolated=1, pos=20, side=1, raw_usd=-985000, cash=400000, price=49000, oracle_mark=50000, fee_rate=0.00035),
        # 9. Stale margin_table_id, multi-tier, open-order debit, extra_margin, peer position, HIP-3
        LimitCase("lim_stale_table_non_priv", kind=1, pos=-50, side=0, quantity=26, stale_table=1, privileged=0, cash=3000000),
        LimitCase("lim_stale_table_priv", kind=1, pos=-50, side=0, quantity=26, stale_table=1, privileged=1, cash=3000000),
        LimitCase("lim_multi_tier_deduction_cap", kind=0, pos=-20, side=0, cash=1045000, price=51700, oracle_mark=50000, tier=25, cap=10000000, tier2=10, threshold=500000, cap2=3000000, deduction=16000, leverage=11),
        LimitCase("lim_open_order_debit_resting", kind=1, pos=-20, side=0, quantity=1000, oo_present=1, old_mark=48000, bid_ntl=1200000, ask_ntl=1800000, bid_sz=25, ask_sz=40, old_pos=5, old_lev=15, aggregate=300000, cash=3000000),
        LimitCase("lim_extra_margin_neg_fee_pos", kind=0, pos=-20, side=0, price=60000, oracle_mark=50000, extra_margin=-100000, fee_rate=0.002, cash=1200000),
        LimitCase("lim_hip3_peer_cross_pos", asset=10001, kind=0, pos=-20, side=0, peer_pos=50, peer_mark=10000, cash=2000000, privileged=1),
        LimitCase("lim_no_account_default_lev", kind=0, leverage=-2, pos=0, side=0, cash=0, default_max_lev=5),
        # 10. Regression vectors: i64::MIN open-order row saturation & AV < 0 before margin_used >= 2^63
        LimitCase("lim_oo_row_i64_min_pos_normal", kind=1, pos=-20, side=0, quantity=1000, oo_present=1, old_mark=0, bid_ntl=1200000, ask_ntl=1800000, bid_sz=25, ask_sz=40, old_pos=-LIMIT, old_lev=15, aggregate=300000, cash=3000000),
        LimitCase("lim_oo_row_i64_min_pos_max_opp", kind=1, pos=-20, side=0, quantity=1000, oo_present=1, old_mark=0, bid_ntl=MAX, ask_ntl=1800000, bid_sz=MAX, ask_sz=40, old_pos=-LIMIT, old_lev=15, aggregate=300000, cash=3000000),
        LimitCase("lim_huge_margin_used_neg_av_ok", kind=0, oracle_mark=1, peer_mark=1, pos=8500000000000000000, leverage=1, peer_pos=-8500000000000000000, cash=-100, cap=-1, side=0, price=1),
        LimitCase("lim_huge_margin_used_extra_neg_av_ok", kind=0, oracle_mark=1, peer_mark=1, pos=8500000000000000000, leverage=1, peer_pos=-8500000000000000000, cash=100, extra_margin=-200, cap=-1, side=0, price=1),
        LimitCase("lim_huge_margin_used_pos_av_panic", kind=0, oracle_mark=1, peer_mark=1, pos=8500000000000000000, leverage=1, peer_pos=-8500000000000000000, cash=100, cap=-1, side=0, price=1),
    ]


def build_perp_apply_cases() -> list[PerpApplyCase]:
    return [
        # 1. Fresh vs Stale OracleRow timestamps & poisoned spot/ext (must match bit-for-bit!)
        PerpApplyCase("perp_fresh_cross_partial_close", price=50000, lots=10, bid_szi=-20, ask_szi=20, oracle_mark=50000, oracle_spot=50000, oracle_ext=50000, oracle_ts=0x67000100),
        PerpApplyCase("perp_stale_ts_cross_partial_close", price=50000, lots=10, bid_szi=-20, ask_szi=20, oracle_mark=50000, oracle_spot=1, oracle_ext=9999999, oracle_ts=0x00000001),
        PerpApplyCase("perp_fresh_iso_open", price=50000, lots=10, bid_szi=0, ask_szi=0, bid_isolated=1, ask_isolated=1, bid_pos_raw=0, ask_pos_raw=0, oracle_mark=50000, oracle_ts=0x67000100),
        PerpApplyCase("perp_stale_ts_iso_open", price=50000, lots=10, bid_szi=0, ask_szi=0, bid_isolated=1, ask_isolated=1, bid_pos_raw=0, ask_pos_raw=0, oracle_mark=50000, oracle_spot=0, oracle_ext=0, oracle_ts=0),
        # 2. Diverged stale mark price on isolated opens & flips (Long min(px,mark), Short max(px,mark))
        PerpApplyCase("perp_stale_mark_low_iso_open", price=50000, lots=10, bid_szi=0, ask_szi=0, bid_isolated=1, ask_isolated=1, bid_pos_raw=0, ask_pos_raw=0, oracle_mark=40000),
        PerpApplyCase("perp_stale_mark_high_iso_open", price=50000, lots=10, bid_szi=0, ask_szi=0, bid_isolated=1, ask_isolated=1, bid_pos_raw=0, ask_pos_raw=0, oracle_mark=65000),
        PerpApplyCase("perp_stale_mark_diverged_iso_flip", price=50000, lots=30, bid_szi=-20, ask_szi=20, bid_isolated=1, ask_isolated=1, bid_pos_raw=1400000, ask_pos_raw=-600000, oracle_mark=42000),
        # 3. Missing oracle row -> panics at oracle.rs:433:18 AFTER side-0 fee debit!
        PerpApplyCase("perp_missing_oracle_panic_after_fee", oracle_present=0, price=50000, lots=10, bid_szi=-20, ask_szi=20, bid_cash=5000000, cross_rate=0.00045, add_rate=0.0001),
        PerpApplyCase("perp_missing_oracle_priv_side0_panic", oracle_present=0, bid_user=2, price=50000, lots=10, bid_szi=-20, ask_szi=20, bid_cash=5000000),
        # 4. Zero oracle price (mark_px == 0) -> live cross & isolated open, close, flip!
        PerpApplyCase("perp_zero_oracle_cross_partial_close", oracle_mark=0, price=50000, lots=10, bid_szi=-20, ask_szi=20),
        PerpApplyCase("perp_zero_oracle_iso_open_min_max", oracle_mark=0, price=50000, lots=10, bid_szi=0, ask_szi=0, bid_isolated=1, ask_isolated=1, bid_pos_raw=0, ask_pos_raw=0),
        PerpApplyCase("perp_zero_oracle_iso_full_close", oracle_mark=0, price=50000, lots=20, bid_szi=-20, ask_szi=20, bid_isolated=1, ask_isolated=1, bid_pos_raw=1200000, ask_pos_raw=-800000),
        PerpApplyCase("perp_zero_oracle_iso_flip", oracle_mark=0, price=50000, lots=30, bid_szi=-20, ask_szi=20, bid_isolated=1, ask_isolated=1, bid_pos_raw=1200000, ask_pos_raw=-800000),
        # 5. Negative oracle price (mark_px < 0) & tag-2 position apply rejection
        PerpApplyCase("perp_neg_oracle_cross_pos_panic", oracle_mark=-50000, price=50000, lots=10, bid_szi=-20, ask_szi=20),
        PerpApplyCase("perp_neg_oracle_iso_short_panic", oracle_mark=-50000, price=50000, lots=10, bid_szi=0, ask_szi=0, bid_isolated=1, ask_isolated=1, bid_pos_raw=0, ask_pos_raw=0),
        PerpApplyCase("perp_tag2_price_overflow_panic", bid_user=2, oracle_mark=50000, price=LIMIT, lots=1, bid_szi=0, ask_szi=0, bid_isolated=1, ask_isolated=1, bid_pos_raw=0, ask_pos_raw=0, cross_rate=0.0, add_rate=0.0),
        # 6. Cross partial close, exact full close to zero, close-and-flip
        PerpApplyCase("perp_cross_exact_full_close", price=52000, lots=20, bid_szi=-20, ask_szi=20, bid_cash=3000000, ask_cash=1000000),
        PerpApplyCase("perp_cross_close_and_flip", price=51000, lots=35, bid_szi=-20, ask_szi=20, bid_cash=4000000, ask_cash=4000000),
        PerpApplyCase("perp_cross_underwater_partial_close", price=55000, lots=10, bid_szi=-20, ask_szi=20, bid_cash=950000, ask_cash=2000000, oracle_mark=50000),
        PerpApplyCase("perp_cross_underwater_full_close", price=55000, lots=20, bid_szi=-20, ask_szi=20, bid_cash=950000, ask_cash=2000000, oracle_mark=50000),
        # 7. Isolated partial close (healthy proportional release vs underwater deficit retention!)
        PerpApplyCase("perp_iso_healthy_partial_close", price=50000, lots=10, bid_szi=-20, ask_szi=20, bid_isolated=1, ask_isolated=1, bid_pos_raw=1300000, ask_pos_raw=-700000, oracle_mark=50000),
        PerpApplyCase("perp_iso_underwater_partial_close_deficit_retained", price=55000, lots=10, bid_szi=-20, ask_szi=20, bid_isolated=1, ask_isolated=1, bid_pos_raw=1050000, ask_pos_raw=-1200000, oracle_mark=50000),
        # 8. Isolated exact full close to zero (healthy & underwater deficit sweep to cross)
        PerpApplyCase("perp_iso_healthy_full_close", price=49000, lots=20, bid_szi=-20, ask_szi=20, bid_isolated=1, ask_isolated=1, bid_pos_raw=1200000, ask_pos_raw=-800000, oracle_mark=50000),
        PerpApplyCase("perp_iso_underwater_full_close_sweep", price=55000, lots=20, bid_szi=-20, ask_szi=20, bid_isolated=1, ask_isolated=1, bid_pos_raw=1020000, ask_pos_raw=-1150000, oracle_mark=50000),
        # 9. Isolated close-and-flip (healthy & underwater, long->short & short->long)
        PerpApplyCase("perp_iso_healthy_flip", price=50000, lots=30, bid_szi=-20, ask_szi=20, bid_isolated=1, ask_isolated=1, bid_pos_raw=1300000, ask_pos_raw=-700000, oracle_mark=50000),
        PerpApplyCase("perp_iso_underwater_flip", price=54000, lots=30, bid_szi=-20, ask_szi=20, bid_isolated=1, ask_isolated=1, bid_pos_raw=1020000, ask_pos_raw=-1150000, oracle_mark=50000),
        # 10. Mixed cross vs isolated, missing position materialization, privileged, fees, HIP-3
        PerpApplyCase("perp_mixed_cross_bid_iso_ask", price=50000, lots=15, bid_szi=-20, ask_szi=20, bid_isolated=0, ask_isolated=1, ask_pos_raw=-700000),
        PerpApplyCase("perp_missing_pos_materialize_cross", price=50000, lots=10, bid_szi=0, ask_szi=0, bid_missing_pos=1, ask_missing_pos=1, bid_isolated=0, ask_isolated=0),
        PerpApplyCase("perp_missing_pos_materialize_iso", price=50000, lots=10, bid_szi=0, ask_szi=0, bid_missing_pos=1, ask_missing_pos=1, bid_isolated=1, ask_isolated=1),
        PerpApplyCase("perp_privileged_bid_exempt", bid_user=2, price=50000, lots=10, bid_szi=-20, ask_szi=20, taker_side=0),
        PerpApplyCase("perp_maker_rebate_and_referral_builder", price=50000, lots=20, bid_szi=-20, ask_szi=20, cross_rate=0.0005, add_rate=-0.0002, use_referral=1, builder_fee=10, taker_side=1),
        PerpApplyCase("perp_zero_fee_volume_accum", price=50000, lots=20, bid_szi=-20, ask_szi=20, cross_rate=0.0, add_rate=0.0, init_zero_fee_vol=777),
        PerpApplyCase("perp_hip3_asset_skips_recent_oi", asset=10001, hip3_has_table=0, price=50000, lots=10, bid_szi=-20, ask_szi=20, init_recent_oi=55555, init_abs_sizes=800),
        PerpApplyCase("perp_hip3_table_present_scale_1x", asset=10001, hip3_has_table=1, price=50000, lots=10, bid_szi=-20, ask_szi=20, init_recent_oi=55555, init_abs_sizes=800),
        PerpApplyCase("perp_taker_bid_mode1_flip", taker_side=0, mode=1, price=50000, lots=25, bid_szi=-10, ask_szi=15, bid_lev=5, ask_lev=20),
    ]


def build_spot_apply_cases() -> list[SpotApplyCase]:
    return [
        # 1. Oracle-independence proof (fresh vs stale vs zero vs negative oracle -> bit-identical!)
        SpotApplyCase("spot_fresh_oracle_baseline", taker_side=0, oracle_mark_poison=50000, oracle_ts_poison=0x67000100),
        SpotApplyCase("spot_stale_oracle_identical", taker_side=0, oracle_mark_poison=1, oracle_ts_poison=0),
        SpotApplyCase("spot_zero_oracle_identical", taker_side=0, oracle_mark_poison=0, oracle_ts_poison=0),
        SpotApplyCase("spot_neg_oracle_identical", taker_side=0, oracle_mark_poison=-50000, oracle_ts_poison=0xFFFFFFFF),
        # 2. Partial vs exact full balance spend (Bid taker & Ask taker)
        SpotApplyCase("spot_ask_taker_partial", taker_side=1, price=50000, lots=10, decimals=3, bid_quote=700000, ask_base=20000, bid_hold=600000, ask_hold=15000),
        SpotApplyCase("spot_exact_full_spend_both_zero", taker_side=0, price=50000, lots=10, decimals=3, bid_quote=500000, ask_base=10000, bid_hold=500000, ask_hold=10000),
        SpotApplyCase("spot_exact_full_spend_ask_taker", taker_side=1, price=50000, lots=10, decimals=3, bid_quote=500000, ask_base=10000, bid_hold=500000, ask_hold=10000),
        # 3. Hold underflow clamp (emits hold_sub_sat, preserves entry_ntl)
        SpotApplyCase("spot_hold_underflow_clamp_both", taker_side=0, bid_hold=0, ask_hold=0, add_rate=-0.0002),
        SpotApplyCase("spot_hold_partial_underflow", taker_side=1, bid_hold=100, ask_hold=50),
        # 4. Early exit with zero writes (insufficient balance, missing user, overflow)
        SpotApplyCase("spot_early_exit_insufficient_bid", bid_quote=499999),
        SpotApplyCase("spot_early_exit_insufficient_ask", ask_base=9999),
        SpotApplyCase("spot_early_exit_missing_bid_user", missing_user=1, bid_quote=0),
        SpotApplyCase("spot_early_exit_missing_ask_user", missing_user=2, ask_base=0),
        SpotApplyCase("spot_early_exit_quote_overflow", price=MAX, lots=2),
        SpotApplyCase("spot_early_exit_base_wei_overflow", price=1, lots=MAX, decimals=3),
        # 5. Class-2 exemption & quote_halted
        SpotApplyCase("spot_class2_fee_exempt", fixed_class2=1),
        SpotApplyCase("spot_quote_halted_flat", quote_halted=1, base_share_units=50000, quote_share_units=50000),
        SpotApplyCase("spot_quote_halted_tree", halted_tree=1, quote_halted=1, base_share_units=50000, quote_share_units=50000),
        # 6. Maker rebates & fee pool deficit drawdown (both base and quote legs)
        SpotApplyCase("spot_rebate_base_and_quote_deficit", taker_side=0, add_rate=-0.003, base_share_units=50000, quote_share_units=50000, init_pool=100),
        SpotApplyCase("spot_rebate_ask_taker_pool_drawdown", taker_side=1, add_rate=-0.002, bid_hold=0, ask_hold=0, init_pool=400),
        # 7. Deployer fee share (normal, 1.01 boundary, >1.01 zeroed, overlapping recipient, u64::MAX saturation)
        SpotApplyCase("spot_deployer_share_50pct", taker_side=0, base_share_units=50000, quote_share_units=50000),
        SpotApplyCase("spot_deployer_share_tree_ask_taker", taker_side=1, halted_tree=1, base_share_units=50000, quote_share_units=50000),
        SpotApplyCase("spot_deployer_share_101pct_sat", base_share_units=101000, quote_share_units=100001, init_recipient=MAX - 1),
        SpotApplyCase("spot_deployer_share_over_101pct_zeroed", base_share_units=101001, quote_share_units=100001, init_pool=MAX - 1),
        SpotApplyCase("spot_deployer_share_overlap_user", base_share_units=25000, quote_share_units=25000, overlap_recipient=1),
        # 8. Referral, builder, and trial fee splits (mode=0 & mode=1)
        SpotApplyCase("spot_referral_builder_trial_mode1", trial=1, referral=1, bid_builder=10, ask_builder=20, mode=1),
        SpotApplyCase("spot_referral_builder_trial_mode0", trial=1, referral=1, bid_builder=2, ask_builder=7, mode=0),
    ]


# ---------------------------------------------------------------------------
# Static ELF / FDE / GOT / Constant / Location Checks
# ---------------------------------------------------------------------------

def run_static_checks(image: x.Image, out: list[str]) -> None:
    require(sha256_bytes(image.blob) == TARGET_SHA256, "target hl-node #115 SHA-256 mismatch")
    out.append(f"ok   binary sha256 {TARGET_SHA256}")

    for start, end in sorted(FDES.items()):
        got = image.exact_fde(start)
        require(got == (start, end), f"FDE mismatch at {start:#x}: got {got}, want {(start, end)}")
    out.append(f"ok   fdes verified ({len(FDES)} exact .eh_frame extents)")

    rel = image.relative()
    for slot, target in sorted(GOT_SLOTS.items()):
        require(rel.get(slot) == target, f"GOT slot {slot:#x} -> {rel.get(slot)} != {target:#x}")
    out.append(f"ok   got slots verified ({len(GOT_SLOTS)} R_X86_64_RELATIVE entries)")

    # Verify .rodata constants
    require(struct.unpack("<d", blob(image, 0x459BA0, 8))[0] == 1e-15, "0x459ba0 == 1e-15")
    require(struct.unpack("<d", blob(image, 0x458FA0, 8))[0] == -1e-15, "0x458fa0 == -1e-15")
    require(struct.unpack("<d", blob(image, 0x4590B8, 8))[0] == 1.01, "0x4590b8 == 1.01")
    require(struct.unpack("<d", blob(image, 0x459510, 8))[0] == 100000.0, "0x459510 == 100000.0")
    require(struct.unpack("<d", blob(image, 0x4592B0, 8))[0] == 1.0, "0x4592b0 == 1.0")
    require(struct.unpack("<d", blob(image, 0x4593D0, 8))[0] == 5.0, "0x4593d0 == 5.0")
    require(blob(image, 0x4553C0, 16) == bytes(16), "0x4553c0 == 16 zero bytes")
    out.append("ok   rodata constants verified (7 anchors)")

    # Verify panic Location records
    for loc_va, expected_loc in sorted(PANIC_LOCATIONS.items()):
        got_loc = image.location(loc_va, rel)
        require(got_loc == expected_loc, f"Location {loc_va:#x}: got {got_loc}, want {expected_loc}")
    out.append(f"ok   panic locations verified ({len(PANIC_LOCATIONS)} records)")

    # Verify call edges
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
# Emulation + ELF Mutation Controls
# ---------------------------------------------------------------------------

def run_emulation(image: x.Image, out: list[str]) -> tuple[list[dict], dict[str, dict]]:
    vectors: list[dict] = []
    by_name: dict[str, dict] = {}

    lim_cases = build_limit_cases()
    lim_cpu = LimitMachine(image)
    lim_status = Counter()
    for c in lim_cases:
        res = lim_cpu.probe(c)
        lim_status[res["status"]] += 1
        rec = {"target": "0x447fe90", "name": c.name, "input": vars(c), "output": res}
        vectors.append(rec)
        by_name[c.name] = rec
    # Prove fresh vs stale OracleRow timestamps yield bit-identical outputs!
    require(
        by_name["lim_fresh_cross_open"]["output"] == by_name["lim_stale_ts_cross_open"]["output"],
        "0x447fe90 cross fresh vs stale timestamp invariance",
    )
    require(
        by_name["lim_fresh_iso_partial_close"]["output"] == by_name["lim_stale_ts_iso_partial_close"]["output"],
        "0x447fe90 isolated fresh vs stale timestamp invariance",
    )
    out.append(
        f"ok   0x447fe90 emulated ({len(lim_cases)} vectors, statuses={dict(sorted(lim_status.items()))})"
    )

    perp_cases = build_perp_apply_cases()
    perp_cpu = PerpApplyMachine(image)
    perp_status = Counter()
    for c in perp_cases:
        res = perp_cpu.probe(c)
        perp_status[res["status"]] += 1
        rec = {"target": "0x44859a0", "name": c.name, "input": vars(c), "output": res}
        vectors.append(rec)
        by_name[c.name] = rec
    require(
        by_name["perp_fresh_cross_partial_close"]["output"] == by_name["perp_stale_ts_cross_partial_close"]["output"],
        "0x44859a0 cross fresh vs stale timestamp invariance",
    )
    require(
        by_name["perp_fresh_iso_open"]["output"] == by_name["perp_stale_ts_iso_open"]["output"],
        "0x44859a0 isolated fresh vs stale timestamp invariance",
    )
    out.append(
        f"ok   0x44859a0 emulated ({len(perp_cases)} vectors, statuses={dict(sorted(perp_status.items()))})"
    )

    spot_cases = build_spot_apply_cases()
    spot_cpu = SpotApplyMachine(image)
    spot_status = Counter()
    for c in spot_cases:
        res = spot_cpu.probe(c)
        spot_status[res["status"]] += 1
        rec = {"target": "0x3c0c8b0", "name": c.name, "input": vars(c), "output": res}
        vectors.append(rec)
        by_name[c.name] = rec
    base_spot = by_name["spot_fresh_oracle_baseline"]["output"]
    for alt in ("spot_stale_oracle_identical", "spot_zero_oracle_identical", "spot_neg_oracle_identical"):
        require(by_name[alt]["output"] == base_spot, f"0x3c0c8b0 oracle independence failed on {alt}")
    out.append(
        f"ok   0x3c0c8b0 emulated ({len(spot_cases)} vectors, statuses={dict(sorted(spot_status.items()))})"
    )

    return vectors, by_name


def run_elf_mutations(image: x.Image, by_name: dict[str, dict], out: list[str]) -> None:
    lim_map = {c.name: c for c in build_limit_cases()}
    perp_map = {c.name: c for c in build_perp_apply_cases()}
    spot_map = {c.name: c for c in build_spot_apply_cases()}

    mutants = [
        # (label, harness, case_name, patch_va, old_byte, new_byte)
        ("elf_447fe90_stale_table_gate", "limit", "lim_stale_table_non_priv", 0x447FF43, 0x00, 0x01),
        ("elf_447fe90_oo_cap_deduct", "limit", "lim_open_order_debit_resting", 0x4480292, 0x29, 0x01),
        ("elf_447fe90_avail_sub_flip", "limit", "lim_cross_long_exact_full_and_flip", 0x4480445, 0x29, 0x01),
        ("elf_447fe90_losing_close_branch", "limit", "lim_cross_backstop_losing_close_short", 0x4480701, 0x8E, 0x8F),
        ("elf_447fe90_backstop_req_tag", "limit", "lim_cross_backstop_losing_close_short", 0x4480829, 0x03, 0x02),
        ("elf_447fe90_backstop_slope_3x", "limit", "lim_cross_backstop_losing_close_short", 0x448084F, 0x49, 0x09),
        ("elf_44859a0_side_sign_flip", "perp", "perp_fresh_cross_partial_close", 0x448635A, 0x45, 0x44),
        ("elf_4472010_oi_dex_check", "perp", "perp_fresh_cross_partial_close", 0x44725DB, 0x75, 0x74),
        ("elf_448bc30_iso_mode_tag", "perp", "perp_iso_healthy_partial_close", 0x448BC91, 0x85, 0x84),
        ("elf_448bc30_iso_zero_close", "perp", "perp_iso_underwater_full_close_sweep", 0x448C52A, 0x74, 0x75),
        ("elf_3c0c8b0_fee_sub_flip", "spot", "spot_fresh_oracle_baseline", 0x3C0D3E8, 0x2B, 0x03),
        ("elf_3c0c8b0_hold_clamp_flip", "spot", "spot_hold_underflow_clamp_both", 0x3C0D5DC, 0x83, 0x82),
        ("elf_3d4e560_side_polarity", "spot", "spot_fresh_oracle_baseline", 0x3D4E5AD, 0x75, 0x74),
        ("elf_3d4e900_deployer_halt_flat", "spot", "spot_quote_halted_flat", 0x3D4E9F9, 0x85, 0x84),
        ("elf_3d4e900_deployer_halt_tree", "spot", "spot_quote_halted_tree", 0x3D4E9B6, 0x74, 0x75),
    ]
    for label, kind, case_name, va, old_b, new_b in mutants:
        got_b = blob(image, va, 1)[0]
        require(got_b == old_b, f"ELF mutant {label} byte mismatch at {va:#x}: got {got_b:#x}, want {old_b:#x}")
        baseline = by_name[case_name]["output"]
        if kind == "limit":
            changed = LimitMachine(image, {va: new_b}).probe(lim_map[case_name])
        elif kind == "perp":
            changed = PerpApplyMachine(image, {va: new_b}).probe(perp_map[case_name])
        else:
            changed = SpotApplyMachine(image, {va: new_b}).probe(spot_map[case_name])
        require(changed != baseline, f"ELF mutant {label} at {va:#x} was NOT detected on {case_name}")
        out.append(f"ok   elf_mutant {label} ({va:#x} {old_b:#04x}->{new_b:#04x}) detected on {case_name}")


# ---------------------------------------------------------------------------
# Rust Integration Replay & Non-Vacuous Rust Mutation Controls
# ---------------------------------------------------------------------------

RUST_MUTANTS = [
    (
        "rust_447fe90_drop_iso_underwater_zero",
        "src/oracle_close.rs",
        "                match pos.raw_usd.checked_add(mark_ntl) {\n                    Some(eq) if eq >= 0 => iso_equity = Some(eq),\n                    Some(_) => iso_equity = None,",
        "                match pos.raw_usd.checked_add(mark_ntl) {\n                    Some(eq) if eq >= -10 => iso_equity = Some(eq),\n                    Some(_) => iso_equity = None,",
    ),
    (
        "rust_447fe90_skip_zero_oracle_resting_div0",
        "src/oracle_close.rs",
        "        if oracle_u64 == 0 {\n            return Err(ClearinghouseFault::DivideByZero {\n                site: DivideByZeroSite::OpenOrderDebit,\n            });\n        }",
        "        if oracle_u64 == 0 && !reduce_only {\n            return Err(ClearinghouseFault::DivideByZero {\n                site: DivideByZeroSite::OpenOrderDebit,\n            });\n        }",
    ),
    (
        "rust_447fe90_losing_close_maint_slope",
        "src/oracle_close.rs",
        "                                    let slope_lev =\n                                        oracle_f / f64::from(pos.leverage) + diff - fee_price;",
        "                                    let slope_lev =\n                                        oracle_f / f64::from(pos.leverage + 1) + diff - fee_price;",
    ),
    (
        "rust_44859a0_iso_underwater_release_bug",
        "src/oracle_close.rs",
        '                let eq = match pos.raw_usd.checked_add(val_at_trade) {\n                    Some(v) => v,\n                    None => {\n                        diags.push("iso_eq_sat");\n                        pos.raw_usd.saturating_add(val_at_trade)\n                    }\n                };\n                eq >= 0',
        '                let eq = match pos.raw_usd.checked_add(val_at_trade) {\n                    Some(v) => v,\n                    None => {\n                        diags.push("iso_eq_sat");\n                        pos.raw_usd.saturating_add(val_at_trade)\n                    }\n                };\n                eq >= -200_000',
    ),
    (
        "rust_447fe90_margin_used_before_av_check",
        "src/oracle_close.rs",
        "    // 0x4480371..0x4480901: capacity evaluation (AV < 0 returns 0.0 BEFORE checking margin_used >= 2^63).\n    let cap_f = if account_value < 0 {\n        0.0\n    } else {\n        let margin_used = i64::try_from(margin_used_u64)\n            .map_err(|_| ClearinghouseFault::NegativeMarginUsed(margin_used_u64 as i64))?;",
        "    let margin_used = i64::try_from(margin_used_u64)\n        .map_err(|_| ClearinghouseFault::NegativeMarginUsed(margin_used_u64 as i64))?;\n    let cap_f = if account_value < 0 {\n        0.0\n    } else {",
    ),
    (
        "rust_44859a0_hip3_default_fee_scale_1x",
        "src/oracle_close.rs",
        "        let Some(table) = &self.hip3_fee_scales else {\n            return (5.0, true);\n        };",
        "        let Some(table) = &self.hip3_fee_scales else {\n            return (1.0, false);\n        };",
    ),
    (
        "rust_3c0c8b0_flip_spot_side_polarity",
        "src/spot_clearinghouse.rs",
        "        if input.credit_raw != 0 {\n            if input.is_ask {",
        "        if input.credit_raw != 0 {\n            if !input.is_ask {",
    ),
]


def _rewrite_temp_crate(tmp_crate: Path) -> None:
    # Rewrite relative `path = "../` dependencies in Cargo.toml to absolute paths under ROOT/src.
    cargo_toml = tmp_crate / "Cargo.toml"
    text = cargo_toml.read_text()
    src_dir = (ROOT / "src").as_posix()
    text = text.replace('path = "../', f'path = "{src_dir}/')
    cargo_toml.write_text(text)

    # Rewrite relative `include_str!("../../../` in tests/ to absolute paths under ROOT.
    root_posix = ROOT.as_posix()
    for test_rs in (tmp_crate / "tests").glob("*.rs"):
        t = test_rs.read_text()
        if 'include_str!("../../../' in t:
            t = t.replace('include_str!("../../../', f'include_str!("{root_posix}/')
            test_rs.write_text(t)


def run_rust_controls(out: list[str]) -> None:
    crate_src = ROOT / "src" / "clearinghouse"
    test_file = crate_src / "tests" / "oracle_close_emulation_115.rs"
    require(test_file.exists(), f"missing Rust integration test: {test_file}")

    with tempfile.TemporaryDirectory(prefix="re007_i3916_rust_") as tmp:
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
                "oracle_close_emulation_115",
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
        out.append("ok   rust_clean oracle_close_emulation_115 (rc=0, test result: ok.)")

        for name, rel_path, old, new in RUST_MUTANTS:
            fp = tmp_crate / rel_path
            orig = fp.read_text()
            require(orig.count(old) == 1, f"Rust mutant {name} anchor count != 1 in {rel_path}")
            fp.write_text(orig.replace(old, new, 1))
            try:
                res = run_cargo()
            finally:
                fp.write_text(orig)
            combined = res.stdout + res.stderr
            require(
                res.returncode == 101 and "test result: FAILED." in combined,
                f"Rust mutant {name} must fail tests with rc=101 and 'test result: FAILED.' (got rc={res.returncode}):\n{combined[-800:]}",
            )
            out.append(f"ok   rust_mutant {name} detected (rc=101, test result: FAILED.)")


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

    parser = argparse.ArgumentParser(description="RE-007 #3916 offline #115 clearinghouse emulation verifier")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Verify against committed vectors.jsonl (default)")
    group.add_argument("--write", action="store_true", help="Regenerate vectors.jsonl, offline.log, and MANIFEST.sha256")
    parser.add_argument("--skip-rust", action="store_true", help="Skip Rust controls (bootstrap only with --write)")
    args = parser.parse_args()
    if args.skip_rust and not args.write:
        raise SystemExit("--skip-rust is only allowed with --write during bootstrap")

    out: list[str] = []
    out.append("RE-007-i3916-oracle-close-emulation-115 verify")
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
        # Write offline.log matching --check stdout byte-for-byte.
        check_report = report.replace("vectors.jsonl written", "vectors.jsonl exact match")
        (HERE / "offline.log").write_text(check_report)
        manifest_files = ["README.md", "verify.py", "vectors.jsonl", "offline.log"]
        for fname in manifest_files:
            require((HERE / fname).exists(), f"missing manifest member {fname}")
        write_manifest(manifest_files)
    return 0


if __name__ == "__main__":
    sys.exit(main())
