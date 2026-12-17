#!/usr/bin/env python3
"""RE-012 #3921: emulate the #115 vault-summary builder, cache read and cutoff from the target bytes.

Uses the shared offline interpreter tools/x86_115.py; the ELF is never executed. Every external call is a declared
stub (allocation, memcpy, B-tree subtree clone, RawVec growth, the vault equity callee and the unwrap panic). Stubs
return marker values, so an emulated record shows where each output word comes from. verify.py imports this module.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

UNIX_MILLIS, BUILDER, COLLECT, NEXT = 0x1567990, 0x2ED78C0, 0x235D840, 0x294EF80
CUTOFF_WINDOW = (0x296961E, 0x29696D8)  # handler: NaiveDateTime at [rsp] -> cutoff stored at [rsp + 0x58]
SLOT_ALLOC, SLOT_MEMCPY, SLOT_EQUITY, SLOT_UNWRAP = 0x64DF480, 0x64DF508, 0x64E7920, 0x64DF830
ALLOC, EQUITY, UNWRAP = 0x6355830, 0x44AAD40, 0x1680C10
READ_SUBTREE_CLONE, BUILD_SUBTREE_CLONE, GROW = 0x245E760, 0x2F0BE20, 0x231E050
MEMCPY_STUB = 0xDEAD1000
SUBTREE_MARK, SUBTREE_LEN = 0xC10E << 48, 0x77
H = X.HEAP_BASE
VALUE, CONTEXT, OUT, ITER, REQUEST, CUTOFF = H + 0x1000, H + 0x1200, H + 0x1400, H + 0x1800, H + 0x1840, H + 0x1880
NAMES, RECORDS, ARENA = H + 0x2000, H + 0x3000, H + 0x10000
RECORD, VALUE_SIZE = 0x78, 0xB8
I64_MAX, I64_MIN, U64_MAX = (1 << 63) - 1, -(1 << 63), (1 << 64) - 1


def date_word(year, ordinal):
    """chrono packed date: year << 13 | ordinal << 4 | flags; the arithmetic never reads the flag bits (left 0)."""
    return ((year << 13) | (ordinal << 4)) & 0xFFFFFFFF


class Emulator:
    def __init__(self, ximg, patches=None):
        m = X.Machine(ximg, patches)
        rel = ximg.relative()
        for slot in (SLOT_ALLOC, SLOT_EQUITY, SLOT_UNWRAP):
            m.memory.statics[slot] = rel.get(slot, 0)
        m.memory.statics[SLOT_MEMCPY] = MEMCPY_STUB  # GLOB_DAT memcpy
        # Stubs are keyed by the authentic targets, so a redirected slot halts instead of reaching a stub.
        m.slots.update({ALLOC: self._alloc, MEMCPY_STUB: self._memcpy, EQUITY: self._equity, UNWRAP: self._unwrap})
        m.calls.update({READ_SUBTREE_CLONE: self._subtree, BUILD_SUBTREE_CLONE: self._subtree, GROW: self._grow})
        m.real = frozenset([NEXT])
        self.m = m
        self.reset()

    def reset(self):
        self.m.memory.reset()
        self.arena, self.equity, self.equity_args = ARENA, 0, []

    def _bump(self, size, align=16):
        self.arena = (self.arena + align - 1) & -align
        ptr, self.arena = self.arena, self.arena + max(size, 1)
        if self.arena > H + X.HEAP_SIZE:
            raise X.Halt("arena exhausted")
        return ptr

    def _alloc(self, m):
        m.regs[X.RAX] = self._bump(m.regs[X.RDI])

    def _memcpy(self, m):
        m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    def _equity(self, m):
        self.equity_args.append((m.regs[X.RDI], m.regs[X.RSI]))
        m.regs[X.RAX] = self.equity & X.MASK[8]

    def _unwrap(self, m):
        raise X.Panicked("unwrap panic, location %#x" % m.regs[X.RDI])

    def _subtree(self, m):
        out, root, height = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX]
        m.memory.write(out, 8, root ^ SUBTREE_MARK)
        m.memory.write(out + 8, 8, height)
        m.memory.write(out + 16, 8, SUBTREE_LEN)

    def _grow(self, m):
        vec, length, extra, align, size = (m.regs[r] for r in (X.RDI, X.RSI, X.RDX, X.RCX, X.R8))
        if (align, size) != (8, RECORD):
            raise X.Halt("unexpected element layout %r" % ((align, size),))
        cap, ptr = m.memory.read(vec, 8), m.memory.read(vec + 8, 8)
        new_cap = max(2 * cap, length + extra, 4)
        new = self._bump(new_cap * RECORD, 8)
        m.memory.copy(new, ptr, length * RECORD)
        m.memory.write(vec, 8, new_cap)
        m.memory.write(vec + 8, 8, new)

    def unix_millis(self, date):
        self.reset()
        year, ordinal, secs, frac = date
        self.m.memory.put_bytes(VALUE, struct.pack("<III", date_word(year, ordinal), secs, frac))
        return self.m.run(UNIX_MILLIS, {X.RDI: VALUE})

    def cutoff(self, date):
        """Step the handler window 0x296961e..0x29696d8 with the clock result at [rsp]."""
        self.reset()
        m = self.m
        m.regs = [X.POISON] * 16
        rsp = X.STACK_TOP - 0x400
        m.regs[X.RSP] = rsp
        year, ordinal, secs, frac = date
        m.memory.put_bytes(rsp, struct.pack("<III", date_word(year, ordinal), secs, frac))
        pc, stop = CUTOFF_WINDOW
        for _ in range(1000):
            if pc == stop:
                return m.memory.read(rsp + 0x58, 8)
            pc = m.step(X.decode(m.read_code, pc))
        raise X.Halt("cutoff window did not reach %#x" % stop)

    def build(self, case):
        """Run the per-vault builder 0x2ed78c0 on one vault value; check every copied word, return the computed ones."""
        self.reset()
        mem = self.m.memory
        name, (tag, root, height, length) = case["name"], case["relationship"]
        mem.put_bytes(NAMES, name)
        value = bytearray(b"\x5a" * VALUE_SIZE)
        struct.pack_into("<QQQQQQQ", value, 0, tag, root, height, length, len(name) + 3, NAMES, len(name))
        year, ordinal, secs, frac = case["date"]
        struct.pack_into("<III", value, 0x80, date_word(year, ordinal), secs, frac)
        value[0x8C:0xA0], value[0xA0:0xB4], value[0xB4] = case["vault"], case["leader"], case["closed"]
        mem.put_bytes(VALUE, bytes(value))
        mem.put_bytes(CONTEXT, struct.pack("<QQQ", 0xC0, 0xC1, 0xC2))
        self.equity = case["equity"]
        if self.m.run(BUILDER, {X.RDI: OUT, X.RSI: VALUE, X.RDX: CONTEXT}) != OUT:
            raise AssertionError("builder does not return its output pointer")
        rec = mem.bytes_at(OUT, RECORD)
        q = struct.unpack_from("<15Q", rec)
        if self.equity_args != [(VALUE, CONTEXT)]:
            raise AssertionError("vault_equity arguments %r" % self.equity_args)
        if q[0] != tag:
            raise AssertionError("relationship tag")
        if tag == 2 and length == 0 and (q[1], q[3]) != (0, 0):
            raise AssertionError("empty child set clone")
        if tag == 2 and length and (q[1], q[2], q[3]) != (root ^ SUBTREE_MARK, height, SUBTREE_LEN):
            raise AssertionError("child set clone")
        if (q[4], q[6]) != (len(name), len(name)) or (q[5] == 1) != (not name):
            raise AssertionError("name capacity, length or dangling pointer")
        if name and (q[5] == NAMES or mem.bytes_at(q[5], len(name)) != name):
            raise AssertionError("name is not a fresh copy")
        if (rec[0x48:0x5C], rec[0x5C:0x70], rec[0x70]) != (case["vault"], case["leader"], case["closed"]):
            raise AssertionError("address, leader or closed copy")
        return {"tvl_bits": q[7], "create_time_millis": q[8]}

    def select(self, records, request, cutoff):
        """Run Vec::from_iter 0x235d840 over the filtered iterator 0x294ef80; return the selected source indices."""
        self.reset()
        mem = self.m.memory
        sources = []
        for i, r in enumerate(records):
            name = b"v%d" % i
            mem.put_bytes(NAMES + 0x40 * i, name)
            tag, root, height, length = r["relationship"]
            rec = bytearray(b"\x6b" * RECORD)
            struct.pack_into("<QQQQQQQdQ", rec, 0, tag, root, height, length, len(name) + 5, NAMES + 0x40 * i,
                             len(name), r["tvl"], r["create_time_millis"])
            rec[0x48:0x5C], rec[0x5C:0x70], rec[0x70] = r["vault"], r["leader"], r["closed"]
            mem.put_bytes(RECORDS + RECORD * i, bytes(rec))
            sources.append((bytes(rec), name))
        tag, address = request
        mem.put_bytes(REQUEST, bytes([tag]) + address + b"\x6b" * 11)
        mem.put_bytes(CUTOFF, struct.pack("<Q", cutoff))
        mem.put_bytes(ITER, struct.pack("<QQQQ", RECORDS, RECORDS + RECORD * len(records), REQUEST, CUTOFF))
        self.m.run(COLLECT, {X.RDI: OUT, X.RSI: ITER})
        cap, ptr, length = struct.unpack("<QQQ", mem.bytes_at(OUT, 24))
        if length == 0 and (cap, ptr) != (0, 8):
            raise AssertionError("empty result is not the dangling Vec")
        if length > cap:
            raise AssertionError("length exceeds capacity")
        chosen = []
        for k in range(length):
            got = mem.bytes_at(ptr + RECORD * k, RECORD)
            index = [i for i, (src, _) in enumerate(sources) if src[0x48:0x5C] == got[0x48:0x5C]]
            if len(index) != 1:
                raise AssertionError("output record %d matches no single source" % k)
            src, name = sources[index[0]]
            q, s = struct.unpack_from("<7Q", got), struct.unpack_from("<7Q", src)
            if got[0x38:0x71] != src[0x38:0x71] or q[0] != s[0]:
                raise AssertionError("record %d fields differ from its source" % k)
            if (q[4], q[6]) != (len(name), len(name)) or q[5] == s[5] or mem.bytes_at(q[5], len(name)) != name:
                raise AssertionError("record %d name is not a fresh copy" % k)
            if s[0] == 2 and s[3] and (q[1], q[2], q[3]) != (s[1] ^ SUBTREE_MARK, s[2], SUBTREE_LEN):
                raise AssertionError("record %d child set clone" % k)
            if s[0] == 2 and not s[3] and (q[1], q[3]) != (0, 0):
                raise AssertionError("record %d empty child set clone" % k)
            chosen.append(index[0])
        return chosen


# ---------------------------------------------------------------------------
# Cases. Dates are (year, ordinal, seconds of day, nanoseconds incl. a leap second).
# ---------------------------------------------------------------------------
DATES = [
    (1970, 1, 0, 0), (1970, 1, 0, 999_999), (1970, 1, 7_200, 0), (1970, 1, 7_200, 1_000_000),
    (1969, 365, 86_399, 999_000_000), (2024, 366, 86_399, 1_999_999_999), (2026, 350, 43_200, 123_456_789),
    (-401, 120, 5, 7), (262_143, 365, 86_399, 999_999_999),
]
EQUITIES = [0, 1, -1, 1_000_000, 123_456_789_012, I64_MAX, I64_MIN, (1 << 53) + 1, -(10 ** 15) - 1,
            # equity / 1e6 and equity * (1 / 1e6) round differently for these (review of df1092088, mutation M3)
            5, 15, -15, 123_456_789_012_342]
RELATIONSHIPS = [(0, 0, 0, 0), (1, 0, 0, 0), (2, 0, 0, 0), (2, H + 0x7000, 2, 9)]
NAMES_USED = [b"", b"Alpha", b"x" * 31, b"Beta \"vault\""]


def builder_cases():
    for i, equity in enumerate(EQUITIES):
        yield {"equity": equity, "date": DATES[i % len(DATES)], "relationship": RELATIONSHIPS[i % 4],
               "name": NAMES_USED[i % 4], "vault": bytes(range(0x10 + i, 0x24 + i)),
               "leader": bytes(range(0x80 + i, 0x94 + i)), "closed": i & 1}


L0 = bytes(range(1, 21))
L1 = bytes(range(0x21, 0x35))
L1_TAIL = L1[:19] + bytes([L1[19] ^ 0x80])      # differs in the last byte (4-byte lane)
L0_HEAD = bytes([L0[0] ^ 1]) + L0[1:]          # differs in the first byte (16-byte lane)
L0_LANE = L0[:16] + bytes([L0[16] ^ 0x40]) + L0[17:]  # differs in the first byte of the 4-byte lane
SELECT_RECORDS = [
    {"leader": L0, "create_time_millis": 999, "relationship": (0, 0, 0, 0)},
    {"leader": L1, "create_time_millis": 1000, "relationship": (1, 0, 0, 0)},
    {"leader": L0, "create_time_millis": 1001, "relationship": (2, 0, 0, 0)},
    {"leader": L0_HEAD, "create_time_millis": 0, "relationship": (0, 0, 0, 0)},
    {"leader": L1_TAIL, "create_time_millis": U64_MAX, "relationship": (2, H + 0x7000, 1, 3)},
    {"leader": L0, "create_time_millis": 7_200_000, "relationship": (1, 0, 0, 0)},
]
for _i, _r in enumerate(SELECT_RECORDS):
    _r.update(vault=bytes([0xA0 + _i]) * 20, tvl=_i * 1.25 - 2.0, closed=_i % 2)
NONE = (0, bytes(20))
SELECT_CASES = [
    ("none", NONE, 1000), ("none", NONE, 0), ("none", NONE, U64_MAX), ("none", NONE, 1002),
    ("none_with_l0_bytes", (0, L0), 1001), ("some", (1, L0), U64_MAX), ("some", (1, L1), 0),
    ("some", (1, L1_TAIL), U64_MAX), ("some", (1, L0_HEAD), 0), ("some", (1, L0_LANE), 0),
]


def vectors(ximg, patches=None):
    emu = Emulator(ximg, patches)
    out = {"unix_millis": [], "cutoff": [], "builder": [], "select": []}
    for date in DATES:
        millis = emu.unix_millis(date)
        out["unix_millis"].append([list(date), millis])
        out["cutoff"].append([millis, emu.cutoff(date)])
    for case in builder_cases():
        got = emu.build(case)
        out["builder"].append([case["equity"], emu.unix_millis(case["date"]), got["tvl_bits"],
                               got["create_time_millis"]])
    for kind, request, cutoff in SELECT_CASES:
        out["select"].append([kind, request[1].hex(), cutoff, emu.select(SELECT_RECORDS, request, cutoff)])
    out["select_empty_cache"] = [emu.select([], (1, L0), 0), emu.select([], NONE, 0)]
    return out


# (name, code patches {VA: byte}), (name, data VA, replacement bytes) or (name, [(VA, replacement bytes), ...]) applied
# to one image; each must change the vectors.
EMULATION_CONTROLS = [
    ("read filter jae -> jb", {0x294EFB5: 0x72}),
    ("leader record offset 0x5c -> 0x5d", {0x294EFAC: 0x5D}),
    ("leader mask 0xffff -> 0xfffe", {0x294F011: 0xFE}),
    ("Some tag 1 -> 0", {0x294EFE1: 0x00}),
    ("builder clamp cmovg -> cmovl", {0x2ED7A45: 0x4C}),
    ("builder unix epoch day -719163 -> -719162", {0x2ED7A16: 0xC6}),
    ("builder vault address source 0x8c -> 0x8d", {0x2ED7A68: 0x8D}),
    ("builder isClosed source 0xb4 -> 0xb5", {0x2ED78DB: 0xB5}),
    ("handler window 0x6ddd00 -> 0x6ddd01", {0x29696CB: 0x01}),
    ("handler clamp cmovle -> cmovg", {0x29696C6: 0x4F}),
    ("tvl divisor 1e6 -> 1e5", 0x4599A0, struct.pack("<d", 1e5)),
    # divsd (f2 0f 5e) -> mulsd (f2 0f 59) and the constant 1e6 -> 1e-6: multiplication by the reciprocal.
    ("tvl divsd by 1e6 -> mulsd by 1e-6", [(0x2ED7A4E, b"\x59"), (0x4599A0, struct.pack("<d", 1e-6))]),
]
