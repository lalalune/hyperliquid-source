#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Self-contained offline x86-64 emulation of node #115 perp matching 0x5901dd0.

Directly invokes 0x5901dd0 (impl_insert_order.rs, 16,153 B) and follows every
reachable callee FDE (including per-maker step 0x5911dd0, resting insertion
0x5911890, recursive cancel 0x58e0280, size reduction 0x5192060, HLP vault
predicate 0x421a520, tick helper 0x5a01110, reduce-only deque filter 0x5b7f350,
and clearinghouse risk/margin/position helpers) through tools/x86_115.py.

Never executes the captured binary; only reads ELF bytes from artifacts/node/115/hl-node.
"""

import bisect
import collections
import hashlib
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LIMIT = 1 << 63
MASK64 = x.MASK[8]

# Core #115 virtual addresses (verified against .eh_frame FDEs).
VA_INSERT_ORDER = 0x5901DD0
VA_MATCH_STEP = 0x5911DD0
VA_LINK_RESTING = 0x5911890
VA_CANCEL_ORDER = 0x58E0280
VA_REDUCE_SIZE = 0x5192060
VA_PROTECTED_ADDR = 0x421A520
VA_TICK_SIZE = 0x5A01110
VA_RO_FILTER = 0x5B7F350
VA_MAX_TRADE_SZ = 0x447FE90
VA_PRICE_BAND = 0x4488E00
VA_SIGNED_POS = 0x44895F0
VA_REST_MARGIN = 0x44875A0
VA_FEE_QUOTE = 0x4487FA0

# Non-intrusive observation points right after max_trade_sz returns in 0x5911dd0.
VA_AFTER_MAKER_MAX = 0x59120CE
VA_AFTER_TAKER_MAX = 0x59121B0

# .rodata jump tables in 0x5901dd0.
RODATA_TIF_TABLE = 0x936ECC
RODATA_MAKER_STATUS_TABLE = 0x936EE0

# Allocator & diagnostic log stubs (libc + jemalloc internals only).
VA_ALLOC = 0x6355830
VA_FREE = 0x635DE30
VA_REALLOC = 0x635A7A0
VA_OVERFLOW_LOG = 0x4524E40
VA_EMPTY_CTRL = 0x5F7170
VA_ADDR_HASH = 0x4717440

SEEDS = (123, 987)
THREAD_BASE = x.HEAP_BASE + 0x10000
DEFAULT_CASH = 100_000_000
DEFAULT_PX = 50_000
DEFAULT_TS_MS = 1_735_689_625_000
EPOCH_DAY = 0xF6401A

USERS = {
    "A": bytes([0x91]) * 20,
    "B": bytes([0x23]) * 20,
    "C": bytes([0x57]) * 20,
    "D": bytes([0x42]) * 20,
    "E": bytes([0x69]) * 20,
    "P": bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a"),
    "Q": bytes.fromhex("31ca8395cf837de08b24da3f660e77761dfb974b"),
}
USER_NAMES = {v: k for k, v in USERS.items()}
PROTECTED_USERS = {USERS["P"], USERS["Q"]}
CLOID_A = bytes.fromhex("07070707070707070707070707070701")
CLOID_B = bytes.fromhex("07070707070707070707070707070702")


def require(ok, message):
    if type(ok) is not bool:
        raise ValueError("requirement condition must be exact bool")
    if type(message) is not str:
        raise ValueError("requirement message must be exact str")
    if not ok:
        raise AssertionError(message)


_BASE_DECODE = x.decode


def _extended_decode(read, va):
    """Extend shared x86_115.decode with fs: segment operands and scalar cmpsd."""
    raw = bytes(read(va, 16))
    if raw[0] == 0x64:
        inner = _extended_decode(read, va + 1)

        def _rebase_fs(opnd):
            if not opnd or opnd[0] != "m":
                return opnd
            return ("m", opnd[1], opnd[2], opnd[3], opnd[4] + THREAD_BASE, False)

        return x.Insn(
            va,
            inner.size + 1,
            inner.op,
            _rebase_fs(inner.a),
            _rebase_fs(inner.b),
            inner.width,
            inner.cc,
            inner.target,
        )
    if raw[0] == 0xF2:
        idx = 1
        rex = 0
        if raw[idx] & 0xF0 == 0x40:
            rex = raw[idx]
            idx += 1
        if raw[idx:idx + 2] == b"\x0f\xc2" and raw[idx + 2] >= 0xC0:
            rm = raw[idx + 2]
            return x.Insn(
                va,
                idx + 4,
                "cmpsd",
                ("x", ((rm >> 3) & 7) | ((rex & 4) << 1)),
                ("x", (rm & 7) | ((rex & 1) << 3)),
                target=raw[idx + 3],
            )
    return _BASE_DECODE(read, va)


x.decode = _extended_decode


class RealTargets:
    """Follow every FDE start in .text and every .plt trampoline unless stubbed."""

    def __init__(self, image, stubs):
        self.ends = image.fde_ends
        plt = image.named[".plt"]
        self.plt = range(plt["address"], plt["address"] + plt["size"])
        self.stubs = stubs
        self.hit = set()

    def __contains__(self, target):
        if target in self.plt:
            return True
        if target in self.stubs or target not in self.ends:
            return False
        self.hit.add(target)
        return True


def dynamic_imports(image):
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    rows = list(image.relocations())
    rela_plt = image.named[".rela.plt"]
    for at in range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24):
        slot, info, addend = struct.unpack_from("<QQq", image.blob, at)
        rows.append((slot, 7, addend, info >> 32))
    out = {}
    for slot, _kind, _addend, sym in rows:
        if sym:
            name_off = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * sym)[0] + dynstr["offset"]
            out[slot] = image.blob[name_off:image.blob.index(b"\0", name_off)].decode()
    return out


class LinkedMemory(x.Memory):
    """ELF view with relative relocations applied and writable .data/.bss."""

    def __init__(self, image, got_slots):
        super().__init__(image)
        blob = bytearray(image.blob)
        spans = sorted(
            (s["address"], s["address"] + s["size"], s["offset"] - s["address"])
            for s in image.mapped
        )
        starts = [s[0] for s in spans]
        for slot, val in list(image.relative().items()) + list(got_slots.items()):
            idx = bisect.bisect_right(starts, slot) - 1
            lo, hi, delta = spans[idx]
            require(bool(lo <= slot < hi), f"relocation slot outside mapped sections: {slot:#x}")
            blob[slot + delta:slot + delta + 8] = (val & MASK64).to_bytes(8, "little")
        self.blob = blob
        self.spans = spans
        self.starts = starts
        data, bss = image.named[".data"], image.named[".bss"]
        self.data_lo = data["address"]
        self.data_hi = bss["address"] + bss["size"]
        self.initial_data = bytes(blob[data["offset"]:data["offset"] + data["size"]]).ljust(
            self.data_hi - self.data_lo, b"\0"
        )
        self.data = bytearray(self.initial_data)

    def locate(self, addr, size):
        if x.HEAP_BASE <= addr and addr + size <= x.HEAP_BASE + x.HEAP_SIZE:
            return self.heap, addr - x.HEAP_BASE
        if self.stack_base <= addr and addr + size <= x.STACK_TOP:
            return self.stack, addr - self.stack_base
        if self.data_lo <= addr and addr + size <= self.data_hi:
            return self.data, addr - self.data_lo
        return None, 0

    def bytes_at(self, addr, size):
        buf, off = self.locate(addr, size)
        if buf is not None:
            return bytes(buf[off:off + size])
        idx = bisect.bisect_right(self.starts, addr) - 1
        if idx >= 0:
            _lo, hi, delta = self.spans[idx]
            if addr + size <= hi:
                return bytes(self.blob[addr + delta:addr + delta + size])
        raise x.Halt(f"read outside mapped image: {addr:#x}")


class PerpMatchWorld(x.Machine):
    """Persistent single-asset perp exchange + 0x120-byte book driven directly via 0x5901dd0."""

    def __init__(self, image, patches=None, rodata_patches=None):
        super().__init__(image, patches)
        self.step_limit = 3_000_000
        got = dynamic_imports(image)
        self.memory = LinkedMemory(image, {slot: slot for slot in got})
        if rodata_patches:
            for va, val in rodata_patches.items():
                idx = bisect.bisect_right(self.memory.starts, va) - 1
                lo, hi, delta = self.memory.spans[idx]
                require(bool(lo <= va < hi), f"rodata patch out of range: {va:#x}")
                self.memory.blob[va + delta] = val & 0xFF
        self.logs = []
        libc_hooks = {
            "memcpy": self._memcpy,
            "memmove": self._memcpy,
            "memset": self._memset,
            "memcmp": self._memcmp,
            "bcmp": self._memcmp,
            "getrandom": self._getrandom,
        }
        for slot, name in got.items():
            if name in libc_hooks:
                self.slots[slot] = libc_hooks[name]
        for va, fn in (
            (VA_ALLOC, self._alloc),
            (VA_FREE, self._free),
            (VA_REALLOC, self._realloc),
            (VA_OVERFLOW_LOG, self._overflow_log),
        ):
            self.slots[va] = fn
            self.calls[va] = fn
        self.real = RealTargets(image, self.slots.keys() | self.calls.keys())
        self.memory.reset()
        self.heap_top = THREAD_BASE + 0x1000
        tdata, tbss = image.named[".tdata"], image.named[".tbss"]
        tls_size = tbss["address"] + tbss["size"] - tdata["address"]
        tls_base = THREAD_BASE - ((tls_size + 63) & -64)
        self.memory.put_bytes(tls_base, bytes(THREAD_BASE - tls_base))
        self.memory.put_bytes(tls_base, bytes(image.blob[tdata["offset"]:tdata["offset"] + tdata["size"]]))
        self.words(THREAD_BASE, THREAD_BASE)
        self.live_allocs = {}
        self.stubbed = collections.Counter()
        self.observed_max_caps = []
        self.hit_entries = set()

    def step(self, row):
        pc = row.va
        if pc == VA_AFTER_MAKER_MAX:
            # 0x59120ce: rax = maker max_trade_sz, [rbp+0xf8] = maker addr, [rsp+0x20] = px,
            # [rsp+0x17]^1 = maker side.
            maker_addr = self.b(self.regs[x.RBP] + 0xF8, 20)
            px = self.q(self.regs[x.RSP] + 0x20)
            maker_side = self.u(self.regs[x.RSP] + 0x17, 1) ^ 1
            self.observed_max_caps.append(
                {
                    "role": "maker",
                    "user": USER_NAMES.get(maker_addr, maker_addr.hex()),
                    "side": maker_side,
                    "px": px,
                    "max_sz": self.regs[x.RAX],
                }
            )
        elif pc == VA_AFTER_TAKER_MAX:
            # 0x59121b0: rax = taker max_trade_sz, [r13+0x60] = taker addr, [rsp+0x20] = px,
            # [rsp+0x17] = taker side.
            taker_addr = self.b(self.regs[x.R13] + 0x60, 20)
            px = self.q(self.regs[x.RSP] + 0x20)
            taker_side = self.u(self.regs[x.RSP] + 0x17, 1)
            self.observed_max_caps.append(
                {
                    "role": "taker",
                    "user": USER_NAMES.get(taker_addr, taker_addr.hex()),
                    "side": taker_side,
                    "px": px,
                    "max_sz": self.regs[x.RAX],
                }
            )
        return super().step(row)

    def step_vector(self, row, op):
        if op == "cvtsi2sd" and not (self.encoding_rex(row) & 8):
            val = self.get(row.b, 4)
            val -= (val >> 31) << 32
            self.set_low(row.a[1], x.to_bits(float(val)))
            return
        if op == "cmpsd":
            left = x.to_float(self.low(row.a))
            right = x.to_float(self.low(row.b))
            unordered = left != left or right != right
            pred = (left == right, left < right, left <= right, unordered)[row.target & 3]
            self.set_low(row.a[1], MASK64 if bool(pred) != bool(row.target & 4) else 0)
            return
        super().step_vector(row, op)

    def new(self, size, data=None):
        addr = self.heap_top
        self.heap_top += (size + 31) & -16
        require(bool(self.heap_top < x.HEAP_BASE + x.HEAP_SIZE), "heap overflow")
        if data is not None:
            self.memory.put_bytes(addr, data)
        return addr

    def zero(self, size):
        return self.new(size, bytes(size))

    def words(self, addr, *vals):
        for i, val in enumerate(vals):
            self.memory.write(addr + 8 * i, 8, val & MASK64)

    def q(self, addr):
        return self.memory.read(addr, 8)

    def u(self, addr, size):
        return self.memory.read(addr, size)

    def s(self, addr, size=8):
        val = self.u(addr, size)
        return val - ((val >> (8 * size - 1)) << (8 * size))

    def b(self, addr, size):
        return self.memory.bytes_at(addr, size) if size else b""

    def _memcpy(self, machine):
        dst, src, n = machine.regs[x.RDI], machine.regs[x.RSI], machine.regs[x.RDX]
        if n:
            machine.memory.copy(dst, src, n)
        machine.regs[x.RAX] = dst
        self.stubbed["memcpy"] += 1

    def _memset(self, machine):
        dst, val, n = machine.regs[x.RDI], machine.regs[x.RSI], machine.regs[x.RDX]
        if n:
            machine.memory.put_bytes(dst, bytes([val & 0xFF]) * n)
        machine.regs[x.RAX] = dst
        self.stubbed["memset"] += 1

    def _memcmp(self, machine):
        a, b, n = machine.regs[x.RDI], machine.regs[x.RSI], machine.regs[x.RDX]
        ba = machine.memory.bytes_at(a, n) if n else b""
        bb = machine.memory.bytes_at(b, n) if n else b""
        machine.regs[x.RAX] = ((ba > bb) - (ba < bb)) & x.MASK[4]
        self.stubbed["memcmp"] += 1

    def _alloc(self, machine):
        n = machine.regs[x.RDI]
        addr = self.new(n)
        self.live_allocs[addr] = n
        machine.regs[x.RAX] = addr
        self.stubbed["alloc"] += 1

    def _realloc(self, machine):
        old_addr, new_size = machine.regs[x.RDI], machine.regs[x.RSI]
        old_size = self.live_allocs.pop(old_addr)
        new_addr = self.new(new_size)
        self.live_allocs[new_addr] = new_size
        machine.memory.copy(new_addr, old_addr, min(old_size, new_size))
        machine.memory.put_bytes(old_addr, b"\xdd" * old_size)
        machine.regs[x.RAX] = new_addr
        self.stubbed["realloc"] += 1

    def _free(self, machine):
        addr, size = machine.regs[x.RDI], machine.regs[x.RSI]
        if self.live_allocs.pop(addr, None) != size:
            raise x.Halt(f"free size mismatch at {addr:#x}: {size:#x}")
        machine.memory.put_bytes(addr, b"\xdd" * size)
        self.stubbed["free"] += 1

    def _getrandom(self, machine):
        dst, n = machine.regs[x.RDI], machine.regs[x.RSI]
        if n != 16:
            raise x.Halt(f"unexpected getrandom size {n}")
        self.words(dst, *SEEDS)
        machine.regs[x.RAX] = n
        self.stubbed["getrandom"] += 1

    def _overflow_log(self, machine):
        self.logs.append(machine.regs[x.RSI])
        self.stubbed["overflow_log"] += 1

    def call_fn(self, entry, args):
        self.hit_entries.add(entry)
        regs = (x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9)
        return self.run(entry, dict(zip(regs, args)), tuple(args[6:]))

    def _ring(self, addr):
        self.words(addr, 0, 8, 0, 0)

    def _index_map(self, addr, seeds=True):
        self.words(addr, 0, 8, 0, VA_EMPTY_CTRL, 0, 0, 0)
        if seeds:
            self.words(addr + 0x38, *SEEDS)

    def _fill_index(self, addr, base, keys):
        n = len(keys)
        ctrl = self.new(16 + 16 + 16 * 8) + 16 * 8
        tags = bytearray([255] * 16)
        for idx, key_ptr in enumerate(keys):
            h = self.call_fn(VA_ADDR_HASH, (SEEDS[0], SEEDS[1], key_ptr))
            slot = h & 15
            while tags[slot] != 255:
                slot = (slot + 1) & 15
            tags[slot] = h >> 57
            self.words(ctrl - 8 * (slot + 1), idx)
        self.memory.put_bytes(ctrl, bytes(tags * 2))
        self.words(addr, n, base, n, ctrl, 15, 14 - n, n, *SEEDS)
        self.live_allocs[ctrl - 16 * 8] = 16 * 8 + 32

    def build(self, user_codes, cash=DEFAULT_CASH, cash_overrides=None, asset=0, px=DEFAULT_PX):
        m = self.memory
        self.cash = cash
        self.S = self.zero(0x9000)
        self.words(self.S + 0x38, 100)  # next_oid = 100
        self.set_clock(25, 0)

        self.CH = self.zero(0x510)
        sym = self.new(16, b"ABC" + bytes(13))
        meta = self.zero(32)
        self.words(meta, 3, sym, 3)
        m.write(meta + 0x18, 4, 50)   # margin table 50
        m.write(meta + 0x1D, 1, 2)    # sz_decimals = 2
        self.words(self.CH, 1, meta, 1)

        tables = self.zero(0x400)
        tiers = self.zero(40)
        self.words(self.CH + 0x30, LIMIT, tables, 0, 1)
        m.write(tables + 0x2F6, 2, 1)
        m.write(tables + 0x2C8, 4, 50)
        self.words(tables + 0x18, 1, tiers, 0, 1)
        self.words(tiers, 0, 0, 0, 0, 25)  # 25x max leverage
        self.words(self.CH + 0x50, 0)

        users = [USERS[c] for c in user_codes]
        self.user_codes = list(user_codes)
        ac = self.zero(0x98 * len(users))
        key_ptrs = []
        for idx, code in enumerate(user_codes):
            row = ac + 0x98 * idx
            user_cash = (cash_overrides or {}).get(code, cash)
            self._ring(row)
            self.words(row + 0x48, user_cash)
            m.put_bytes(row + 0x80, USERS[code])
            key_ptrs.append(row + 0x80)
            self._ring(row + 0x28)
        self.live_allocs[ac] = 0x98 * len(users)
        self._fill_index(self.CH + 0x60, ac, key_ptrs)
        self._index_map(self.CH + 0xA8)
        self._ring(self.CH + 0xF0)
        self.words(self.CH + 0x110, 0, 0, 0)
        self.words(self.CH + 0x128, 0, 0, 0)

        pr = self.zero(96)
        self.words(self.CH + 0x148, 1, pr, 1)
        self.words(pr, px, 0, 0, 0, px)
        self.words(pr + 80, EPOCH_DAY | (20 << 32), 0)
        for i in range(3):
            self._ring(self.CH + 0x318 + 32 * i)
        self.words(self.CH + 0x378, LIMIT)
        self._ring(self.CH + 0x380)
        self._ring(self.CH + 0x3A0)
        self.words(self.CH + 0x3C0, 1000)
        self.words(self.S + 0x7C0, 1, self.CH, 1)

        # Fee tracker: 4.5 bps taker / 1.5 bps maker, remainder -> 0xfe..fe
        fee = self.S + 0x7D8
        self.F = fee
        self.words(fee + 0x30, 0, 8, 0)
        self.words(fee + 0x48, 0, 8, 0, 0)
        m.put_bytes(fee + 0x98, bytes([0xFE]) * 20)
        self.words(fee + 0x68, x.to_bits(0.00045), x.to_bits(0.00015))
        self.words(self.CH + 0x4E0, x.to_bits(1.0))
        self._index_map(fee + 0xB0)
        self._index_map(self.S + 0x3F0)
        self._index_map(self.S + 0x968)
        self.words(self.S + 0xA58, x.to_bits(120.0))

        # Empty 0x120-byte Book
        self.B = self.zero(0x120)
        self._index_map(self.B, False)
        self._index_map(self.B + 0x38)
        self.words(self.B + 0x80, 0, 8, 0, 0, 0)
        for off in (0xA8, 0xC8, 0xE8):
            self._ring(self.B + off)
        self.words(self.B + 0x110, asset)

    def set_clock(self, sec, ns=0):
        self.memory.put_bytes(self.S + 0x60, struct.pack("<III", EPOCH_DAY, sec, ns))

    def set_cash(self, user_code, new_cash):
        target = USERS[user_code]
        for row in self._index_rows(self.CH + 0x60, 0x98):
            if self.b(row + 0x80, 20) == target:
                self.words(row + 0x48, new_cash)
                return
        raise AssertionError(f"user {user_code} not found in clearinghouse")

    def _ring_rows(self, addr, stride):
        cap, ptr, head, n = (self.q(addr + 8 * i) for i in range(4))
        require(bool(cap != LIMIT), "unexpected tree form in ring_rows")
        return [ptr + stride * ((head + i) % cap) for i in range(n)]

    def _level_rows(self, addr):
        if self.q(addr) != LIMIT:
            return [(self.s(a), a + 8) for a in self._ring_rows(addr, 0x88)]
        root, height, n = (self.q(addr + 8 * i) for i in (1, 2, 3))
        out = []

        def walk(node, h):
            count = self.u(node + 0x5E2, 2)
            for i in range(count):
                if h:
                    walk(self.q(node + 0x5E8 + 8 * i), h - 1)
                out.append((self.s(node + 0x588 + 8 * i), node + 0x80 * i))
            if h:
                walk(self.q(node + 0x5E8 + 8 * count), h - 1)

        if n:
            walk(root, height)
        require(bool(len(out) == n), "book half B-tree count mismatch")
        return out

    def _index_rows(self, addr, stride):
        return [self.q(addr + 8) + stride * i for i in range(self.q(addr + 16))]

    def call_insert_0x5901dd0(self, who, side, px, lots, tif=2, ro=0, cloid_hex=None, ts_ms=DEFAULT_TS_MS):
        """Invoke #115 0x5901dd0 directly and decode replies, fills, events, and book state."""
        before_logs = len(self.logs)
        self.observed_max_caps = []

        R = self.zero(0x100)
        IN = self.zero(0xE0)
        EV = self.new(24)
        self.words(EV, 0, 8, 0)

        # 0xe0-byte order input matching 0x58fc770 -> 0x5901dd0 ABI:
        # +0x00 sz_specified, +0x08 lots, +0x10/+0x20 Option<Oid>=None,
        # +0x30 children Vec={0,8,0}, +0x48 order_desc, +0x50 0, +0x58 builder=None (LIMIT),
        # +0x90 limit_px, +0x98 timestamp_ms, +0xa0 reduce_only, +0xa1..+0xb2 cloid,
        # +0xb2 side, +0xb8 preset_oid=None, +0xc8 user[20], +0xdc tif.
        self.words(IN + 0x00, int(lots != 0), lots, 0, 0, 0, 0, 0, 8, 0)
        self.words(IN + 0x48, 1 if tif in (3, 4) else 0, 0, LIMIT)
        self.words(IN + 0x90, px, ts_ms)
        self.memory.write(IN + 0xA0, 1, ro)
        if cloid_hex is not None:
            cloid_bytes = bytes.fromhex(cloid_hex)
            require(bool(len(cloid_bytes) == 16), "cloid must be 16 bytes")
            self.memory.write(IN + 0xA1, 1, 1)
            self.memory.put_bytes(IN + 0xA2, cloid_bytes)
        self.memory.write(IN + 0xB2, 1, side)
        self.words(IN + 0xB8, 0, 0)
        self.memory.put_bytes(IN + 0xC8, USERS[who])
        self.memory.write(IN + 0xDC, 1, tif)

        self.call_fn(VA_INSERT_ORDER, (R, self.B, IN, 0, 0, self.S, EV))
        require(bool(len(self.logs) == before_logs), "unexpected overflow diagnostic log")

        ok = self.q(R) != LIMIT
        if ok:
            fills = self._decode_fills(R)
            reply = {
                "kind": "ok",
                "oid": self.q(R + 0x38),
                "resting": bool(self.u(R + 0x51, 1)),
            }
        else:
            raw_code = self.q(R + 8)
            require(bool((raw_code >> 63) == 1), "error reason missing high discriminant bit")
            code = raw_code ^ LIMIT
            reply = {"kind": "err", "code": code}
            if code == 6:
                reply["bbo_bits"] = [f"{self.q(R + 16):016x}", f"{self.q(R + 24):016x}"]
            elif code == 1:
                reply["min_ntl_bits"] = f"{self.q(R + 16):016x}"
            fills = []

        statuses, change_count = self._decode_events(EV)
        state = self._snapshot_state()
        return {
            "reply": reply,
            "fills": fills,
            "statuses": statuses,
            "change_events": change_count,
            "max_caps": list(self.observed_max_caps),
            "book": state["book"],
            "positions": state["positions"],
        }

    def call_cancel_0x58e0280(self, who, oid, code=2):
        user_ptr = self.new(20, USERS[who])
        EV = self.new(24)
        self.words(EV, 0, 8, 0)
        self.call_fn(VA_CANCEL_ORDER, (self.B, user_ptr, oid, self.S, EV, code))
        res = self.regs[x.RAX] & 0xFF
        statuses, change_count = self._decode_events(EV)
        state = self._snapshot_state()
        return {
            "reply": {"kind": "cancel", "code": res},
            "fills": [],
            "statuses": statuses,
            "change_events": change_count,
            "max_caps": [],
            "book": state["book"],
            "positions": state["positions"],
        }

    def _decode_fills(self, R):
        ptr, n = self.q(R + 8), self.q(R + 16)
        out = []
        for i in range(n):
            rec = ptr + 0x278 * i
            taker_side = self.u(rec + 0x274, 1)
            # rec +0x00 is Bid side, rec +0x120 is Ask side; taker_side==0 => taker is Bid.
            sides = []
            for base in (rec, rec + 0x120):
                u_bytes = self.b(base + 0xF8, 20)
                sides.append(
                    {
                        "user": USER_NAMES.get(u_bytes, u_bytes.hex()),
                        "oid": self.q(base + 0xF0),
                        "pos_before": self.s(base + 8),
                    }
                )
            taker = sides[0] if taker_side == 0 else sides[1]
            maker = sides[1] if taker_side == 0 else sides[0]
            out.append(
                {
                    "taker": taker["user"],
                    "taker_oid": taker["oid"],
                    "maker": maker["user"],
                    "maker_oid": maker["oid"],
                    "taker_side": taker_side,
                    "px": self.q(rec + 0x240),
                    "sz": self.q(rec + 0x250),
                    "ntl": self.q(rec + 0x258),
                }
            )
        return out

    def _decode_events(self, EV):
        ptr, n = self.q(EV + 8), self.q(EV + 16)
        statuses = []
        changes = 0
        for i in range(n):
            a = ptr + 0x2B8 * i
            tag = self.q(a)
            if tag == 2:
                kind = self.q(a + 8)
                require(bool(kind < 4), f"invalid level change kind {kind}")
                changes += 1
            elif tag == 3 and self.q(a + 8) == LIMIT:
                d = a + 16
                user_bytes = self.b(d + 0xEC, 20)
                statuses.append(
                    {
                        "user": USER_NAMES.get(user_bytes, user_bytes.hex()),
                        "oid": self.q(d + 0x70),
                        "side": self.u(d + 0x90, 1),
                        "reduce_only": bool(self.u(d + 0x93, 1)),
                        "status_code": self.u(d + 0x100, 1),
                    }
                )
        return statuses, changes

    def _snapshot_state(self):
        B, CH, S = self.B, self.CH, self.S
        slab = self.q(B + 0x88)
        slot_cap = self.q(B + 0x90)
        seen = {}
        total_sz = 0
        levels = []
        for side, off in ((0, 0xA8), (1, 0xC8)):
            for key, lvl in self._level_rows(B + off):
                px = key if side else -key
                orders = []
                prev = None
                cur = (self.q(lvl), self.q(lvl + 8))
                lvl_sz = 0
                while cur[0] & 1:
                    idx = cur[1]
                    o = slab + 0x110 * idx
                    require(bool(idx < slot_cap and idx not in seen), "invalid slab link")
                    require(
                        bool((self.q(o) & 1, self.q(o + 8) if prev is not None else 0) == (int(prev is not None), prev or 0)),
                        "broken FIFO back-link",
                    )
                    require(bool((self.q(o + 0xB0), self.u(o + 0xD2, 1)) == (px, side)), "slot price/side mismatch")
                    user_bytes = self.b(o + 0xF8, 20)
                    cloid = self.b(o + 0xC2, 16).hex() if self.u(o + 0xC1, 1) else None
                    orders.append(
                        {
                            "oid": self.q(o + 0xF0),
                            "user": USER_NAMES.get(user_bytes, user_bytes.hex()),
                            "sz": self.q(o + 0xE0),
                            "orig_sz": self.q(o + 0xE8),
                            "reduce_only": bool(self.u(o + 0xC0, 1)),
                            "tif": self.u(o + 0x10D, 1),
                            "unspecified": bool(self.u(o + 0x10C, 1)),
                            "cloid": cloid,
                        }
                    )
                    seen[idx] = o
                    lvl_sz += self.q(o + 0xE0)
                    prev = idx
                    cur = (self.q(o + 0x10), self.q(o + 0x18))
                require(bool((self.q(lvl + 0x10) & 1, self.q(lvl + 0x18)) == (1, prev)), "broken level tail")
                require(bool((self.q(lvl + 0x70), self.q(lvl + 0x78)) == (lvl_sz, len(orders))), "level total/count mismatch")
                total_sz += lvl_sz
                levels.append({"side": side, "px": px, "total_sz": lvl_sz, "orders": orders})

        require(bool(total_sz == self.q(B + 0x118) and len(seen) == self.q(B + 0x98)), "book total/live count mismatch")

        # Validate free list covers every vacant slot exactly once.
        free = self.q(B + 0xA0)
        vacant = set()
        while len(vacant) + len(seen) < slot_cap:
            require(
                bool(free < slot_cap and free not in vacant and free not in seen and self.q(slab + 0x110 * free) == 2),
                "corrupted slab free list",
            )
            vacant.add(free)
            free = self.q(slab + 0x110 * free + 8)
        require(bool(free == slot_cap), "free list terminator mismatch")

        # Validate OID map matches live slots.
        live_oids = sorted(self.q(o + 0xF0) for o in seen.values())
        map_oids = sorted(self.q(a + 8) for a in self._index_rows(B, 24))
        require(bool(map_oids == live_oids), "OID map diverged from live slab slots")

        # Validate both client-ID maps agree.
        ways = [
            sorted(
                (USER_NAMES.get(self.b(a + 0x88, 20), self.b(a + 0x88, 20).hex()), self.b(r, 16).hex(), self.q(r + 24))
                for a in self._index_rows(B + 0x38, 0xA0)
                for r in self._index_rows(a + way, 32)
            )
            for way in (0, 0x38)
        ]
        require(bool(ways[0] == ways[1]), "cloid dual maps disagree")

        # Validate owner slot counts and read per-owner reduce-only queues.
        owner_counts = collections.Counter(self.b(o + 0xF8, 20) for o in seen.values())
        ro_queues = {}
        for a in self._ring_rows(B + 0xE8, 0x70):
            who = self.b(a, 20)
            require(bool(self.q(a + 0x68) == owner_counts.pop(who, 0)), "owner slot count mismatch")
            cap, ptr, head, n = (self.q(a + 0x18 + 8 * i) for i in range(4))
            if n:
                ro_queues[USER_NAMES.get(who, who.hex())] = [self.q(ptr + 8 * ((head + i) % cap)) for i in range(n)]
        require(bool(not owner_counts), "live order without user state record")

        # Read signed positions for every user.
        positions = {}
        for a in sorted(self._index_rows(CH + 0x60, 0x98), key=lambda addr: self.b(addr + 0x80, 20)):
            who = self.b(a + 0x80, 20)
            szi = 0
            for p in self._ring_rows(a, 72):
                require(bool(self.q(p) == self.q(B + 0x110)), "position asset mismatch")
                szi = self.s(p + 0x18)
            if szi != 0:
                positions[USER_NAMES.get(who, who.hex())] = szi

        return {
            "book": {
                "next_oid": self.q(S + 0x38),
                "last_trade_px": self.q(B + 0x108),
                "total_sz": self.q(B + 0x118),
                "levels": levels,
                "cloids": [{"user": u, "cloid": c, "oid": o} for u, c, o in ways[0]],
                "reduce_only_queues": ro_queues,
            },
            "positions": positions,
        }


def place(who, side, px, lots, tif=2, ro=0, cloid=None, scope="book"):
    return {
        "op": "place",
        "user": who,
        "side": side,
        "px": px,
        "lots": lots,
        "tif": tif,
        "reduce_only": bool(ro),
        "cloid": cloid,
        "scope": scope,
    }


def cancel(who, oid):
    return {"op": "cancel", "user": who, "oid": oid, "scope": "book"}


def set_cash(who, amount):
    return {"op": "set_cash", "user": who, "cash": amount, "scope": "book"}


def scenarios():
    """18 deterministic scenarios spanning all 6 #3915 perp-matching milestones."""
    c1, c2 = CLOID_A.hex(), CLOID_B.hex()
    return [
        # 1-2: Two makers at one price (FIFO price-time priority, both sides)
        (
            "two_makers_fifo_bid",
            "ABC",
            [
                place("A", 1, 50000, 500),
                place("B", 1, 50000, 500),
                place("C", 0, 50000, 700),
                place("C", 0, 50000, 300),
            ],
        ),
        (
            "two_makers_fifo_ask",
            "ABC",
            [
                place("A", 0, 50000, 500),
                place("B", 0, 50000, 500),
                place("C", 1, 50000, 700),
                place("C", 1, 50000, 300),
            ],
        ),
        # 3: Partial fill (maker partial, GTC taker partial resting remainder, IOC taker partial)
        (
            "partial_fill_maker_and_taker",
            "ABCD",
            [
                place("A", 1, 50000, 1000),
                place("B", 0, 50000, 400),
                place("C", 0, 50000, 1000),
                place("D", 1, 50000, 1000, tif=1),
            ],
        ),
        # 4: Full fill (exact cross both sides)
        (
            "full_fill_both_sides",
            "AB",
            [
                place("A", 1, 50000, 1000),
                place("B", 0, 50000, 1000),
                place("A", 0, 49900, 800),
                place("B", 1, 49900, 800),
            ],
        ),
        # 5-7: Crossing orders (multi-level sweep + price improvement + resting remainder + market TIFs)
        (
            "crossing_multilevel_sweep_bid",
            "ABCD",
            [
                place("A", 1, 50000, 300),
                place("B", 1, 50010, 300),
                place("C", 1, 50020, 400),
                place("D", 0, 50015, 800),
            ],
        ),
        (
            "crossing_multilevel_sweep_ask",
            "ABCD",
            [
                place("A", 0, 50000, 300),
                place("B", 0, 49990, 300),
                place("C", 0, 49980, 400),
                place("D", 1, 49985, 800),
            ],
        ),
        (
            "crossing_market_tifs",
            "ABC",
            [
                place("A", 1, 50000, 300),
                place("B", 1, 50010, 300),
                place("C", 0, 50010, 400, tif=3),  # FrontendMarket partial sweep
                place("C", 0, 50010, 500, tif=4),  # LiquidationMarket sweep + cancel remainder
                place("C", 0, 50010, 300, tif=3),  # Non-crossing FrontendMarket -> err 8
            ],
        ),
        # 8-13: Reduce-only (reconciliation, mid-sweep clamp/flip/exact-pos, taker trim, incoming pretrade)
        (
            "reduce_only_mid_sweep_exact_pos",
            "ABC",
            [
                place("A", 1, 50000, 400),
                place("B", 0, 50000, 400),          # B long +400
                place("B", 1, 51000, 300),          # non-RO Ask 300
                place("B", 1, 51000, 400, ro=1),    # RO Ask 400 behind it
                place("C", 0, 51000, 400),          # fills 300 + 100 exact pos -> 0x5904633 cancels RO 300!
            ],
        ),
        (
            "reduce_only_post_fill_queue_trim",
            "ABC",
            [
                place("A", 1, 50000, 600),
                place("B", 0, 50000, 600),          # B long +600
                place("B", 1, 51000, 300, ro=1),    # older RO Ask 300 @ 51000
                place("B", 1, 52000, 300, ro=1),    # newer RO Ask 300 @ 52000
                place("B", 1, 50000, 400),          # non-RO Ask 400 @ 50000
                place("C", 0, 50000, 400),          # B pos +600 -> +200: cancels 51000, shrinks 52000 to 200!
            ],
        ),
        (
            "reduce_only_mid_sweep_clamp",
            "ABC",
            [
                place("A", 1, 50000, 400),
                place("B", 0, 50000, 400),          # B long +400
                place("B", 1, 51000, 200),          # non-RO Ask 200
                place("B", 1, 51000, 400, ro=1),    # RO Ask 400
                place("C", 0, 51000, 600),          # fills 200 + clamped 200 (0x5911fe2 cancels remainder), C rests 200
            ],
        ),
        (
            "reduce_only_mid_sweep_flip",
            "ABC",
            [
                place("A", 1, 50000, 400),
                place("B", 0, 50000, 400),          # B long +400
                place("B", 1, 51000, 500),          # non-RO Ask 500 -> flips B to -100 mid-sweep
                place("B", 1, 51000, 400, ro=1),    # RO Ask 400 -> 0x5911f83 cancels with 0 fill
                place("C", 0, 51000, 600),
            ],
        ),
        (
            "reduce_only_taker_post_fill_trim",
            "ABC",
            [
                place("A", 1, 50000, 600),
                place("B", 0, 50000, 600),          # B long +600
                place("B", 1, 51000, 300, ro=1),    # older RO Ask
                place("B", 1, 52000, 300, ro=1),    # newer RO Ask
                place("C", 0, 50000, 400),          # C bids 400
                place("B", 1, 50000, 400),          # B takes C (B is TAKER, pos +600->+200) -> trims B's RO queue!
            ],
        ),
        (
            "reduce_only_incoming_pretrade_rules",
            "AB",
            [
                place("A", 1, 50000, 500, ro=1, scope="exchange_pretrade"),  # flat -> err 5
                place("B", 1, 50000, 600),
                place("A", 0, 50000, 600),                                    # A long +600
                place("A", 0, 49000, 300, ro=1, scope="exchange_pretrade"),   # wrong side -> err 5
                place("B", 0, 50000, 1000),
                place("A", 1, 50000, 900, ro=1, scope="exchange_pretrade"),   # clamped 900 -> 600, B bid stays 400
                place("A", 1, 50000, 400),                                    # A sells remaining B bid -> A short -400
                place("A", 0, 49000, 0, ro=1, scope="exchange_pretrade"),     # lots=0 full-close -> rests 400 (unspec=1)
            ],
        ),
        # 14-18: Rejected orders & rejected fills
        (
            "rejected_alo_and_ioc_basic",
            "AB",
            [
                place("A", 1, 50000, 500, tif=0),   # ALO Ask rests
                place("B", 0, 50000, 500, tif=0),   # ALO Bid crosses -> err 6 + BBO
                place("B", 0, 49999, 500, tif=0),   # ALO Bid rests
                place("A", 1, 49999, 200, tif=0),   # ALO Ask crosses -> err 6 + BBO
                place("B", 0, 49999, 300, tif=1),   # IOC Bid non-crossing -> err 8
                place("A", 1, 50001, 300, tif=4),   # LiquidationMarket non-crossing -> err 8
            ],
        ),
        (
            "rejected_ioc_self_trade_only",
            "AB",
            [
                place("A", 1, 50000, 500),
                place("A", 0, 50000, 800, tif=1),   # IOC self-trade only -> unlinks A's Ask AND err 8!
                place("A", 1, 50000, 500),
                place("B", 1, 50000, 500),
                place("A", 0, 50000, 800, tif=2),   # GTC self-trade cancels A, fills B 500, rests A 300
            ],
        ),
        (
            "rejected_ioc_protected_vault_self_trade",
            "PQA",
            [
                place("P", 1, 50000, 500),
                place("Q", 0, 50000, 500, tif=1),   # Protected HLP pair IOC -> unlinks P AND err 8!
                place("P", 1, 50000, 500),
                place("A", 1, 50000, 500),
                place("Q", 0, 50000, 700, tif=2),   # GTC: cancels P (SelfTrade), fills A 500, rests Q 200
            ],
        ),
        (
            "rejected_fill_maker_and_taker_margin",
            "ABCDE",
            [
                # Maker zero margin vs IOC taker -> unlinks maker (code 5) AND err 8!
                place("A", 1, 50000, 500),
                set_cash("A", 100),
                place("B", 0, 50000, 500, tif=1),
                # Maker partial margin vs GTC taker -> fills 200, unlinks A (code 5), C rests 300
                set_cash("A", DEFAULT_CASH),
                place("A", 1, 50000, 500),
                set_cash("A", 500_000),
                place("C", 0, 50000, 500, tif=2),
                cancel("C", 103),
                # Self-trade then taker zero margin (0 fills) -> err 3, preserves BOTH makers!
                set_cash("A", DEFAULT_CASH),
                place("A", 1, 50000, 500),
                place("B", 1, 50000, 500),
                set_cash("A", 100),
                place("A", 0, 50000, 1000, tif=2),
                # Partial taker margin (flat D with 500_000 cash -> 200 lots) vs A Ask -> fills 200, stops (resting=0)!
                set_cash("A", DEFAULT_CASH),
                set_cash("D", 500_000),
                place("D", 0, 50000, 500, tif=2),
                # Two-maker sweep where flat E (750_000 cash -> 300 lots) fills A (300 left), then hits B (500) with taker_max=0!
                set_cash("E", 750_000),
                place("E", 0, 50000, 600, tif=2),
            ],
        ),
        (
            "rejected_admission_cap_tick_notional_band_and_cloid",
            "AB",
            [
                place("A", 1, 50000, 500, cloid=c1),
                # Duplicate cloid overwrites tracker; cancelling displaced order keeps newer entry
                place("A", 1, 50010, 500, cloid=c1),
                cancel("A", 100),
                # Price > 10^15: TIF errors precede cap check (0x59025c6 / 0x59025bd before 0x590265a)
                place("B", 0, 10**15 + 1, 500, tif=0),              # ALO crossing > cap -> err 6
                place("A", 1, 10**15 + 1, 500, tif=1),              # IOC non-crossing > cap -> err 8
                place("A", 1, 10**15 + 1, 500, tif=2),              # GTC > cap -> err 0 (ExceedsMaxCap)
                # Exchange-level pretrade gates inside 0x5901dd0:
                place("A", 1, 500001, 500, scope="exchange_pretrade"),  # bad tick -> err 0
                place("A", 1, 50000, 199, scope="exchange_pretrade"),   # min notional -> err 1
                place("B", 0, 50010, 500, cloid=c2),                    # fills A's surviving order 101
                place("B", 0, 95000, 500, scope="exchange_pretrade"),   # adverse price band (+90% > +80% on empty ask) -> err 19
            ],
        ),
    ]


def run_scenario(image, name, user_codes, ops, patches=None, rodata_patches=None):
    w = PerpMatchWorld(image, patches=patches, rodata_patches=rodata_patches)
    w.build(user_codes)
    records = []
    for idx, op in enumerate(ops):
        kind = op["op"]
        if kind == "set_cash":
            w.set_cash(op["user"], op["cash"])
            continue
        if kind == "place":
            result = w.call_insert_0x5901dd0(
                op["user"],
                op["side"],
                op["px"],
                op["lots"],
                tif=op["tif"],
                ro=int(op["reduce_only"]),
                cloid_hex=op["cloid"],
            )
        elif kind == "cancel":
            result = w.call_cancel_0x58e0280(op["user"], op["oid"])
        else:
            raise ValueError(f"unknown op kind: {kind}")
        records.append({"scenario": name, "step": idx, "input": op, **result})
    return w, records


def run_all(image):
    all_rows = []
    total_steps = 0
    hit_fdes = set()
    stubbed = collections.Counter()
    executed_pcs = set()
    for name, user_codes, ops in scenarios():
        w, rows = run_scenario(image, name, user_codes, ops)
        all_rows.extend(rows)
        total_steps += w.steps
        hit_fdes |= w.real.hit | w.hit_entries
        stubbed.update(w.stubbed)
        executed_pcs |= w.seen
    return all_rows, total_steps, hit_fdes, dict(sorted(stubbed.items())), executed_pcs


def format_jsonl(rows):
    return "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows)


def main():
    image = x.load_image()
    require(bool(hashlib.sha256(image.blob).hexdigest() == TARGET_SHA256), "pinned #115 ELF SHA-256 mismatch")
    rows, total_steps, hit_fdes, stubbed, _ = run_all(image)
    out_path = pathlib.Path(__file__).resolve().parent / "vectors.jsonl"
    text = format_jsonl(rows)
    if "--write" in sys.argv:
        out_path.write_text(text)
    print(
        f"scenarios={len(scenarios())} ops={len(rows)} instructions={total_steps} "
        f"fdes={len(hit_fdes)} sha256={hashlib.sha256(text.encode()).hexdigest()}"
    )
    print("stubs:", json.dumps(stubbed, sort_keys=True))


if __name__ == "__main__":
    main()
