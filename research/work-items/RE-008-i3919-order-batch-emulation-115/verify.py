#!/usr/bin/env python3
"""Offline x86-64 emulation & differential verification of Linux node #115
perpetual order batch handler 0x5561980 (Issue #3919, RE-008).

Natively interprets pinned node #115 ELF bytes via tools/x86_115.py (never
executing the captured binary) across:
  - 0x5561980 (perp order batch handler: Na, P(bid), NormalTpsl, PositionTpsl)
  - 0x59308b0 / 0x517a670 / 0x3bf0630 (prep, risk/band/tick/notional, delay)
  - 0x447df40 (margin table acceptance & 0x52 rejection)
  - 0x5b321f0 / 0x5862ea0 / 0x55f7090 / 0x5593810 / 0x559c760 (collection & gate)
  - 0x58fc770 / 0x5901dd0 / 0x5911dd0 / 0x5495210 (matching, resting, trigger cap)
  - 0x5a22c10 / 0x556c920 / 0x5560d60 (reply summary & priority debit)
  - 0x58edb20 / 0x58e48e0 (TP/SL parent-child & peer linking)
  - 0x555d440 / 0x58f9900 (interleaved modify) and 0x58e0280 (recursive cancel)

Modes:
  python3 -B verify.py --write     Regenerate vectors.jsonl from #115 bytes.
  python3 -B verify.py --check     Verify digest, FDEs, vectors.jsonl, ELF
                                   mutation controls, and Rust mutation controls.
"""

if not __debug__:
    raise SystemExit("verify.py must not run with Python -O (assertions disabled)")

import argparse
import bisect
import collections
import hashlib
import json
import pathlib
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS_PATH = HERE / "vectors.jsonl"
LIMIT = 1 << 63
MASK64 = x.MASK[8]
THREAD_FS = x.HEAP_BASE + 0x10000
SEEDS = (123, 987)
EPOCH_DAY = 0xF6401A
BAND = 0.25

ALLOC = 0x6355830
FREE = 0x635DE30
REALLOC = 0x635A7A0
LOG_SINK = 0x4524E40
PROFILING_SAMPLE = 0x1562120

ORDER_BATCH = 0x5561980
MODIFY = 0x555D440
CANCEL = 0x58E0280

# Exact half-open [start, end) FDE extents verified against .eh_frame of #115.
PINNED_FDES = (
    ("order_batch_consumer", 0x5561980, 0x55650A3),
    ("perp_batch_prepare", 0x59308B0, 0x5931695),
    ("perp_row_prepare", 0x517A670, 0x517AF4D),
    ("priority_delay_check", 0x3BF0630, 0x3BF09B3),
    ("margin_table_accept", 0x447DF40, 0x447E7B7),
    ("margin_table_lookup", 0x3C43150, 0x3C432F4),
    ("perp_collector_wrap", 0x5B321F0, 0x5B32346),
    ("perp_collector_loop", 0x5862EA0, 0x58636D2),
    ("perp_placement_gate", 0x55F7090, 0x55F77BA),
    ("perp_account_wrap", 0x5593810, 0x5593EB3),
    ("perp_book_dispatch", 0x559C760, 0x559CB10),
    ("perp_place_entry", 0x58FC770, 0x58FE4CB),
    ("perp_match_engine", 0x5901DD0, 0x5905CE9),
    ("perp_maker_step", 0x5911DD0, 0x591273F),
    ("open_order_cap", 0x5495210, 0x5495671),
    ("perp_reply_summary", 0x5A22C10, 0x5A22EF0),
    ("perp_resting_priority", 0x556C920, 0x556CA9A),
    ("priority_final_debit", 0x5560D60, 0x5561369),
    ("tpsl_parent_link", 0x58EDB20, 0x58EE311),
    ("tpsl_peer_link", 0x58E48E0, 0x58E4EB9),
    ("perp_modify_entry", 0x555D440, 0x555F0C1),
    ("perp_modify_lookup", 0x58F9900, 0x58F9F88),
    ("perp_cancel_recursive", 0x58E0280, 0x58E06E0),
)

PERP_GROUP_TABLE = 0x926B78
PERP_GROUP_ARMS = (0x55620E6, 0x556231D, 0x5562411, 0x55620E6)

USERS = {
    "A": bytes([0x91] * 20),
    "B": bytes([0x23] * 20),
    "C": bytes([0x57] * 20),
    # PRIVILEGED_OPEN_ORDER_ADDRESSES[0] (10,000 limit cap, still 1,000 trigger cap on #115)
    "P": bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a"),
    # PROTECTED_VAULT_SET_A[0] (non-reduce-only rejected with 0x19c)
    "V": bytes.fromhex("2e3d94f0562703b25c83308a05046ddaf9a8dd14"),
    "FF": bytes([0xFF] * 20),
}
USER_NAMES = {v: k for k, v in USERS.items()}
USER_NAMES[bytes([0xFE] * 20)] = "FEE"

CLOID_1 = "0102030405060708090a0b0c0d0e0f10"
CLOID_2 = "1112131415161718191a1b1c1d1e1f20"
CLOID_3 = "2122232425262728292a2b2c2d2e2f30"
CLOID_ZERO = "00" * 16


def require(condition, message):
    if type(condition) is not bool:
        raise ValueError("requirement condition must be exact bool")
    if type(message) is not str:
        raise ValueError("requirement message must be exact str")
    if not condition:
        raise ValueError(message)


_BASE_DECODE = x.decode


def _decode_ext(read, va):
    """Extend tools/x86_115.py decode locally with fs: prefix and scalar cmpsd."""
    raw = bytes(read(va, 16))
    if raw[0] == 0x64:
        row = _decode_ext(read, va + 1)

        def _fs(o):
            if not o or o[0] != "m":
                return o
            return ("m", o[1], o[2], o[3], o[4] + THREAD_FS, False)

        return x.Insn(
            va, row.size + 1, row.op, _fs(row.a), _fs(row.b), row.width, row.cc, row.target
        )
    if raw[0] == 0xF2:
        i = 1
        rex = 0
        if raw[i] & 0xF0 == 0x40:
            rex = raw[i]
            i += 1
        if raw[i : i + 2] == b"\x0f\xc2" and raw[i + 2] >= 0xC0:
            rm = raw[i + 2]
            return x.Insn(
                va,
                i + 4,
                "cmpsd",
                ("x", (rm >> 3 & 7) | ((rex & 4) << 1)),
                ("x", (rm & 7) | ((rex & 1) << 3)),
                target=raw[i + 3],
            )
    return _BASE_DECODE(read, va)


x.decode = _decode_ext


class RealFdeSet:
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
    dynsym = image.named[".dynsym"]
    dynstr = image.named[".dynstr"]
    rows = list(image.relocations())
    rela_plt = image.named[".rela.plt"]
    for at in range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24):
        slot, info, add = struct.unpack_from("<QQq", image.blob, at)
        rows.append((slot, 7, add, info >> 32))
    out = {}
    for slot, _kind, _add, sym in rows:
        if sym:
            off = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * sym)[0]
            name_off = dynstr["offset"] + off
            end = image.blob.index(b"\0", name_off)
            out[slot] = image.blob[name_off:end].decode()
    return out


class LinkedMemory(x.Memory):
    def __init__(self, image, got):
        super().__init__(image)
        blob = bytearray(image.blob)
        spans = sorted(
            (s["address"], s["address"] + s["size"], s["offset"] - s["address"])
            for s in image.mapped
        )
        starts = [s[0] for s in spans]
        for slot, val in list(image.relative().items()) + list(got.items()):
            lo, hi, delta = spans[bisect.bisect_right(starts, slot) - 1]
            require(bool(lo <= slot < hi), f"relocation slot out of bounds: {slot:#x}")
            blob[slot + delta : slot + delta + 8] = (val & MASK64).to_bytes(8, "little")
        self.blob = blob
        self.spans = spans
        self.starts = starts
        data, bss = image.named[".data"], image.named[".bss"]
        self.low = data["address"]
        self.high = bss["address"] + bss["size"]
        self.first = bytes(blob[data["offset"] : data["offset"] + data["size"]]).ljust(
            self.high - self.low, b"\0"
        )
        self.data = bytearray(self.first)

    def locate(self, a, n):
        if x.HEAP_BASE <= a and a + n <= x.HEAP_BASE + x.HEAP_SIZE:
            return self.heap, a - x.HEAP_BASE
        if self.stack_base <= a and a + n <= x.STACK_TOP:
            return self.stack, a - self.stack_base
        if self.low <= a and a + n <= self.high:
            return self.data, a - self.low
        return None, 0

    def bytes_at(self, a, n):
        b, at = self.locate(a, n)
        if b is not None:
            return bytes(b[at : at + n])
        idx = bisect.bisect_right(self.starts, a) - 1
        if idx >= 0:
            lo, hi, delta = self.spans[idx]
            if a + n <= hi:
                return bytes(self.blob[a + delta : a + delta + n])
        raise x.Halt(f"read outside every mapping: {a:#x}")


class OrderBatchWorld(x.Machine):
    """Persistent Linux #115 Exchange image for whole-call emulation of
    0x5561980 (order batch), 0x555d440 (modify), and 0x58e0280 (cancel)."""

    def __init__(self, image, got, patches=None):
        super().__init__(image, patches)
        self.step_limit = 3_000_000
        self.memory = LinkedMemory(image, {k: k for k in got})
        self.logs = []
        lib = {
            "memcpy": self._memcpy,
            "memmove": self._memcpy,
            "memset": self._memset,
            "memcmp": self._memcmp,
            "bcmp": self._memcmp,
            "getrandom": self._getrandom,
            "clock_gettime": self._clock_gettime,
        }
        for slot, name in got.items():
            if name in lib:
                self.slots[slot] = lib[name]
        for fn, handler in (
            (ALLOC, self._alloc),
            (FREE, self._free),
            (REALLOC, self._realloc),
            (LOG_SINK, self._log),
            (PROFILING_SAMPLE, self._profiling_off),
        ):
            self.slots[fn] = handler
            self.calls[fn] = handler
        self.real = RealFdeSet(image, self.slots.keys() | self.calls.keys())
        self.slots_real = self.real
        self.memory.reset()
        self.top = THREAD_FS + 0x1000
        tdata, tbss = image.named[".tdata"], image.named[".tbss"]
        tls_size = tbss["address"] + tbss["size"] - tdata["address"]
        tls_base = THREAD_FS - ((tls_size + 63) & -64)
        self.memory.put_bytes(tls_base, bytes(THREAD_FS - tls_base))
        self.memory.put_bytes(
            tls_base, bytes(image.blob[tdata["offset"] : tdata["offset"] + tdata["size"]])
        )
        self.words(THREAD_FS, THREAD_FS)
        self.live = {}
        self.stubbed = collections.Counter()
        self.empty_ctrl = 0x5F7170

    def step_vector(self, row, op):
        if op == "cvtsi2sd" and not (self.encoding_rex(row) & 8):
            v = self.get(row.b, 4)
            v -= (v >> 31) << 32
            self.set_low(row.a[1], x.to_bits(float(v)))
            return
        if op == "cmpsd":
            a = x.to_float(self.low(row.a))
            b = x.to_float(self.low(row.b))
            un = a != a or b != b
            r = (a == b, a < b, a <= b, un)[row.target & 3]
            self.set_low(row.a[1], MASK64 if bool(r) != bool(row.target & 4) else 0)
            return
        super().step_vector(row, op)

    def new(self, n, data=None):
        a = self.top
        self.top += (n + 31) & -16
        require(bool(self.top < x.HEAP_BASE + x.HEAP_SIZE), "heap overflow")
        if data is not None:
            self.memory.put_bytes(a, data)
        return a

    def zero(self, n):
        return self.new(n, bytes(n))

    def words(self, at, *ws):
        for i, v in enumerate(ws):
            self.memory.write(at + 8 * i, 8, v & MASK64)

    def q(self, at):
        return self.memory.read(at, 8)

    def u(self, at, n):
        return self.memory.read(at, n)

    def s(self, at, n=8):
        v = self.u(at, n)
        return v - ((v >> (8 * n - 1)) << (8 * n))

    def b(self, at, n):
        return self.memory.bytes_at(at, n) if n else b""

    def call(self, entry, args):
        order = (x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9)
        return self.run(entry, dict(zip(order, args)), tuple(args[6:]))

    # Minimal OS / allocator stubs (zero business logic).
    def _memcpy(self, c):
        d, s, n = (c.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        if n:
            c.memory.copy(d, s, n)
        c.regs[x.RAX] = d
        self.stubbed["memcpy"] += 1

    def _memset(self, c):
        d, v, n = (c.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        if n:
            c.memory.put_bytes(d, bytes([v & 0xFF]) * n)
        c.regs[x.RAX] = d
        self.stubbed["memset"] += 1

    def _memcmp(self, c):
        a, b, n = (c.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        ab = c.memory.bytes_at(a, n) if n else b""
        bb = c.memory.bytes_at(b, n) if n else b""
        c.regs[x.RAX] = ((ab > bb) - (ab < bb)) & x.MASK[4]
        self.stubbed["memcmp"] += 1

    def _alloc(self, c):
        n = c.regs[x.RDI]
        a = self.new(n)
        self.live[a] = n
        c.regs[x.RAX] = a
        self.stubbed["alloc"] += 1

    def _realloc(self, c):
        a, n = c.regs[x.RDI], c.regs[x.RSI]
        old = self.live.pop(a)
        b = self.new(n)
        self.live[b] = n
        c.memory.copy(b, a, min(old, n))
        c.memory.put_bytes(a, b"\xdd" * old)
        c.regs[x.RAX] = b
        self.stubbed["realloc"] += 1

    def _free(self, c):
        a, n = c.regs[x.RDI], c.regs[x.RSI]
        if self.live.pop(a, None) != n:
            raise x.Halt(f"free mismatch {a:#x} {n:#x}")
        c.memory.put_bytes(a, b"\xdd" * n)
        self.stubbed["free"] += 1

    def _getrandom(self, c):
        d, n = c.regs[x.RDI], c.regs[x.RSI]
        if n != 16:
            raise x.Halt(f"unexpected getrandom len {n}")
        self.words(d, *SEEDS)
        c.regs[x.RAX] = n
        self.stubbed["getrandom"] += 1

    def _clock_gettime(self, c):
        self.words(c.regs[x.RSI], 1000, 0)
        c.regs[x.RAX] = 0
        self.stubbed["clock_gettime"] += 1

    def _log(self, c):
        self.logs.append(c.regs[x.RSI])
        self.stubbed["log"] += 1

    def _profiling_off(self, c):
        c.regs[x.RAX] = 0
        self.stubbed["profiling_off"] += 1

    # Container helpers
    def ring(self, at):
        self.words(at, 0, 8, 0, 0)

    def index_map(self, at, seeds=True):
        self.words(at, 0, 8, 0, self.empty_ctrl, 0, 0, 0)
        if seeds:
            self.words(at + 0x38, *SEEDS)

    def fill_index(self, at, base, keys, hash_fn):
        n = len(keys)
        ctrl = self.new(16 + 16 + 16 * 8) + 16 * 8
        tags = bytearray([255] * 16)
        for i, k in enumerate(keys):
            h = self.call(hash_fn, (SEEDS[0], SEEDS[1], k))
            slot = h & 15
            while tags[slot] != 255:
                slot = (slot + 1) & 15
            tags[slot] = h >> 57
            self.words(ctrl - 8 * (slot + 1), i)
        self.memory.put_bytes(ctrl, bytes(tags * 2))
        self.words(at, n, base, n, ctrl, 15, 14 - n, n, *SEEDS)
        self.live[ctrl - 16 * 8] = 16 * 8 + 32

    def build(
        self,
        user_names,
        cash=100_000_000,
        hype_balance=100_000_000_000,
        priority_alo=False,
        halted=False,
        activated=True,
        oracle_px=50_000,
    ):
        m = self.memory
        self.user_names = list(user_names)
        users = [USERS[n] for n in user_names]
        self.cash = cash
        self.hype_balance = hype_balance
        S = self.S = self.zero(0x9000)
        put = self.words

        # Activation counters & clock (+0x10 base, +0x28 counter, +0x38 next_oid, +0x60 clock)
        put(S + 0x10, 1)
        put(S + 0x28, 5001 if activated else 100)
        put(S + 0x38, 100)
        self.set_clock(25, 0)
        m.put_bytes(S + 0x4294, struct.pack("<III", EPOCH_DAY, 25, 0))
        put(S + 0x4228, 5001)
        put(S + 0x4220, x.to_bits(BAND))

        # Special token (HYPE = Token(0), 8/8 decimals, price 100) & staking balances
        put(S + 0x80, 1, 0)
        toks = self.zero(0x158 * 2)
        m.put_bytes(toks + 0x48, bytes([8, 8]))
        m.put_bytes(toks + 0x158 + 0x48, bytes([8, 8]))
        put(S + 0xA8, 2, toks, 2)
        pr_buf = self.zero(16 * 4)
        self.live[pr_buf] = 64
        put(pr_buf, 0, 100)
        put(S + 0x318, 4, pr_buf, 0, 1)
        self.ring(S + 0x5B0)

        sorted_u = sorted(users)
        st_cap = max(4, len(sorted_u))
        st_buf = self.zero(48 * st_cap)
        self.live[st_buf] = 48 * st_cap
        for i, u in enumerate(sorted_u):
            m.put_bytes(st_buf + 48 * i, u)
            put(st_buf + 48 * i + 24, hype_balance, 0, 0)
        put(S + 0xFB0, st_cap, st_buf, 0, len(sorted_u))
        self.ring(S + 0xFF0)
        m.put_bytes(S + 0x3858 + 32, struct.pack("<3d", 0.0, 0.5, 1.0))
        self.index_map(S + 0x3898)
        self.index_map(S + 0x3CA0)
        m.write(S + 0xA70, 1, int(priority_alo))

        # Clearinghouse (1 perp asset "ABC", sz_decimals=2, table 50 max_leverage=25)
        CH = self.CH = self.zero(0x510)
        name_buf = self.new(16, b"ABC" + bytes(13))
        meta = self.zero(32)
        put(meta, 3, name_buf, 3)
        m.write(meta + 0x18, 4, 50)
        m.write(meta + 0x1D, 1, 2)
        put(CH, 1, meta, 1)
        tables = self.zero(0x400)
        tiers = self.zero(40)
        put(CH + 0x30, LIMIT, tables, 0, 1)
        m.write(tables + 0x2F6, 2, 1)
        m.write(tables + 0x2C8, 4, 50)
        put(tables + 0x18, 1, tiers, 0, 1)
        put(tiers, 0, 0, 0, 0, 25)
        put(CH + 0x50, 0)

        ac = self.zero(0x98 * len(users))
        uk = []
        for i, u in enumerate(users):
            a = ac + 0x98 * i
            self.ring(a)
            put(a + 0x48, cash)
            m.put_bytes(a + 0x80, u)
            uk.append(a + 0x80)
            self.ring(a + 0x28)
        self.live[ac] = 0x98 * len(users)
        self.fill_index(CH + 0x60, ac, uk, 0x4717440)
        self.index_map(CH + 0xA8)
        self.ring(CH + 0xF0)
        put(CH + 0x110, 0, 0, 0)
        put(CH + 0x128, 0, 0, 0)
        pr = self.zero(96)
        put(CH + 0x148, 1, pr, 1)
        put(pr, oracle_px, 0, 0, 0, oracle_px)
        put(pr + 80, EPOCH_DAY | (20 << 32), 0)
        for i in range(3):
            self.ring(CH + 0x318 + 32 * i)
        put(CH + 0x378, LIMIT)
        self.ring(CH + 0x380)
        self.ring(CH + 0x3A0)
        put(CH + 0x3C0, 1000)
        put(S + 0x7C0, 1, CH, 1)
        if halted:
            self.set_halted(True)

        # Fee tracker
        F = self.F = S + 0x7D8
        put(F + 0x30, 0, 8, 0)
        put(F + 0x48, 0, 8, 0, 0)
        m.put_bytes(F + 0x98, bytes([0xFE]) * 20)
        put(F + 0x68, x.to_bits(0.00045), x.to_bits(0.00015))
        put(CH + 0x4E0, x.to_bits(1.0))
        self.index_map(F + 0xB0)
        self.index_map(S + 0x3F0)
        self.index_map(S + 0x968)
        put(S + 0xA58, x.to_bits(120.0))

        # Perp Book + PerpDex table at S + 0x3ac0
        B = self.B = self.zero(0x120)
        self.index_map(B, False)
        self.index_map(B + 0x38)
        put(B + 0x80, 0, 8, 0, 0, 0)
        for off in (0xA8, 0xC8, 0xE8):
            self.ring(B + off)
        put(B + 0x110, 0)
        dex = self.zero(0x200)
        put(dex, 1, B, 1)
        put(S + 0x3AC0, 1, dex, 1)

    def set_clock(self, sec, ns=0):
        self.memory.put_bytes(self.S + 0x60, struct.pack("<III", EPOCH_DAY, sec, ns))

    def set_halted(self, halted):
        if halted:
            node = self.zero(0x100)
            self.words(node + 8, 0)
            self.memory.write(node + 0x62, 2, 1)
            self.words(self.CH + 0x4C8, node, 0, 1)
        else:
            self.words(self.CH + 0x4C8, 0, 0, 0)

    def set_opened(self, user_name, count):
        u = USERS[user_name]
        rows = [a for a in self.index_rows(self.S + 0x968, 0x60) if self.b(a + 0x48, 20) == u]
        require(len(rows) == 1, f"open-order row missing for {user_name}")
        self.words(rows[0] + 0x28, count)

    def set_cash(self, user_name, cash):
        u = USERS[user_name]
        rows = [a for a in self.index_rows(self.CH + 0x60, 0x98) if self.b(a + 0x80, 20) == u]
        require(len(rows) == 1, f"account row missing for {user_name}")
        self.words(rows[0] + 0x48, cash & MASK64)

    def set_pos_table_id(self, user_name, table_id):
        u = USERS[user_name]
        acc = [a for a in self.index_rows(self.CH + 0x60, 0x98) if self.b(a + 0x80, 20) == u][0]
        pos_rows = self.ring_rows(acc, 72)
        require(len(pos_rows) == 1, f"position row missing for {user_name}")
        self.memory.write(pos_rows[0] + 0x40, 4, table_id)

    def set_staking_balance(self, user_name, balance):
        u = USERS[user_name]
        rows = [a for a in self.ring_rows(self.S + 0xFB0, 48) if self.b(a, 20) == u]
        require(len(rows) == 1, f"staking row missing for {user_name}")
        self.words(rows[0] + 24, balance)

    # Row encoder (56-byte wire order row)
    def encode_row(self, spec):
        b = bytearray(56)
        kind = spec["kind"]
        if kind == "sentinel":
            b[54] = 2
            return bytes(b)
        if kind == "limit":
            b[0] = spec["tif"]
            b[9] = 2
        elif kind == "trigger":
            raw_tpx = spec.get("raw_trigger_px", spec["trigger_px"] * 10**4)
            b[0:8] = raw_tpx.to_bytes(8, "little")
            b[8] = int(spec["is_market"])
            b[9] = spec["trigger_kind"]  # 0=tp, 1=sl
        else:
            raise ValueError(f"unknown row kind {kind}")
        raw_px = spec.get("raw_px", spec["px"] * 10**4)
        raw_sz = spec.get("raw_sz", spec["lots"] * 10**6)
        b[16:24] = raw_px.to_bytes(8, "little")
        b[24:32] = raw_sz.to_bytes(8, "little")
        asset = spec.get("asset", 0)
        b[32:36] = asset.to_bytes(4, "little")
        if spec.get("cloid") is not None:
            b[36] = 1
            b[37:53] = bytes.fromhex(spec["cloid"])
        b[53] = int(spec["side"] == 0)
        b[54] = int(spec.get("reduce_only", False))
        return bytes(b)

    # Emulated operations
    def run_batch(self, user_name, grouping, bid, row_specs):
        grouping_id = {"na": 0, "normalTpsl": 1, "positionTpsl": 2, "p": 3}[grouping]
        raw_rows = [self.encode_row(r) for r in row_specs]
        n = len(raw_rows)
        if n:
            buf = self.new(56 * n, b"".join(raw_rows))
            self.live[buf] = 56 * n
        else:
            buf = 8
        req = self.zero(0x58)
        self.words(req, n, buf, n)
        self.words(req + 0x18, LIMIT)  # Option<Builder>::None
        self.words(req + 0x50, (bid << 32) | grouping_id)
        sret = self.zero(24)
        u_ptr = self.new(20, USERS[user_name])
        before_logs = len(self.logs)
        self.call(ORDER_BATCH, (sret, self.S, u_ptr, req))
        require(len(self.logs) == before_logs, "unexpected overflow diagnostic in batch")
        ptr, length = self.q(sret + 8), self.q(sret + 16)
        items = []
        for i in range(length):
            it = ptr + 0x70 * i
            items.append(self._decode_batch_item(it))
        return items

    def _decode_batch_item(self, it):
        st = self.u(it, 2)
        if st == 0x1A2:
            tag = self.u(it + 8, 1)
            if tag == 0:
                present = self.u(it + 9, 1)
                require(present < 2, f"unexpected filled cloid presence byte {present}")
                cloid = self.b(it + 10, 16).hex() if present else None
                return {
                    "ok": True,
                    "tag": "filled",
                    "total_size_bits": f"{self.q(it + 32):016x}",
                    "average_price_bits": f"{self.q(it + 40):016x}",
                    "oid": self.q(it + 48),
                    "cloid": cloid,
                }
            if tag == 1:
                present = self.u(it + 9, 1)
                require(present < 2, f"unexpected resting cloid presence byte {present}")
                cloid = self.b(it + 10, 16).hex() if present else None
                return {
                    "ok": True,
                    "tag": "resting",
                    "oid": self.q(it + 32),
                    "cloid": cloid,
                }
            if tag == 2:
                return {"ok": True, "tag": "waitingForFill"}
            if tag == 3:
                return {"ok": True, "tag": "waitingForTrigger"}
            raise AssertionError(f"unknown ok item tag {tag}")
        out = {"ok": False, "status": f"{st:#x}"}
        if st == 0xC8:
            reason_raw = self.q(it + 8)
            require(bool(reason_raw >> 63), "expected tagged market reason")
            reason = reason_raw ^ LIMIT
            out["external"] = self.u(it + 4, 4)
            out["reason"] = reason
            if reason == 1:
                out["limit_bits"] = f"{self.q(it + 16):016x}"
            elif reason == 6:
                out["bid_bits"] = f"{self.q(it + 16):016x}"
                out["ask_bits"] = f"{self.q(it + 24):016x}"
        elif st == 0x52:
            ptr, ln = self.q(it + 16), self.q(it + 24)
            out["market"] = self.b(ptr, ln).decode()
        elif st in (0x63, 0x6C):
            out["payload_bits"] = f"{self.q(it + 8):016x}"
        elif st == 0x78:
            out["mode"] = self.u(it + 2, 1)
        elif st == 0x196:
            out["external"] = self.u(it + 4, 4)
        return out

    def run_modify(self, user_name, target, row_spec, always):
        R = self.zero(0x70)
        U = self.new(20, USERS[user_name])
        K = self.zero(24)
        if isinstance(target, str):
            self.memory.put_bytes(K, b"\1" + bytes.fromhex(target))
        else:
            self.words(K + 8, target)
        O = self.new(56, self.encode_row(row_spec))
        before_logs = len(self.logs)
        self.call(MODIFY, (R, self.S, U, K, O, int(always)))
        require(len(self.logs) == before_logs, "unexpected overflow diagnostic in modify")
        tag = self.u(R, 2)
        out = {"status": f"{tag:#x}"}
        if tag == 0x3D:
            reason_raw = self.q(R + 8)
            require(bool(reason_raw >> 63), "expected tagged inner reason on 0x3d")
            reason = reason_raw ^ LIMIT
            out["reason"] = reason
            if reason in (1, 6):
                out["payload_bits"] = f"{self.q(R + 16):016x}"
        return out

    def run_cancel(self, user_name, oid):
        U = self.new(20, USERS[user_name])
        EV = self.new(24)
        self.words(EV, 0, 8, 0)
        before_logs = len(self.logs)
        self.call(CANCEL, (self.B, U, oid, self.S, EV, 2))
        require(len(self.logs) == before_logs, "unexpected overflow diagnostic in cancel")
        return self.regs[x.RAX] & 0xFF

    # Live state snapshot readers
    def ring_rows(self, at, stride):
        cap, ptr, head, n = (self.q(at + 8 * i) for i in range(4))
        require(cap != LIMIT, "unexpected tree form in small ring")
        return [ptr + stride * ((head + i) % cap) for i in range(n)]

    def index_rows(self, at, stride):
        ptr, n = self.q(at + 8), self.q(at + 16)
        return [ptr + stride * i for i in range(n)]

    def stored_rows(self):
        out = []
        for u_row in self.ring_rows(self.B + 0xE8, 0x70):
            who = self.b(u_row, 20)
            for o_row in self.ring_rows(u_row + 0x38, 0xE0):
                tag = self.q(o_row + 8)
                require(tag == 2, f"unexpected stored trigger tag {tag}")
                out.append((who, o_row))
        return sorted(out, key=lambda pair: (USER_NAMES.get(pair[0], pair[0].hex()), self.q(pair[1])))

    def snapshot(self):
        B, CH, S = self.B, self.CH, self.S
        slab = self.q(B + 0x88)
        slots = self.q(B + 0x90)
        seen = {}
        total = 0
        levels = []
        for side, off in ((0, 0xA8), (1, 0xC8)):
            for row in self.ring_rows(B + off, 0x88):
                key = self.s(row)
                px = key if side else -key
                lv = row + 8
                tot = self.q(lv + 0x70)
                cnt = self.q(lv + 0x78)
                at = (self.q(lv), self.q(lv + 8))
                prev = None
                orders = []
                lv_sz = 0
                while at[0] & 1:
                    idx = at[1]
                    o = slab + 0x110 * idx
                    require(idx < slots and idx not in seen, f"invalid resting slot {idx}")
                    require(
                        (self.q(o) & 1, self.q(o + 8) if prev is not None else 0)
                        == (int(prev is not None), prev or 0),
                        "resting slot back-link mismatch",
                    )
                    require((self.q(o + 0xB0), self.u(o + 0xD2, 1)) == (px, side), "resting slot key mismatch")
                    cloid = self.b(o + 0xC2, 16).hex() if self.u(o + 0xC1, 1) else None
                    parent = self.q(o + 0x38) if self.q(o + 0x30) else None
                    peer = self.q(o + 0x48) if self.q(o + 0x40) else None
                    c_ptr, c_len = self.q(o + 0x58), self.q(o + 0x60)
                    children = [self.q(c_ptr + 8 * i) for i in range(c_len)]
                    bid = self.u(o + 0xDC, 4) if self.u(o + 0xD8, 4) else 0
                    sz = self.q(o + 0xE0)
                    orders.append(
                        {
                            "oid": self.q(o + 0xF0),
                            "user": USER_NAMES[self.b(o + 0xF8, 20)],
                            "sz": sz,
                            "orig_sz": self.q(o + 0xE8),
                            "reduce_only": bool(self.u(o + 0xC0, 1)),
                            "tif": self.u(o + 0x10D, 1),
                            "cloid": cloid,
                            "parent_oid": parent,
                            "peer_oid": peer,
                            "child_oids": children,
                            "priority_bid": bid,
                        }
                    )
                    seen[idx] = o
                    lv_sz += sz
                    prev = idx
                    at = (self.q(o + 0x10), self.q(o + 0x18))
                require(lv_sz == tot and len(orders) == cnt, "level total/count mismatch")
                total += lv_sz
                levels.append({"side": side, "px": px, "total_sz": tot, "orders": orders})
        require(total == self.q(B + 0x118) and len(seen) == self.q(B + 0x98), "book total/live count mismatch")

        stored = []
        for who, a in self.stored_rows():
            cloid = self.b(a + 0xB2, 16).hex() if self.u(a + 0xB1, 1) else None
            parent = self.q(a + 0x28) if self.q(a + 0x20) else None
            peer = self.q(a + 0x38) if self.q(a + 0x30) else None
            c_ptr, c_len = self.q(a + 0x48), self.q(a + 0x50)
            children = [self.q(c_ptr + 8 * i) for i in range(c_len)]
            has_sz = bool(self.u(a + 0x10, 1))
            stored.append(
                {
                    "user": USER_NAMES[who],
                    "oid": self.q(a),
                    "side": self.u(a + 0xC2, 1),
                    "px": self.q(a + 0xA0),
                    "lots": self.q(a + 0x18) if has_sz else 0,
                    "unspecified": not has_sz,
                    "reduce_only": bool(self.u(a + 0xB0, 1)),
                    "trigger_px": self.q(a + 0xC8),
                    "is_market": bool(self.u(a + 0xD0, 1)),
                    "trigger_kind": self.u(a + 0xD1, 1),
                    "cloid": cloid,
                    "parent_oid": parent,
                    "peer_oid": peer,
                    "child_oids": children,
                }
            )

        ways = [
            sorted(
                (self.b(a + 0x88, 20), self.b(r, 16), self.q(r + 24))
                for a in self.index_rows(B + 0x38, 0xA0)
                for r in self.index_rows(a + way, 32)
            )
            for way in (0, 0x38)
        ]
        require(ways[0] == ways[1], "client id maps mismatch")
        cloids = {f"{USER_NAMES[u]}:{c.hex()}": oid for u, c, oid in ways[0]}
        cloids = dict(sorted(cloids.items()))

        opened = {
            USER_NAMES[self.b(a + 0x48, 20)]: self.q(a + 0x28)
            for a in self.index_rows(S + 0x968, 0x60)
        }
        lev_agg = {
            USER_NAMES[self.b(a + 0x58, 20)]: self.q(a + 0x48)
            for a in self.index_rows(CH + 0xA8, 0x70)
        }
        users_state = []
        for a in sorted(
            self.index_rows(CH + 0x60, 0x98),
            key=lambda r_a: USER_NAMES.get(self.b(r_a + 0x80, 20), self.b(r_a + 0x80, 20).hex()),
        ):
            who = USER_NAMES[self.b(a + 0x80, 20)]
            pos_rows = self.ring_rows(a, 72)
            pos_size = self.s(pos_rows[0] + 0x18) if pos_rows else 0
            pos_table = self.u(pos_rows[0] + 0x40, 4) if pos_rows else None
            users_state.append(
                {
                    "user": who,
                    "cross_balance": self.s(a + 0x48),
                    "open_orders": opened.get(who, 0),
                    "pos_size": pos_size,
                    "pos_table_id": pos_table,
                    "leverage_aggregate": lev_agg.get(who, 0),
                }
            )

        prio_totals = {}
        for a in self.index_rows(S + 0x3898, 64):
            who = USER_NAMES[self.b(a + 40, 20)]
            prio_totals[who] = [self.q(a), self.q(a + 8), self.s(a + 16), self.s(a + 24)]
        prio_totals = dict(sorted(prio_totals.items()))

        staking = {}
        for a in self.ring_rows(S + 0xFB0, 48):
            who = USER_NAMES[self.b(a, 20)]
            bal = self.q(a + 24)
            if bal != self.hype_balance:
                staking[who] = bal
        staking = dict(sorted(staking.items()))

        return {
            "attempts": self.q(S + 0xB60),
            "successes": self.q(S + 0xB68),
            "next_order_id": self.q(S + 0x38),
            "book": {
                "last_trade_px": self.q(B + 0x108),
                "total_sz": self.q(B + 0x118),
            },
            "levels": levels,
            "stored": stored,
            "cloids": cloids,
            "users": users_state,
            "priority_totals": prio_totals,
            "staking_balances": staking,
        }


def lim(side, px, lots, tif=2, reduce_only=False, cloid=None, **kw):
    d = {
        "kind": "limit",
        "side": side,
        "px": px,
        "lots": lots,
        "tif": tif,
        "reduce_only": reduce_only,
        "cloid": cloid,
    }
    d.update(kw)
    return d


def trig(side, px, lots, trigger_px, is_market=True, trigger_kind=0, reduce_only=True, cloid=None, **kw):
    d = {
        "kind": "trigger",
        "side": side,
        "px": px,
        "lots": lots,
        "trigger_px": trigger_px,
        "is_market": is_market,
        "trigger_kind": trigger_kind,
        "reduce_only": reduce_only,
        "cloid": cloid,
    }
    d.update(kw)
    return d


SCENARIOS = [
    # Category 1: Valid perp order batch placement (grouping/cloid/limit/TIF/trigger)
    {
        "scenario": "na_multi_rest_and_cloids",
        "category": "valid_batch_placement",
        "users": ["A", "B"],
        "ops": [
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [
                    lim(0, 49900, 300, tif=2, cloid=CLOID_1),
                    lim(0, 49950, 400, tif=0, cloid=CLOID_2),
                    lim(1, 50100, 500, tif=2, cloid=CLOID_1),  # repeated cloid overwrites tracker
                ],
            },
        ],
    },
    {
        "scenario": "na_cross_partial_and_multi_level",
        "category": "valid_batch_placement",
        "users": ["A", "B"],
        "ops": [
            {
                "op": "batch",
                "user": "B",
                "grouping": "na",
                "bid": 0,
                "rows": [
                    lim(1, 50000, 250, tif=2, cloid=CLOID_1),
                    lim(1, 50050, 300, tif=2, cloid=CLOID_2),
                ],
            },
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [
                    lim(0, 50050, 700, tif=2, cloid=CLOID_3),  # sweeps 250@50000 + 300@50050, rests 150@50050
                ],
            },
        ],
    },
    {
        "scenario": "na_trigger_and_mixed_batch",
        "category": "valid_batch_placement",
        "users": ["A", "B"],
        "ops": [
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [
                    lim(0, 50000, 300, tif=2, cloid=CLOID_1),
                    trig(1, 55000, 300, 55000, is_market=True, trigger_kind=0, reduce_only=True, cloid=CLOID_2),
                ],
            },
        ],
    },
    {
        "scenario": "priority_ioc_and_alo_debit",
        "category": "valid_batch_placement",
        "users": ["A", "B"],
        "priority_alo": True,
        "ops": [
            {
                "op": "batch",
                "user": "B",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(0, 49900, 300, tif=2), lim(1, 50100, 300, tif=2)],
            },
            {
                "op": "batch",
                "user": "A",
                "grouping": "p",
                "bid": 10_000_000,
                "rows": [
                    lim(0, 50100, 300, tif=1),  # fills B ask -> fill priority debited
                    lim(0, 50000, 300, tif=1),  # IOC no fill -> reason 8
                ],
            },
            {
                "op": "batch",
                "user": "B",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(1, 50200, 300, tif=2)],
            },
            {
                "op": "batch",
                "user": "A",
                "grouping": "p",
                "bid": 10_000_000,
                "rows": [
                    lim(0, 49950, 300, tif=0),  # ALO rests -> resting priority debited
                    lim(1, 50150, 300, tif=0, reduce_only=True),  # priority ALO reduce-only -> reason 26
                ],
            },
        ],
    },
    {
        "scenario": "normal_tpsl_resting_fill_and_cancel",
        "category": "valid_batch_placement",
        "users": ["A", "B"],
        "ops": [
            # Group 1: resting parent + 2 children, cancel child 101 -> unlinks parent & peer, then cancel parent 100 -> recursively cancels child 102
            {
                "op": "batch",
                "user": "A",
                "grouping": "normalTpsl",
                "bid": 0,
                "rows": [
                    lim(0, 50000, 300, tif=2, cloid=CLOID_1),
                    trig(1, 55000, 300, 55000, is_market=True, trigger_kind=0, reduce_only=True, cloid=CLOID_2),
                    trig(1, 45000, 300, 45000, is_market=True, trigger_kind=1, reduce_only=True, cloid=CLOID_3),
                ],
            },
            {"op": "cancel", "user": "A", "oid": 101},
            {"op": "cancel", "user": "A", "oid": 100},
            # Group 2: resting parent + 2 children, then B fills parent 103 -> clears parent_oid on children 104 & 105 while keeping peer_oid!
            {
                "op": "batch",
                "user": "A",
                "grouping": "normalTpsl",
                "bid": 0,
                "rows": [
                    lim(0, 50000, 300, tif=2),
                    trig(1, 55000, 300, 55000, is_market=True, trigger_kind=0, reduce_only=True),
                    trig(1, 45000, 300, 45000, is_market=True, trigger_kind=1, reduce_only=True),
                ],
            },
            {
                "op": "batch",
                "user": "B",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(1, 50000, 300, tif=2)],
            },
        ],
    },
    {
        "scenario": "normal_tpsl_filled_parent_and_partial_child_fail",
        "category": "valid_batch_placement",
        "users": ["A", "B"],
        "ops": [
            {
                "op": "batch",
                "user": "B",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(1, 50000, 500, tif=2)],
            },
            # Parent fully fills -> children get waitingForTrigger & peer_oid, parent_oid=None
            {
                "op": "batch",
                "user": "A",
                "grouping": "normalTpsl",
                "bid": 0,
                "rows": [
                    lim(0, 50000, 200, tif=2),
                    trig(1, 55000, 200, 55000, is_market=True, trigger_kind=0, reduce_only=True),
                    trig(1, 45000, 200, 45000, is_market=True, trigger_kind=1, reduce_only=True),
                ],
            },
            # Parent partially fills remaining 300 and rests 200 -> filled + waitingForFill + parent & peer links
            {
                "op": "batch",
                "user": "A",
                "grouping": "normalTpsl",
                "bid": 0,
                "rows": [
                    lim(0, 50000, 500, tif=2),
                    trig(1, 55000, 500, 55000, is_market=True, trigger_kind=0, reduce_only=True),
                    trig(1, 45000, 500, 45000, is_market=True, trigger_kind=1, reduce_only=True),
                ],
            },
            # Partial child failure at open_orders=998: parent succeeds (999), child 0 succeeds (1000), child 1 fails (24)
            {"op": "set_opened", "user": "A", "count": 998},
            {
                "op": "batch",
                "user": "A",
                "grouping": "normalTpsl",
                "bid": 0,
                "rows": [
                    lim(0, 49900, 300, tif=2),
                    trig(1, 55000, 300, 55000, is_market=True, trigger_kind=0, reduce_only=True),
                    trig(1, 45000, 300, 45000, is_market=True, trigger_kind=1, reduce_only=True),
                ],
            },
        ],
    },
    {
        "scenario": "position_tpsl_pair_cancel_and_rollback",
        "category": "valid_batch_placement",
        "users": ["A", "B"],
        "ops": [
            {
                "op": "batch",
                "user": "A",
                "grouping": "positionTpsl",
                "bid": 0,
                "rows": [
                    trig(1, 55000, 0, 55000, is_market=True, trigger_kind=0, reduce_only=True, cloid=CLOID_1),
                    trig(1, 45000, 0, 45000, is_market=True, trigger_kind=1, reduce_only=True, cloid=CLOID_2),
                ],
            },
            # Cancel peer 100 -> unlinks peer 101
            {"op": "cancel", "user": "A", "oid": 100},
            # Set open_orders=999 -> order 0 succeeds (1000), order 1 fails reason 24 -> order 0 rolled back!
            {"op": "set_opened", "user": "A", "count": 999},
            {
                "op": "batch",
                "user": "A",
                "grouping": "positionTpsl",
                "bid": 0,
                "rows": [
                    trig(1, 56000, 0, 56000, is_market=True, trigger_kind=0, reduce_only=True),
                    trig(1, 44000, 0, 44000, is_market=True, trigger_kind=1, reduce_only=True),
                ],
            },
        ],
    },
    # Category 2: Modify & cancel paths + batch partial failures / ordering
    {
        "scenario": "batch_modify_cancel_lifecycle",
        "category": "modify_cancel_and_partial",
        "users": ["A", "B"],
        "ops": [
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [
                    lim(0, 49900, 300, tif=2, cloid=CLOID_1),
                    lim(1, 50100, 300, tif=2, cloid=CLOID_2),
                ],
            },
            # Modify by OID (always=0): GTC becomes ALO, new oid 102
            {"op": "modify", "user": "A", "target": 100, "row": lim(0, 49950, 400, tif=2, cloid=CLOID_1), "always": False},
            # Modify wrong owner -> 0x3b
            {"op": "modify", "user": "B", "target": 102, "row": lim(0, 49960, 400, tif=2), "always": False},
            # Modify wrong side -> 0x3c
            {"op": "modify", "user": "A", "target": 102, "row": lim(1, 49950, 400, tif=2), "always": False},
            # Modify by CLOID (always=1) to crossing bid against own ask? No, B places ask first, A crosses via modify!
            {
                "op": "batch",
                "user": "B",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(1, 50000, 250, tif=2)],
            },
            {"op": "modify", "user": "A", "target": CLOID_1, "row": lim(0, 50000, 350, tif=2, cloid=CLOID_3), "always": True},
            # Modify with failed placement (ALO crossing B? First B puts bid 50050? No, A's ask 101 modified with min notional -> 0x3d 1 leaving 101 removed!)
            {"op": "modify", "user": "A", "target": 101, "row": lim(1, 50100, 50, tif=0), "always": False},
            # Cancel wrong owner -> 0; cancel live resting order 104 -> 2
            {"op": "cancel", "user": "B", "oid": 104},
            {"op": "cancel", "user": "A", "oid": 104},
        ],
    },
    {
        "scenario": "batch_partial_failures_ordering",
        "category": "modify_cancel_and_partial",
        "users": ["A", "B"],
        "cash": 900_000,
        "ops": [
            {
                "op": "batch",
                "user": "B",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(1, 50000, 300, tif=2)],
            },
            # 5-row Na batch for A (cash=900_000, 20x default leverage -> max resting notional 18_000_000):
            # row 0: rests 250 @ 49900 (notional 12_475_000 -> margin 623_750 <= 900_000) -> OK (oid 101)
            # row 1: 250 @ 49900 -> needs another 623_750 -> FAIL margin (reason 3, consumes 2 OIDs: 102, 103!)
            # row 2: 50 @ 49900 -> notional 2_495_000 <= 10_000_000 -> FAIL min notional (reason 1, consumes 1 OID: 104)
            # row 3: ALO bid 50000 crosses B ask 50000 -> FAIL post-only cross (reason 6, consumes 1 OID: 105)
            # row 4: 220 @ 49900 (notional 10_978_000 -> wait: 12_475_000+10_978_000=23_453_000 /20 > 900k! Use sell side opposite! Ask 250@50100 uses max(bid,ask) margin = 626_250 <= 900k!) -> OK (oid 106)!
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [
                    lim(0, 49900, 250, tif=2, cloid=CLOID_1),
                    lim(0, 49900, 250, tif=2),
                    lim(0, 49900, 50, tif=2),
                    lim(0, 50000, 250, tif=0),
                    lim(1, 50100, 250, tif=2, cloid=CLOID_2),
                ],
            },
        ],
    },
    # Category 3: Failed risk check / pre-trade margin / position / oracle / trigger cap rejection
    {
        "scenario": "failed_margin_and_position_checks",
        "category": "failed_risk_checks",
        "users": ["A", "B"],
        "cash": 1_000_000,
        "ops": [
            # Reduce-only with no position -> reason 5
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(1, 50000, 300, tif=2, reduce_only=True)],
            },
            # Open +300 long for A against B
            {
                "op": "batch",
                "user": "B",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(1, 50000, 300, tif=2)],
            },
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(0, 50000, 300, tif=2)],
            },
            # Stale margin table_id=49 + negative available initial margin -> 0x52 ("ABC") on non-reduce-only batch!
            {"op": "set_pos_table_id", "user": "A", "table_id": 49},
            {"op": "set_cash", "user": "A", "cash": -14_500_000},
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(0, 50000, 300, tif=2)],
            },
            # Reduce-only batch SKIPS 0x447df40 margin table check and succeeds (zero-size reduce-only clamps to 300)!
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(1, 50500, 0, tif=2, reduce_only=True)],
            },
            # Restore sufficient margin -> 0x447df40 updates table_id 49 -> 50 and batch succeeds!
            {"op": "set_cash", "user": "A", "cash": -10_000_000},
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(0, 50000, 300, tif=2)],
            },
        ],
    },
    {
        "scenario": "failed_oracle_band_and_trigger_cap",
        "category": "failed_risk_checks",
        "users": ["P", "A", "B"],
        "ops": [
            # Resting price 55000 (+10% vs oracle/timed 50000): passes 25% prep band, fails 1/25=4% match band -> reason 19!
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(0, 55000, 300, tif=2)],
            },
            # Outer pre-trade price band (>25% from oracle 50000: 70000 = +40%) -> 0x63 with 25.0 f64 payload!
            {
                "op": "batch",
                "user": "A",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(0, 70000, 300, tif=2)],
            },
            # Privileged user P (10_000 limit cap) at open_orders=1000:
            # - non-reduce-only limit order SUCCEEDS!
            # - non-reduce-only trigger order REJECTED with reason 24 (0x549531f — Divergence #1)!
            # - at open_orders=999, trigger order SUCCEEDS!
            {
                "op": "batch",
                "user": "P",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(0, 50000, 300, tif=2)],
            },
            {"op": "set_opened", "user": "P", "count": 1000},
            {
                "op": "batch",
                "user": "P",
                "grouping": "na",
                "bid": 0,
                "rows": [
                    lim(0, 50000, 300, tif=2),
                    trig(1, 55000, 300, 55000, is_market=True, trigger_kind=0, reduce_only=False),
                ],
            },
            {"op": "set_opened", "user": "P", "count": 999},
            {
                "op": "batch",
                "user": "P",
                "grouping": "na",
                "bid": 0,
                "rows": [
                    trig(1, 55000, 300, 55000, is_market=True, trigger_kind=0, reduce_only=False),
                ],
            },
            # NormalTpsl where parent fails ALO cross -> single error item, NO children placed!
            {
                "op": "batch",
                "user": "B",
                "grouping": "normalTpsl",
                "bid": 0,
                "rows": [
                    lim(1, 50000, 300, tif=0),  # crosses P's bid 50000
                    trig(0, 45000, 300, 45000, is_market=True, trigger_kind=0, reduce_only=True),
                ],
            },
        ],
    },
    # Category 4: Boundary & error status preservation
    {
        "scenario": "boundary_and_error_statuses",
        "category": "boundary_and_errors",
        "users": ["A", "B", "V"],
        "ops": [
            # 0x6e empty batch
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": []},
            # 0x6e sentinel-only batch
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [{"kind": "sentinel"}]},
            # 0xb6 priority bid > 100_000_000
            {"op": "batch", "user": "A", "grouping": "p", "bid": 100_000_001, "rows": [lim(0, 50000, 300, tif=1)]},
            # 0xb7 priority bid with GTC order
            {"op": "batch", "user": "A", "grouping": "p", "bid": 10_000_000, "rows": [lim(0, 50000, 300, tif=2)]},
            # 0xba priority bid with mixed ALO + IOC
            {
                "op": "batch",
                "user": "A",
                "grouping": "p",
                "bid": 10_000_000,
                "rows": [lim(0, 50000, 300, tif=0), lim(0, 50000, 300, tif=1)],
            },
            # 0x196 priority bid with missing midpoint (empty book)
            {"op": "batch", "user": "A", "grouping": "p", "bid": 10_000_000, "rows": [lim(0, 50000, 300, tif=0)]},
            # Seed BBO then test 0xb8 insufficient HYPE staking balance & reason 25 (priority_alo=false)
            {
                "op": "batch",
                "user": "B",
                "grouping": "na",
                "bid": 0,
                "rows": [lim(0, 49900, 300, tif=2), lim(1, 50100, 300, tif=2)],
            },
            {"op": "set_staking_balance", "user": "A", "balance": 100},
            {"op": "batch", "user": "A", "grouping": "p", "bid": 10_000_000, "rows": [lim(0, 49950, 300, tif=0)]},
            {"op": "set_staking_balance", "user": "A", "balance": 100_000_000_000},
            {"op": "batch", "user": "A", "grouping": "p", "bid": 10_000_000, "rows": [lim(0, 49950, 300, tif=0)]},
            # 0x69 bad price divisor, 0x6a bad size divisor, 0x62 zero size non-reduce-only
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 50000, 300, raw_px=10001)]},
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 50000, 300, raw_sz=1)]},
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 50000, 0, reduce_only=False)]},
            # 0x84 zero cloid, 0x85 TIF=4 (LiquidationMarket), 0x19c protected vault A non-reduce-only
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 50000, 300, cloid=CLOID_ZERO)]},
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 50000, 300, tif=4)]},
            {"op": "batch", "user": "V", "grouping": "na", "bid": 0, "rows": [lim(0, 50000, 300, reduce_only=False)]},
            # 0x6c notional cap (25x -> 30e12 for IOC)
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 50000, 600_000_001, tif=1)]},
            # 0xc8 reason 0 invalid limit tick (px=100_001 has 6 sig figs -> tick=10)
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 100_001, 300)]},
            # 0xc8 reason 9 invalid trigger tick
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [trig(1, 50000, 300, 100_001, is_market=True, trigger_kind=0)]},
            # 0x75 halted perp
            {"op": "set_halted", "halted": True},
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 50000, 300)]},
            {"op": "set_halted", "halted": False},
            # 0x78 trading mode before activation (non-ALO rejected, ALO allowed)
            {"op": "set_activated", "activated": False},
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 49950, 300, tif=2)]},
            {"op": "batch", "user": "A", "grouping": "na", "bid": 0, "rows": [lim(0, 49950, 300, tif=0)]},
            {"op": "set_activated", "activated": True},
        ],
    },
]


def run_scenario(image, got, scenario, patches=None):
    w = OrderBatchWorld(image, got, patches=patches)
    w.build(
        scenario["users"],
        cash=scenario.get("cash", 100_000_000),
        hype_balance=scenario.get("hype_balance", 100_000_000_000),
        priority_alo=scenario.get("priority_alo", False),
        halted=scenario.get("halted", False),
        activated=scenario.get("activated", True),
        oracle_px=scenario.get("oracle_px", 50_000),
    )
    out_ops = []
    for op in scenario["ops"]:
        kind = op["op"]
        if kind == "batch":
            items = w.run_batch(op["user"], op["grouping"], op["bid"], op["rows"])
            rec = dict(op)
            rec["expected"] = {"items": items, "state": w.snapshot()}
            out_ops.append(rec)
        elif kind == "modify":
            reply = w.run_modify(op["user"], op["target"], op["row"], op["always"])
            rec = dict(op)
            rec["expected"] = {"reply": reply, "state": w.snapshot()}
            out_ops.append(rec)
        elif kind == "cancel":
            code = w.run_cancel(op["user"], op["oid"])
            rec = dict(op)
            rec["expected"] = {"code": code, "state": w.snapshot()}
            out_ops.append(rec)
        elif kind == "set_opened":
            w.set_opened(op["user"], op["count"])
            out_ops.append(dict(op))
        elif kind == "set_cash":
            w.set_cash(op["user"], op["cash"])
            out_ops.append(dict(op))
        elif kind == "set_pos_table_id":
            w.set_pos_table_id(op["user"], op["table_id"])
            out_ops.append(dict(op))
        elif kind == "set_staking_balance":
            w.set_staking_balance(op["user"], op["balance"])
            out_ops.append(dict(op))
        elif kind == "set_halted":
            w.set_halted(op["halted"])
            out_ops.append(dict(op))
        elif kind == "set_activated":
            w.words(w.S + 0x28, 5001 if op["activated"] else 100)
            out_ops.append(dict(op))
        else:
            raise ValueError(f"unknown op {kind}")
    return {
        "scenario": scenario["scenario"],
        "category": scenario["category"],
        "users": scenario["users"],
        "cash": scenario.get("cash", 100_000_000),
        "hype_balance": scenario.get("hype_balance", 100_000_000_000),
        "priority_alo": scenario.get("priority_alo", False),
        "halted": scenario.get("halted", False),
        "activated": scenario.get("activated", True),
        "oracle_px": scenario.get("oracle_px", 50_000),
        "ops": out_ops,
    }, len(w.real.hit), w.steps


# Non-vacuous in-memory ELF mutation controls (original bytes verified before patching).
ELF_MUTANTS = (
    ("empty_batch_0x6e_to_0x6f", "boundary_and_error_statuses", 0x5561D2B, b"\x6e", b"\x6f"),
    ("perp_partition_je_to_jne", "na_multi_rest_and_cloids", 0x55619CA, b"\x84", b"\x85"),
    ("margin_accept_je_to_jne", "failed_margin_and_position_checks", 0x5561BE0, b"\x84", b"\x85"),
    ("priority_group_cmp3_to_4", "priority_ioc_and_alo_debit", 0x55620E8, b"\x03", b"\x04"),
    ("position_tpsl_tag3_to_2", "position_tpsl_pair_cancel_and_rollback", 0x5562514, b"\x03", b"\x02"),
    ("position_tpsl_err_jne_to_je", "position_tpsl_pair_cancel_and_rollback", 0x5562759, b"\x85", b"\x84"),
    ("normal_tpsl_xor3_to_xor2", "normal_tpsl_resting_fill_and_cancel", 0x5563A23, b"\x03", b"\x02"),
    ("trigger_cap_tag2_to_0", "failed_oracle_band_and_trigger_cap", 0x5495322, b"\x02", b"\x00"),
    ("placement_attempts_nop", "na_multi_rest_and_cloids", 0x55F7170, b"\x48\xff\xc2", b"\x90\x90\x90"),
    ("modify_0xc8_jne_to_je", "batch_modify_cancel_lifecycle", 0x555E23F, b"\x85", b"\x84"),
    ("tpsl_link_parent_tag1_to_0", "normal_tpsl_resting_fill_and_cancel", 0x58EDE80, b"\x01", b"\x00"),
    ("delay_mixed_0xba_to_0xbb", "boundary_and_error_statuses", 0x3BF0702, b"\xba", b"\xbb"),
    ("builtin_table_cmp50_to_0", "failed_margin_and_position_checks", 0x3C4315F, b"\x32", b"\x00"),
)

# Non-vacuous Rust mutation controls (each must compile cleanly and fail with rc == 101 and "test result: FAILED.").
RUST_MUTANTS = (
    (
        "trigger_cap_uses_allows_rest",
        "src/exchange/src/perp_trigger_store.rs",
        "if !self.open_orders.allows_trigger_store(user) {",
        "if !self.open_orders.allows_rest(user, order.reduce_only) {",
    ),
    (
        "fill_parent_skips_stored_detach",
        "src/exchange/src/perp_removal.rs",
        "stored.parent_oid = None;",
        "let _ = stored;",
    ),
    (
        "empty_batch_wrong_status",
        "src/exchange/src/perp_batch.rs",
        "if batch.rows.is_empty() {\n            return single_err(PerpBatchError::Order(OrderError::Status(0x6e)));\n        }",
        "if batch.rows.is_empty() {\n            return single_err(PerpBatchError::Order(OrderError::Status(0x6f)));\n        }",
    ),
    (
        "mixed_trigger_batch_skipped",
        "src/exchange/src/perp_fill_priority.rs",
        "if matches!(\n                        request.order.order_type,\n                        crate::trading::PreparedType::Trigger { .. }\n                    ) {",
        "if false\n                        && matches!(\n                            request.order.order_type,\n                            crate::trading::PreparedType::Trigger { .. }\n                        ) {",
    ),
    (
        "normal_tpsl_inverts_waiting_tag",
        "src/exchange/src/perp_batch.rs",
        "if parent_rests {\n                                PerpOrderReply::WaitingForFill\n                            } else {\n                                PerpOrderReply::WaitingForTrigger\n                            }",
        "if !parent_rests {\n                                PerpOrderReply::WaitingForFill\n                            } else {\n                                PerpOrderReply::WaitingForTrigger\n                            }",
    ),
    (
        "position_tpsl_skips_rollback_cancel",
        "src/exchange/src/perp_batch.rs",
        "for (asset, oid) in placed_orders {\n                                self.cancel_perp_order(asset, &user, oid, sink, &mut report)?;\n                            }",
        "let _ = placed_orders;",
    ),
    (
        "priority_debit_skipped",
        "src/exchange/src/perp_batch.rs",
        "if bid != 0 {\n                    self.debit_priority(",
        "if false && bid != 0 {\n                    self.debit_priority(",
    ),
    (
        "margin_table_accept_skipped",
        "src/exchange/src/perp_batch.rs",
        "match self.accept_perp_margin_tables(user, &rows) {",
        "match Ok::<(), PerpSubmissionError>(()) {",
    ),
    (
        "builtin_margin_table_skipped",
        "src/exchange/src/perp_trade_limits.rs",
        "if id < BUILTIN_MARGIN_TABLE_ID_LIMIT {",
        "if false && id < BUILTIN_MARGIN_TABLE_ID_LIMIT {",
    ),
)


def image_bytes(image, va, n):
    off = image.offset(va)
    return image.blob[off : off + n]


def verify_fdes_and_table(image):
    for name, start, end in PINNED_FDES:
        actual = image.fde_ends.get(start)
        require(
            actual == end,
            f"FDE {name} ({start:#x}) mismatch: expected {end:#x}, got {actual!r}",
        )
    rel_offs = struct.unpack_from("<4i", image_bytes(image, PERP_GROUP_TABLE, 16))
    targets = tuple(PERP_GROUP_TABLE + off for off in rel_offs)
    require(
        targets == PERP_GROUP_ARMS,
        f"perp jump table {PERP_GROUP_TABLE:#x} mismatch: {targets} != {PERP_GROUP_ARMS}",
    )


def run_elf_mutants(image, got, baseline_by_name):
    by_spec = {s["scenario"]: s for s in SCENARIOS}
    for name, scen_name, va, orig, patched in ELF_MUTANTS:
        actual = image_bytes(image, va, len(orig))
        require(
            actual == orig,
            f"ELF mutant {name} at {va:#x}: expected {orig.hex()}, found {actual.hex()}",
        )
        patch_map = {va + i: patched[i] for i in range(len(patched))}
        killed = False
        reason = ""
        try:
            mutated, _, _ = run_scenario(image, got, by_spec[scen_name], patches=patch_map)
            if mutated != baseline_by_name[scen_name]:
                killed = True
                reason = "output-diverged"
        except (x.Halt, AssertionError, ValueError, KeyError) as exc:
            killed = True
            reason = f"halted:{type(exc).__name__}"
        require(killed, f"ELF mutant {name} survived!")
        print(f"elf_mutant {name}: KILLED ({reason})")


def run_rust_mutants():
    cargo_cmd = [
        "cargo",
        "test",
        "--manifest-path",
        str(ROOT / "src/exchange/Cargo.toml"),
        "--offline",
        "--locked",
        "--test",
        "order_batch_emulation_115",
    ]
    # Verify clean baseline passes first
    base = subprocess.run(cargo_cmd, cwd=ROOT, capture_output=True, text=True)
    require(
        base.returncode == 0 and "test result: ok." in base.stdout,
        f"unmutated Rust parity test failed (rc={base.returncode}):\n{base.stdout}\n{base.stderr}",
    )
    for name, rel_path, old, new in RUST_MUTANTS:
        path = ROOT / rel_path
        orig_bytes = path.read_bytes()
        orig_sha = hashlib.sha256(orig_bytes).hexdigest()
        text = orig_bytes.decode("utf-8")
        require(
            text.count(old) == 1,
            f"Rust mutant {name}: expected exact 1 occurrence of pattern in {rel_path}, found {text.count(old)}",
        )
        mutated_text = text.replace(old, new, 1)
        try:
            path.write_text(mutated_text, encoding="utf-8")
            proc = subprocess.run(cargo_cmd, cwd=ROOT, capture_output=True, text=True)
        finally:
            path.write_bytes(orig_bytes)
            restored_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            require(
                restored_sha == orig_sha,
                f"Rust mutant {name}: failed to restore {rel_path} cleanly",
            )
        require(
            proc.returncode == 101 and "test result: FAILED." in proc.stdout,
            f"Rust mutant {name} did not fail cleanly with rc=101 + FAILED (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}",
        )
        print(f"rust_mutant {name}: KILLED (rc=101, test result: FAILED.)")
    # Re-confirm clean baseline after all restorations
    after = subprocess.run(cargo_cmd, cwd=ROOT, capture_output=True, text=True)
    require(
        after.returncode == 0 and "test result: ok." in after.stdout,
        f"post-mutant Rust parity test failed (rc={after.returncode})",
    )


def main():
    parser = argparse.ArgumentParser(description="Verify #115 0x5561980 perp order batch emulation")
    parser.add_argument("--write", action="store_true", help="Write vectors.jsonl from #115 emulation")
    parser.add_argument("--check", action="store_true", help="Verify vectors.jsonl and all controls (default)")
    parser.add_argument("--skip-rust-mutants", action="store_true", help="Skip Rust mutant runs (for bootstrap before test exists)")
    args = parser.parse_args()

    blob = x.BINARY.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    require(digest == TARGET_SHA256, f"node #115 digest mismatch: {digest}")
    print(f"target_sha256 {digest}")

    image = x.Image(blob)
    verify_fdes_and_table(image)
    print(f"fdes_verified {len(PINNED_FDES)} jump_table_0x926b78=ok")

    got = dynamic_imports(image)
    results = []
    total_ops = 0
    total_batches = 0
    total_modifies = 0
    total_cancels = 0
    total_steps = 0
    for scen in SCENARIOS:
        rec, fns, steps = run_scenario(image, got, scen)
        results.append(rec)
        n_batch = sum(1 for o in rec["ops"] if o["op"] == "batch")
        n_mod = sum(1 for o in rec["ops"] if o["op"] == "modify")
        n_can = sum(1 for o in rec["ops"] if o["op"] == "cancel")
        total_ops += len(rec["ops"])
        total_batches += n_batch
        total_modifies += n_mod
        total_cancels += n_can
        total_steps += steps
        print(
            f"scenario {rec['scenario']} category={rec['category']} "
            f"batches={n_batch} modifies={n_mod} cancels={n_can} fns={fns} steps={steps}"
        )

    lines = [json.dumps(rec, sort_keys=True, separators=(",", ":")) for rec in results]
    payload = "\n".join(lines) + "\n"
    vec_sha = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    if args.write:
        VECTORS_PATH.write_text(payload, encoding="utf-8")
        print(
            f"wrote vectors.jsonl scenarios={len(results)} ops={total_ops} "
            f"batches={total_batches} modifies={total_modifies} cancels={total_cancels} "
            f"steps={total_steps} sha256={vec_sha}"
        )
        return

    require(VECTORS_PATH.exists(), "vectors.jsonl missing; run with --write first")
    committed = VECTORS_PATH.read_text(encoding="utf-8")
    require(committed == payload, "vectors.jsonl drifted from live #115 emulation")
    print(
        f"vectors_verified scenarios={len(results)} ops={total_ops} "
        f"batches={total_batches} modifies={total_modifies} cancels={total_cancels} "
        f"steps={total_steps} sha256={vec_sha}"
    )

    baseline_by_name = {r["scenario"]: r for r in results}
    run_elf_mutants(image, got, baseline_by_name)
    print(f"elf_mutants_killed {len(ELF_MUTANTS)}/{len(ELF_MUTANTS)}")

    if not args.skip_rust_mutants:
        run_rust_mutants()
        print(f"rust_mutants_killed {len(RUST_MUTANTS)}/{len(RUST_MUTANTS)}")
    print("OK")


if __name__ == "__main__":
    main()
