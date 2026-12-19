#!/usr/bin/env python3
"""Run the node #115 staged-reward distribution body 0x422abf0 on its own bytes (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets, with
tools/x86_115.py, the body 0x422abf0..0x422c320 that drains the staged validator rewards
(state +0x208), pays commission and pro-rata delegator shares into the +0x228 balance map, adds
the long-term-lockup bonus from the reserve (+0x88/+0x90), returns undistributed amounts to the
reserve and hands the reward rows to 0x3c37ae0. Every callee on the distribution path runs on
target bytes (history lookup 0x3be6f50, the ring searches, the +0x228 entry/or_insert pair
0x3cd7640/0x3f166d0, the checked stake sum 0x434f290, the 56-B row growth 0x43bbe90). Stubs:
allocator, deallocator, memcmp/memcpy, the clock 0x5c842e0/0x5c84210, the qty overflow recorder
0x4524e40 (slot 0x64e4ea8), the error sink 0x42320d0, the metrics histogram 0x3704070/0x1547530,
and 0x3c37ae0 itself, whose input rows are recorded. The binary is never executed.

    python3 emulate.py            # re-derive vectors.tsv, compare it, run the byte controls
    python3 emulate.py --write    # rewrite vectors.tsv
"""
from __future__ import annotations

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, R12, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, Insn, Machine, decode, load_image, to_bits,
)

# RE-008-i3928-jailing-body-emulation (pinned by its MANIFEST): chrono time codec,
# memcmp/memmove stand-ins and the bump allocator.
_spec = importlib.util.spec_from_file_location(
    "jailing_body_emulation", HERE.parent / "RE-008-i3928-jailing-body-emulation" / "emulate.py")
jb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(jb)

BODY = (0x422ABF0, 0x422C320)
VECTORS = HERE / "vectors.tsv"
HEADER = "case\tinputs\tstatus\trows\tpost"
MIN = 1 << 63
U64 = (1 << 64) - 1
CHAIN = 2
NOW = (739_000, 43_200, 500)
FAKE_GLOBAL = HEAP_BASE + 0x100     # metrics registry behind GOT 0x64e0168 (mutex byte, map, once)
OUT_MARK = (0x5151, 0x5252, 0x5353, 0x5454)
ARG3 = 0x7E5A5A00                   # fourth word of the argument block, forwarded to 0x3c37ae0 in rcx
LOCATIONS = {0x6487460: "add", 0x6487478: "sub"}   # l1/src/qtys/mod.rs:835, l1/src/qtys/impl_wei.rs:6

# Callees executed on target bytes. Each start is checked against its exact FDE.
REAL = {
    0x3BE6F50: "history lookup (+0x48 rounds, clock +0x80)",
    0x4554CB0: "ring search, profiles (+0xd0, 0x70-B rows)",
    0x4554E80: "ring search, delegations (+0x110, 0x40-B rows)",
    0x4556850: "ring search, balances (+0x228, 0x30-B rows)",
    0x3CD7640: "L1Map::entry, balances (+0x228)",
    0x3F166D0: "entry or_insert default, balances",
    0x434F290: "checked sum of the selected delegator stakes",
    0x4545D00: "VecDeque insert at index, 0x30-B balance rows",
    0x4570D70: "VecDeque wrap_copy, 0x30-B balance rows",
    0x455CD60: "VecDeque grow, 0x30-B balance rows (slot 0x64eab98)",
    0x43BBE90: "RawVec<56-B row> grow_one (slot 0x64ea6b8)",
    0x43BC3D0: "RawVec<0x30-B row> grow_one (slot 0x64e6938)",
    0x43BD550: "RawVec finish_grow",
}
STUBS = {
    0x3C37AE0: "delegate_rewards: records its (state, chain, rcx, rows) and writes a marker result",
    0x5C842E0: "Instant::now: fixed (secs, nanos)",
    0x5C84210: "Instant::checked_duration_since: Some(1.5 s)",
    0x4524E40: "qty overflow recorder (slot 0x64e4ea8): records (kind, location)",
    0x42320D0: "error sink: records the error word",
    0x3704070: "metrics histogram lookup: returns a fake handle",
    0x1547530: "histogram observe (slot 0x64e1010): records the f64 in xmm0",
    "malloc": "0x6355830 via 0x64df480: bump allocator",
    "realloc": "0x635a7a0 via 0x64df588: bump allocator with copy",
    "dealloc": "0x635de30 via 0x64df4a0: no-op",
    "memcmp": "GLOB_DAT 0x64dfb50, Python memcmp",
    "memmove": "GLOB_DAT 0x64df568 and memcpy 0x64df508, Python copy",
}
CONTROLS = (
    ("enabled_flag_inverted", 0x422AC0E, 0x84, 0x85),          # je 0x422ad30 -> jne
    ("reserve_gate_inverted", 0x422AC71, 0x84, 0x85),          # je 0x422bdfc -> jne
    ("commission_ceiling_jb", 0x422B0E4, 0x73, 0x77),          # jae -> ja (1.01 itself refused)
    ("commission_row_unconditional", 0x422B1FF, 0x84, 0x85),  # je 0x422b29a -> jne
    ("commission_row_flag_1", 0x422B28E, 0x00, 0x01),         # movb $0x0,0x30(row) -> $0x1
    ("stake_selection_inverted", 0x434F30A, 0x94, 0x95),       # sete %dil -> setne (0x434f290)
    ("body_selection_inverted", 0x422B710, 0x94, 0x95),        # sete %sil -> setne
    ("share_ceiling_inverted", 0x422B76C, 0x82, 0x83),         # jb 0x422b7ef -> jae
    ("lockup_date_signed", 0x422B9C2, 0x9C, 0x9F),             # setl -> setg
    ("lockup_equal_nanos_active", 0x422B9E2, 0x82, 0x86),      # jb -> jbe
    ("lockup_branch_inverted", 0x422BA73, 0x84, 0x85),         # je 0x422b9f0 -> jne
    ("delegator_row_flag_0", 0x422B686, 0x01, 0x00),           # movb $0x1,0x30(row) -> $0x0
    ("reserve_replaced_not_added", 0x422BC9E, 0x75, 0xEB),     # jne 0x422bcc0 -> jmp (store Some(remainder))
)

# Two encodings the shared interpreter refuses, decoded here for this body only and tied to
# their target bytes: the 32-bit cvtsi2sdl that turns the timer's nanoseconds into f64, and the
# byte-wide lock cmpxchg of the metrics mutex (the third copy, 0x422c2ec, is on the unwind path).
LOCAL_ROWS = {
    0x422BE95: (bytes.fromhex("f20f2a442430"), "cvtsi2sd32", ("x", 0), ("m", RSP, None, 1, 0x30, False), 4),
    0x422BEEA: (bytes.fromhex("f0410fb00c24"), "cmpxchg", ("m", R12, None, 1, 0, False), ("r", RCX), 1),
    0x422C0E8: (bytes.fromhex("f0410fb00c24"), "cmpxchg", ("m", R12, None, 1, 0, False), ("r", RCX), 1),
    0x422C2EC: (bytes.fromhex("f0410fb00c24"), "cmpxchg", ("m", R12, None, 1, 0, False), ("r", RCX), 1),
}

SEEN = set()


def local_row(image, va):
    data, op, a, b, width = LOCAL_ROWS[va]
    at = image.offset(va)
    if image.blob[at:at + len(data)] != data:
        raise SystemExit("FAIL: bytes at %#x are not %s" % (va, data.hex()))
    row = Insn(va, len(data), op, a, b, width)
    row.data = data
    return row


def decode_body(image, start, end):
    """decode_range with LOCAL_ROWS; the last instruction must end exactly at end."""
    base = image.offset(start)
    code = image.blob[base:base + (end - start) + 16]

    def read(va, count):
        return code[va - start:va - start + count]

    rows, va = [], start
    while va < end:
        if va in LOCAL_ROWS:
            row = local_row(image, va)
        else:
            row = decode(read, va)
            row.data = bytes(read(va, row.size))
        rows.append(row)
        va = row.next
    if va != end:
        raise SystemExit("FAIL: decoder overran FDE end at %#x" % end)
    return rows


class BodyMachine(Machine):
    def step(self, row):
        if row.op == "cvtsi2sd32":
            value = self.get(row.b, 4)
            self.set_low(row.a[1], to_bits(float(value - (1 << 32) if value & 0x80000000 else value)))
            return row.next
        return super().step(row)


def addr(b):
    return bytes([b]) * 20


def D(user, current, epoch_min=None, last=0):
    return (user, current, current if epoch_min is None else epoch_min, last)


def base(**kw):
    c = dict(
        enabled=1,
        rounds=[100, 200], anchor=0, clock=2_300,           # resolves round 200
        reserve=1_000_000_000,
        staged=[(0x31, 1_000_000), (0x41, 2_000_000)],
        profiles={0x31: 500, 0x41: 1_000},
        dels={0x31: [D(0x31, 600), D(0x71, 400)], 0x41: [D(0x41, 1_000), D(0x72, 3_000)]},
        balances=[], now=NOW, spare=4,
    )
    c.update(kw)
    return c


def after(t, secs=0, nanos=0):
    total = t[2] + nanos
    s = t[1] + secs + total // 1_000_000_000
    return (t[0] + s // 86_400, s % 86_400, total % 1_000_000_000)


def cases():
    out = []

    def case(name, **kw):
        out.append((name, base(**kw)))

    later = after(NOW, 3600)
    case("basic")
    case("disabled", enabled=0)
    case("no_history", rounds=[])
    case("history_above_cutoff", rounds=[3_000])
    case("history_older_round", clock=2_250)           # cutoff 2050 -> round 200; clock 2_000 below
    case("history_low_clock", clock=1_999, rounds=[0, 100])   # clock < anchor+2000 -> cutoff anchor 0
    case("reserve_none", reserve=None)
    case("reserve_zero", reserve=0)
    case("staged_empty", staged=[])
    case("staged_zero_amount", staged=[(0x31, 0)])
    case("no_profile", staged=[(0x61, 5_000), (0x31, 1_000_000)])
    case("no_delegation_row", dels={0x41: [D(0x41, 1_000)]})
    case("empty_delegators", dels={0x31: [], 0x41: [D(0x41, 1)]})
    case("zero_stakes", dels={0x31: [D(0x31, 0), D(0x71, 0)], 0x41: [D(0x41, 1)]})
    case("stake_sum_overflow", dels={0x31: [D(0x31, U64), D(0x71, 1)], 0x41: [D(0x41, 1)]})
    case("stake_sum_max", dels={0x31: [D(0x31, U64 - 1), D(0x71, 1)], 0x41: [D(0x41, 1)]})
    case("commission_zero", profiles={0x31: 0, 0x41: 0})
    case("commission_full", profiles={0x31: 10_000, 0x41: 10_000})
    case("commission_10100", profiles={0x31: 10_100, 0x41: 10_000})
    case("commission_10101", profiles={0x31: 10_101, 0x41: 10_000})
    case("commission_max", profiles={0x31: U64, 0x41: 1})
    case("commission_rounding", staged=[(0x31, 7)], profiles={0x31: 3_333})
    case("epoch_min_selected", dels={0x31: [D(0x31, 600, 100, 200), D(0x71, 400, 50, 100)],
                                     0x41: [D(0x41, 1_000)]})
    case("epoch_min_zero_selected", dels={0x31: [D(0x31, 600, 0, 200), D(0x71, 400, 0, 200)],
                                          0x41: [D(0x41, 1_000)]})
    case("epoch_min_other_round", clock=2_250, dels={0x31: [D(0x31, 600, 100, 200), D(0x71, 400, 50, 100)],
                                                     0x41: [D(0x41, 1_000)]})
    case("three_way_dust", staged=[(0x31, 1_000)], profiles={0x31: 0},
         dels={0x31: [D(0x71, 1), D(0x72, 1), D(0x73, 1)]})
    case("pool_rounds_up", staged=[(0x31, (1 << 53) + 3)], profiles={0x31: 0}, dels={0x31: [D(0x71, 5)]})
    case("pool_max", staged=[(0x31, U64)], profiles={0x31: 0}, dels={0x31: [D(0x71, 5), D(0x72, 5)]},
         reserve=0)
    case("share_rounding_large", staged=[(0x31, 10 ** 18 + 7)], profiles={0x31: 123},
         dels={0x31: [D(0x71, 3), D(0x72, 7), D(0x73, 11)]})
    case("lockup_active", balances=[(0x71, 10, later)])
    case("lockup_validator_self", balances=[(0x31, 0, later)])
    case("lockup_expired_equal", balances=[(0x71, 10, NOW)])
    case("lockup_expired_past", balances=[(0x71, 10, after(NOW, -1))])
    case("lockup_active_by_nanos", balances=[(0x71, 10, after(NOW, 0, 1))])
    case("lockup_active_next_day", balances=[(0x71, 10, (NOW[0] + 1, 0, 0))])
    case("lockup_past_day_later_secs", balances=[(0x71, 10, (NOW[0] - 1, 86_399, 999_999_999))])
    case("lockup_none_row", balances=[(0x71, 10, None)])
    case("lockup_reserve_short", reserve=50, balances=[(0x71, 10, later)])
    case("lockup_reserve_zero", reserve=0, balances=[(0x71, 10, later), (0x72, 0, later)])
    case("lockup_zero_payout", dels={0x31: [D(0x31, 600), D(0x71, 0)], 0x41: [D(0x41, 1)]},
         balances=[(0x71, 10, later)])
    case("lockup_zero_payout_expired", dels={0x31: [D(0x31, 600), D(0x71, 0)], 0x41: [D(0x41, 1)]},
         balances=[(0x71, 10, NOW)])
    case("lockup_bonus_row_saturates", staged=[(0x31, U64)], profiles={0x31: 0}, dels={0x31: [D(0x71, 1)]},
         reserve=U64, balances=[(0x71, 0, later)])
    case("lockup_bonus_odd", staged=[(0x31, 1_001)], profiles={0x31: 0}, dels={0x31: [D(0x71, 1)]},
         balances=[(0x71, 0, later)])
    case("balance_existing", balances=[(0x31, 5, None), (0x41, 7, None), (0x71, 11, None), (0x72, 13, None)])
    case("balance_overflow", balances=[(0x71, U64 - 10, None)])
    case("balance_new_rows_no_spare", spare=0)
    case("reserve_overflow", reserve=U64, staged=[(0x61, 5)])
    case("reserve_max_no_remainder", reserve=U64, staged=[(0x31, 1_000)], profiles={0x31: 0},
         dels={0x31: [D(0x71, 1)]})
    case("validator_not_delegating_to_self", dels={0x31: [D(0x71, 400)], 0x41: [D(0x72, 3_000)]})
    case("many_validators", staged=[(0x21, 900), (0x31, 1_000_000), (0x41, 2_000_000), (0x51, 333)],
         profiles={0x21: 9_999, 0x31: 500, 0x41: 1_000, 0x51: 10_000},
         dels={0x21: [D(0x75, 1), D(0x76, 2)], 0x31: [D(0x31, 600), D(0x71, 400)],
               0x41: [D(0x41, 1_000), D(0x72, 3_000)], 0x51: [D(0x77, 9)]},
         balances=[(0x75, 1, later), (0x76, 2, NOW), (0x72, 3, None)])
    case("delegator_in_two_validators", dels={0x31: [D(0x71, 1)], 0x41: [D(0x71, 3)]},
         balances=[(0x71, 0, later)])
    return out


# ---------------------------------------------------------------- fixtures and readback

def tfmt(t):
    return "%d.%d.%d" % t if t else "none"


class Harness:
    def __init__(self, image, patches):
        m = BodyMachine(image, patches=patches)
        if not patches:
            m.seen = SEEN
        m.cache.update({va: local_row(image, va) for va in LOCAL_ROWS})
        m.step_limit = 5_000_000
        m.memory.statics.update(image.relative())
        m.memory.statics[0x64F01D8] = 0
        m.memory.statics[0x64E0168] = FAKE_GLOBAL
        m.memory.statics[0x64DFB50] = jb.FAKE_MEMCMP
        m.slots[jb.FAKE_MEMCMP] = jb.memcmp
        m.memory.statics[0x64DF568] = m.memory.statics[0x64DF508] = jb.FAKE_MEMMOVE
        m.slots[jb.FAKE_MEMMOVE] = jb.memmove
        m.slots[0x635DE30] = lambda mach: None
        self.sizes = {}
        m.slots[0x6355830] = self.malloc
        m.slots[0x635A7A0] = self.realloc
        self.notes = []
        self.errors = []
        self.observed = []
        self.delegated = []
        m.slots[0x4524E40] = self.note
        m.slots[0x1547530] = self.observe
        m.calls[0x3C37AE0] = self.delegate
        m.calls[0x5C842E0] = self.now
        m.calls[0x5C84210] = self.elapsed
        m.calls[0x42320D0] = self.error
        m.calls[0x3704070] = self.histogram
        m.real = frozenset(REAL)
        self.m = m
        self.alloc = jb.Bump(HEAP_BASE + 0x1000)
        m.memory.put_bytes(FAKE_GLOBAL, bytes(0x40))

    def malloc(self, m):
        at = self.alloc(m.regs[RDI])
        self.sizes[at] = m.regs[RDI]
        m.memory.put_bytes(at, bytes(m.regs[RDI]))
        m.regs[RAX] = at

    def realloc(self, m):
        old, size = m.regs[RDI], m.regs[RSI]
        new = self.alloc(size)
        m.memory.put_bytes(new, bytes(size))
        m.memory.copy(new, old, min(self.sizes.get(old, size), size))
        self.sizes[new] = size
        m.regs[RAX] = new

    def note(self, m):
        self.notes.append("%d:%s" % (m.regs[RDI] & 0xFF, LOCATIONS.get(m.regs[RSI], hex(m.regs[RSI]))))

    def error(self, m):
        self.errors.append("%#x" % m.memory.read(m.regs[RDI], 2))

    def observe(self, m):
        self.observed.append(struct.unpack("<d", struct.pack("<Q", m.xmm[0] & U64))[0])

    def histogram(self, m):
        m.regs[RAX] = FAKE_GLOBAL + 0x30

    def now(self, m):
        m.regs[RAX] = 1_000
        m.regs[RDX] = 0
        m.keep_rdx = True

    def elapsed(self, m):
        m.memory.put_bytes(m.regs[RDI], struct.pack("<QQI", 0, 1, 500_000_000))

    def delegate(self, m):
        mem = m.memory
        cap, ptr, n = struct.unpack("<QQQ", mem.bytes_at(m.regs[R8], 24))
        rows = []
        for i in range(n):
            row = mem.bytes_at(ptr + 0x38 * i, 0x38)
            amount = struct.unpack_from("<Q", row)[0]
            user, val, flag = row[8:28], row[28:48], row[48]
            assert user == addr(user[0]) and val == addr(val[0]), row.hex()
            rows.append("%d:%02x:%02x:%d" % (amount, user[0], val[0], flag))
        self.delegated.append(dict(state=m.regs[RSI], chain=m.regs[RDX] & 0xFF, rcx=m.regs[RCX], rows=rows))
        mem.put_bytes(m.regs[RDI], struct.pack("<QQQQ", *OUT_MARK))
        m.regs[RAX] = m.regs[RDI]

    def ring(self, rows, stride, spare=4, head=0):
        cap = len(rows) + spare
        return jb.ring(self.m, self.alloc, rows, stride, cap, (head % cap) if cap else 0)

    def read_ring(self, header, stride):
        assert self.m.memory.read(header, 8) != MIN, "map at %#x became a B-tree" % header
        return jb.read_ring(self.m, header, stride)


def time12(t):
    return jb.time_bytes(t) if t else bytes(12)


def build(h, c):
    m, mem = h.m, h.m.memory
    st = h.alloc(0x400)
    mem.put_bytes(st, bytes(0x400))
    mem.put_bytes(st + 0x48, h.ring([struct.pack("<Q", r) for r in c["rounds"]], 0x50))
    mem.put_bytes(st + 0x68, struct.pack("<Q", c["anchor"]))
    mem.put_bytes(st + 0x80, struct.pack("<Q", c["clock"]))
    if c["reserve"] is not None:
        mem.put_bytes(st + 0x88, struct.pack("<QQ", 1, c["reserve"]))
    prof = sorted(c["profiles"].items())
    head = 1 if len(prof) > 1 else 0           # wrapped rings: the sorted rows start mid-buffer
    empty = struct.pack("<QQQ", 0, 1, 0)
    mem.put_bytes(st + 0xD0, h.ring([addr(v) + bytes(4) + empty + empty + struct.pack("<Q", comm) + bytes(4)
                                     + addr(0xEE) + bytes(8) for v, comm in prof], 0x70, head=head))
    drows = []
    for v, ds in sorted(c["dels"].items()):
        inner = h.ring([addr(u) + bytes(4) + struct.pack("<QQQ", cur, mn, last) for u, cur, mn, last in sorted(ds)],
                       0x30, head=1 if len(ds) > 1 else 0)
        drows.append(addr(v) + bytes(4) + inner + struct.pack("<Q", 0))
    mem.put_bytes(st + 0x110, h.ring(drows, 0x40))
    staged = sorted(c["staged"])
    mem.put_bytes(st + 0x208, h.ring([addr(v) + bytes(4) + struct.pack("<Q", a) for v, a in staged], 0x20,
                                     head=2 if len(staged) > 1 else 0))
    mem.put_bytes(st + 0x228, h.ring([addr(u) + bytes(4) + struct.pack("<Q", a) + time12(t) for u, a, t
                                      in sorted(c["balances"])], 0x30, spare=c["spare"]))
    now = h.alloc(16)
    mem.put_bytes(now, jb.time_bytes(c["now"]))
    chain = h.alloc(8)
    mem.put_bytes(chain, bytes([CHAIN]))
    args = h.alloc(32)
    mem.put_bytes(args, struct.pack("<QQQQ", st, now, chain, ARG3))
    ctx = h.alloc(0x28)
    mem.put_bytes(ctx, struct.pack("<QQQQQ", 1, 0, 0, 0, c["enabled"]))
    out = h.alloc(32)
    mem.put_bytes(out, b"\xcc" * 32)
    return st, out, {RDI: out, RSI: ctx, RDX: args}


def post(h, st):
    mem = h.m.memory
    staged = ["%02x:%d" % (r[0], struct.unpack_from("<Q", r, 0x18)[0]) for r in h.read_ring(st + 0x208, 0x20)]
    bal = []
    for r in h.read_ring(st + 0x228, 0x30):
        assert r[:20] == addr(r[0]) and r[0x2C:0x30] == bytes(4)
        amount = struct.unpack_from("<Q", r, 0x18)[0]
        date = struct.unpack_from("<I", r, 0x20)[0]
        t = jb.read_time(r[0x20:0x2C]) if date else None
        bal.append("%02x:%d:%s" % (r[0], amount, tfmt(t)))
    tag, reserve = struct.unpack("<QQ", mem.bytes_at(st + 0x88, 16))
    return ";".join([
        "staged=" + ("+".join(staged) or "-"),
        "reserve=" + ("%d" % reserve if tag & 0xFFFFFFFF == 1 else "none" if tag & 0xFF == 0 else "tag%#x" % tag),
        "balances=" + ("+".join(bal) or "-"),
        "notes=" + ("+".join(h.notes) or "-"),
        "errors=" + ("+".join(h.errors) or "-"),
        "observed=" + ("+".join("%r" % x for x in h.observed) or "-"),
    ])


def fmt_inputs(c):
    return ";".join([
        "enabled=%d" % c["enabled"],
        "rounds=" + ("+".join(map(str, c["rounds"])) or "-"),
        "anchor=%d" % c["anchor"], "clock=%d" % c["clock"],
        "reserve=" + ("none" if c["reserve"] is None else str(c["reserve"])),
        "staged=" + ("+".join("%02x:%d" % s for s in sorted(c["staged"])) or "-"),
        "profiles=" + ("+".join("%02x:%d" % p for p in sorted(c["profiles"].items())) or "-"),
        "dels=" + ("+".join("%02x>%s" % (v, ",".join("%02x:%d:%d:%d" % d for d in sorted(ds)) or "~")
                            for v, ds in sorted(c["dels"].items())) or "-"),
        "balances=" + ("+".join("%02x:%d:%s" % (u, a, tfmt(t)) for u, a, t in sorted(c["balances"])) or "-"),
        "now=" + tfmt(c["now"]),
    ])


def run_case(image, c, patches=None):
    h = Harness(image, patches)
    st, out, regs = build(h, c)
    if h.m.run(BODY[0], regs) != out:
        raise Halt("return value is not the output pointer")
    word = h.m.memory.read(out, 8)
    if word >= MIN:
        status = "%#x" % word
        assert not h.delegated
        rows = "-"
    else:
        assert struct.unpack("<QQQQ", h.m.memory.bytes_at(out, 32)) == OUT_MARK
        assert len(h.delegated) == 1
        d = h.delegated[0]
        assert d["state"] == st and d["chain"] == CHAIN and d["rcx"] == ARG3, d
        status = "delegated"
        rows = "+".join(d["rows"]) or "-"
    return status, rows, post(h, st)


def derive(image, patches=None):
    lines = [HEADER]
    for name, c in cases():
        try:
            status, rows, after_ = run_case(image, c, patches)
        except (Halt, AssertionError) as error:
            if not patches:
                raise
            status, rows, after_ = "halt", "-", str(error).replace("\t", " ")
        lines.append("\t".join([name, fmt_inputs(c), status, rows, after_]))
    return "\n".join(lines) + "\n"


def check_static(image):
    if image.exact_fde(BODY[0]) != BODY:
        raise SystemExit("FAIL: distribution FDE is not %#x..%#x" % BODY)
    rel = image.relative()
    for slot, target in ((0x64EA6B8, 0x43BBE90), (0x64E4EA8, 0x4524E40), (0x64E1010, 0x1547530),
                         (0x64E0168, 0x64EFC58), (0x64EAB98, 0x455CD60),
                         (0x64E6938, 0x43BC3D0)):
        if rel.get(slot) != target:
            raise SystemExit("FAIL: slot %#x is not RELATIVE to %#x" % (slot, target))
    for start in list(REAL) + [s for s in STUBS if isinstance(s, int)]:
        image.exact_fde(start)
    rows = {}
    for start, end in [BODY, image.exact_fde(0x434F290)]:
        rows.update({r.va: r for r in decode_body(image, start, end)})
    for name, va, old, _ in CONTROLS:
        at = max(s for s in rows if s <= va)
        if rows[at].data[va - at] != old:
            raise SystemExit("FAIL: control %s byte at %#x is not %#x" % (name, va, old))
    return sum(1 for va in rows if BODY[0] <= va < BODY[1])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    count = check_static(image)
    text = derive(image)
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("FAIL: vectors.tsv differs from the derived table")
    body = [line.split("\t") for line in text.splitlines()[1:]]
    seen_body = sum(1 for va in SEEN if BODY[0] <= va < BODY[1])
    funcs = sorted({s for s in REAL if any(s <= va < image.exact_fde(s)[1] for va in SEEN)})
    statuses = {}
    for row in body:
        statuses[row[2]] = statuses.get(row[2], 0) + 1
    nrows = sum(len(r[3].split("+")) for r in body if r[3] != "-")
    print("target %s" % SHA256)
    print("cases %d; statuses %s; reward rows %d" % (
        len(body), ", ".join("%s x%d" % kv for kv in sorted(statuses.items())), nrows))
    print("body instructions executed %d of %d; real callees entered %d of %d" % (
        seen_body, count, len(funcs), len(REAL)))
    for name, va, old, new in CONTROLS:
        changed = sum(1 for a, b in zip(text.splitlines(), derive(image, {va: new}).splitlines()) if a != b)
        if not changed:
            raise SystemExit("FAIL: control %s left the table unchanged" % name)
        print("control %-30s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    main()
