#!/usr/bin/env python3
"""RE-008 #3926: emulate the node #115 vote path 0x2e07a00 over exact time vectors.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured binary is never executed: tools/x86_115.py interprets the bytes of 0x2e07a00
and of the helpers listed in EXECUTED (the drift helper 0x1567ba0 with chrono's
signed_duration_since 0x162a290, the time addition 0x1570f30 with its three helpers, the
vote data builder 0x59608b0, the block clone 0x2e32e60, the ancestor walk 0x2e20b00, the
signed vote wrapper 0x2786530, the queue push 0x2e223f0, the pending ring search 0x24c5ba0,
and for the tree form of the pending map the B-tree iterator 0x238f9a0 and lookup 0x243cbb0).
Every other callee is a recording stub; memcmp (GLOB_DAT slot 0x64dfb50) is served by a byte
comparison. The state starts from the constructor values of 0x2e1b6b0: earliest vote time
(+0xb90) and clock (+0xb9c) at 1970-01-01 00:00:00 (0xf6401a, 0, 0) unless a vector overrides
them. Vectors V47..V70 add ancestors to the pending ring, so the parent time order at
0x2e07eeb..0x2e07f48 runs on real lookups; V71..V74 put the genesis bound (its own date
comparison at 0x2e07e93) on a negative date and on out-of-range second and nanosecond fields.
T01..T74 repeat V01..V74 with the pending map in its tree form (+0x2c0 = 0x8000000000000000,
one leaf), T75 and T76 repeat V68 and V65 over a two-level tree with ten filler blocks; each
must end exactly as its ring vector. V75..V79 (review fix) give every key the same 31-byte
prefix, so only byte 31 orders the keys; T77..T82 repeat them in the tree form. The default
mode re-derives facts.tsv, vote.tsv, tree.tsv and controls.tsv and fails on any difference;
--write regenerates them.
"""
from __future__ import annotations

import argparse
import calendar
import datetime
import hashlib
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

VOTE, VOTE_END = 0x2E07A00, 0x2E08745
HASH, ANCESTORS, CLONE, SIGNED_VOTE, PUSH = 0x57E8D40, 0x2E20B00, 0x2E32E60, 0x2786530, 0x2E223F0
DROP_SET, DROP_JUSTIFICATION, DROP_ERROR = 0x246FA80, 0x2DFC290, 0x2DFA490
SEARCH_RING, REQUEST = 0x24C5BA0, 0x2E20050  # ring binary search (executed), request (stub)
TREE_NEXT, SEARCH_TREE = 0x238F9A0, 0x243CBB0  # B-tree Iter::next and get (both executed)
# The batch loop 0x2e07d67..0x2e07dc1 calls 0x2e1f740(state+0xb8, hash) for each transaction
# hash of each block it walks; 0x2e1f740 searches the map at state+0x280 (ring search 0x24c87d0
# or its own B-tree search) and, on a miss, the map at state+0x2a0 (0x24c4f90 or B-tree).
BATCH_CHECK, SEARCH_FIRST, SEARCH_SECOND = 0x2E1F740, 0x24C87D0, 0x24C4F90  # all executed
TX_CHECKED = 0x2E07DB8  # first instruction after 0x2e1f740 returns in the batch loop
DRIFT_CMP = 0x2E0849C  # ucomisd .rodata 0x459518, xmm0
PARENT_CMP, GENESIS_CMP = 0x2E07EEB, 0x2E07E7D  # the two entries of the time comparison
SLOTS = {  # slot -> R_X86_64_RELATIVE target
    0x64E1278: 0x1567BA0,  # |block time - clock| as f64 seconds (executed)
    0x64E0FC0: 0x162A290,  # NaiveDateTime::signed_duration_since (executed)
    0x64E1018: 0x1570F30,  # packed date-time + f64 seconds (executed)
    0x64E0F70: 0x15ED960,  # f64 seconds -> duration (executed)
    0x64E0F78: 0x162A9A0,  # time of day + duration (executed)
    0x64E0AA0: 0x16290D0,  # date + days (executed)
    0x64E86E0: 0x59608B0,  # vote data from (address, block) (executed)
    0x64E64B0: 0x595E5C0,  # stake set for a round
    0x64E86E8: 0x4D3E310,  # membership in a stake set
    0x64E86F0: 0x595CB30,  # proposer for (round, set round)
    0x64E1390: 0x1588750,  # sign the vote hash
    0x64E0B20: 0x1560A40,  # lazy static read on the membership and timeout exits
    0x64E86D8: 0x59631F0,  # outbound queue growth
    0x64DF4A0: 0x635DE30,  # free
    0x64DF480: 0x6355830,  # alloc
    0x64DF848: 0x1681E40,  # panic in 0x162a290
    0x64DF830: 0x1680C10,  # overflow panic
}
EXECUTED = frozenset({0x1567BA0, 0x162A290, 0x1570F30, 0x15ED960, 0x162A9A0, 0x16290D0, 0x59608B0,
                      ANCESTORS, CLONE, SIGNED_VOTE, PUSH, SEARCH_RING, TREE_NEXT, SEARCH_TREE,
                      BATCH_CHECK, SEARCH_FIRST, SEARCH_SECOND})
MEMCPY_SLOT, MEMCMP_SLOT = 0x64DF508, 0x64DFB50  # imported symbols, no RELATIVE record
MEMCPY_MARK, MEMCMP_MARK = x.MARK_BASE + 0x500, x.MARK_BASE + 0x600
DRIFT_LIMIT, PACING_F64, NANOS_F64, ABS_MASK = 0x459518, 0x459038, 0x458D50, 0x450180
YEAR_DELTAS, FALLBACK_TIME = 0x46BCAA, 0x4679D0
NONE_QC = 0x8000000000000001  # justification tag of a QC block (+0x18) and empty extra QC (+0xa8)
TREE = 0x8000000000000000  # tree-form tag: QC signature collection (+0x20) and pending map (+0x2c0)
U64 = (1 << 64) - 1

STATE = x.HEAP_BASE + 0x10000
STATE_SIZE = 0x1000
RING = x.HEAP_BASE + 0x20000
QUEUE = x.HEAP_BASE + 0x30000
STAKE_SET = x.HEAP_BASE + 0x38000
NODES = x.HEAP_BASE + 0x40000  # B-tree nodes of the tree form, NODE_STRIDE apart
NODE_STRIDE = 0x1200  # an internal node is 0x1198 + 12 edges * 8 = 0x11f8 bytes
TX_HASHES = x.HEAP_BASE + 0x70000  # transaction hash arrays of the blocks, 0x800 bytes apart
# The two batch maps of 0x2e1f740 (state offset of the ring capacity or tree tag; ring element
# and B-tree node: 32-byte key, then a value of `value` bytes; 0x2e1f740 returns value+`ret`).
# Node fields from BATCH_SITES: keys +0x0, values +0x168, then parent index, key count, edges.
BATCH_MAPS = {
    "first": dict(at=0x280, base=x.HEAP_BASE + 0x50000, value=0x58, ret=0x10,
                  parent_idx=0x530, len=0x532, edges=0x538, tag="1"),
    "second": dict(at=0x2A0, base=x.HEAP_BASE + 0x60000, value=0x48, ret=0x0,
                   parent_idx=0x480, len=0x482, edges=0x488, tag="2"),
}
BATCH_NODE_STRIDE = 0x600
BATCH_SITES = [  # (va, instruction bytes, what)
    (0x2E1F761, "0f81c5000000", "neg/jno of +0x280: ring search 0x24c87d0 unless the tag is 0x8000000000000000"),
    (0x2E1F791, "440fb7ae32050000", "first map node: u16 key count at +0x532"),
    (0x2E1F799, "4c8dbe20010000", "first map node: value cursor from +0x120, +0x58 per key compared"),
    (0x2E1F7E0, "4983c758", "first map value stride 0x58: key i returns node+0x178+0x58*i = value+0x10"),
    (0x2E1F7C9, "ba20000000", "first map node: memcmp of 32 bytes against key i at node+0x20*i"),
    (0x2E1F81F, "4a8bb4f638050000", "first map node: edge at +0x538"),
    (0x2E1F88C, "0f85b1000000", "cmp of +0x2a0 with 0x8000000000000000: else ring search 0x24c4f90"),
    (0x2E1F8B7, "440fb7b682040000", "second map node: u16 key count at +0x482"),
    (0x2E1F8BF, "4c8dbe20010000", "second map node: value cursor from +0x120, +0x48 per key compared"),
    (0x2E1F901, "4983c748", "second map value stride 0x48: key i returns node+0x168+0x48*i"),
    (0x2E1F8E9, "ba20000000", "second map node: memcmp of 32 bytes"),
    (0x2E1F936, "488bb4ee88040000", "second map node: edge at +0x488"),
]
QUEUE_CAP = 4
SELF = bytes(range(0x31, 0x31 + 20))
OTHER = bytes(range(0x61, 0x61 + 20))
CANDIDATE = 0x4B  # key byte of the candidate block
ELEMENT = 0x198  # ring element: 32-byte key, then the 0x178-byte block
# B-tree node of the tree form (std LeafNode / InternalNode for 32-byte keys and 0x178-byte
# blocks, B = 6): the field offsets the executed code reads, see LAYOUT_SITES.
LAYOUT = {"keys": 0x0, "parent": 0x160, "vals": 0x168, "parent_idx": 0x1190, "len": 0x1192, "edges": 0x1198}
NODE_CAPACITY = 11
LAYOUT_SITES = [  # (va, instruction bytes, field, what the displacement or immediate gives)
    (0x243CBDC, "440fb7a692110000", "len", "movzwl 0x1192(%rsi): key count of the node searched"),
    (0x243CC09, "ba20000000", "keys", "memcmp length 0x20; the next key is node+0x20 (0x243cc05)"),
    (0x243CBE4, "4c8d76f0", "vals", "node-0x10 plus 0x178 per key compared: values from node+0x168"),
    (0x243CC21, "4981c678010000", "vals", "value stride 0x178"),
    (0x243CC58, "488bb4ee98110000", "edges", "movq 0x1198(%rsi,%rbp,8): the child left of key idx"),
    (0x238F9CB, "0fb78a92110000", "len", "key count of the front leaf"),
    (0x238FA10, "488b9298110000", "edges", "edge 0 on the descent to the first leaf"),
    (0x238FAA0, "488b8a60010000", "parent", "parent pointer on the ascent (None: unwrap panic)"),
    (0x238FAB3, "0fb78290110000", "parent_idx", "u16 index of the node in its parent"),
    (0x238FACF, "4881c2a0110000", "edges", "edge idx+1 at node+0x1198+8*(idx+1)"),
    (0x238FB71, "4869d078010000", "vals", "value stride 0x178"),
    (0x238FB78, "48c1e005", "keys", "key stride 0x20"),
    (0x238FB82, "4881c268010000", "vals", "values from node+0x168"),
    (0x2E20C6C, "410fb7ac2492110000", "len", "0x2e20b00's own B-tree search: key count"),
    (0x2E20C75, "4d8d6c24f0", "vals", "0x2e20b00's own B-tree search: node-0x10, then +0x178"),
    (0x2E20CFF, "4d8ba4dc98110000", "edges", "0x2e20b00's own B-tree search: child edge"),
]
DISPATCH_SITES = [  # (va, bytes, what): ring form unless +0x2c0 holds TREE
    (0x2E07AA6, "752b", "candidate scan: jne to the ring iterator, else 0x238f9a0 at 0x2e07cc3"),
    (0x2E07E5D, "753f", "parent lookup: jne to 0x24c5ba0 at 0x2e07ea6, else 0x243cbb0 at 0x2e07e6e"),
    (0x2E20C50, "0f85ba000000", "0x2e20b00: jne to 0x24c5ba0 at 0x2e20d1a, else its own B-tree search"),
]

EPOCH = 0xF6401A  # 1970-01-01 as year << 13 | ordinal << 4 | flags
D_2026_12_16 = 2026 << 13 | 350 << 4 | 0o12
D_2026_12_17 = 2026 << 13 | 351 << 4 | 0o12
D_2026_12_31 = 2026 << 13 | 365 << 4 | 0o12
D_2027_01_01 = 2027 << 13 | 1 << 4 | 0o13
D_MAX = 262142 << 13 | 365 << 4 | 0o16
D_2024_12_31 = 2024 << 13 | 366 << 4 | 0o06
D_2025_01_01 = 2025 << 13 | 1 << 4 | 0o11
D_2100_12_31 = 2100 << 13 | 365 << 4 | 0o13
D_2101_01_01 = 2101 << 13 | 1 << 4 | 0o14
D_2400_01_01 = 2400 << 13 | 1 << 4 | 0o04
D_YEAR_M1 = (-1 << 13) | 1 << 4 | 0o13  # -0001-01-01: negative as i32
T0 = (D_2026_12_16, 100, 0)  # 2026-12-16 00:01:40


def packed_date(year, ordinal):
    """chrono's packed date for years 1..9999: year << 13 | ordinal << 4 | flags, the flags
    being 8 in common years plus the dominical letter of January 1 (A=5, B=4, C=3, D=2, E=1,
    F=7, G=6)."""
    letter = {7: 5, 6: 4, 5: 3, 4: 2, 3: 1, 2: 7, 1: 6}[datetime.date(year, 1, 1).isoweekday()]
    return year << 13 | ordinal << 4 | (0 if calendar.isleap(year) else 8) | letter


D_2026_12_15 = packed_date(2026, 349)
D_1969_12_31 = packed_date(1969, 365)


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


# Local decodes. The shared decoder (tools/x86_115.py, digest pinned by
# RE-003-shared-x86-interpreter-115) used to stop at `shld r/m64, r64, cl` (48 0f a5, in
# 0x15ed960), which is re-decoded below as the modelled 0f ad form and turned into a left shift;
# since e8c0cda104 the shared decoder returns that shld row itself (CL count, same result), so
# this fallback no longer fires at 0x15eda7e. It also used to stop at `movmskps r32, xmm` (0f 50 /r, register form, in 0x2e20b00)
# too; since 220d93a97d the shared decoder returns the same row, so the local fallback below no
# longer fires there (LocalMachine.step and x86_115 compute the same lane sign bits). The
# shared machine also refuses to execute the 32-bit form of cvtsi2sd (f2 0f 2a /r without
# REX.W) at 0x1567bcd; LocalMachine.step converts the sign-extended low dword there.
LOCAL_SITES = {}
CVT32_SITES = {0x1567BCD}


def decode_local_forms(read, va):
    try:
        return SHARED_DECODE(read, va)
    except x.EvidenceError:
        raw = bytes(read(va, 16))
    rex = raw[0] if 0x40 <= raw[0] <= 0x4F else 0
    p = 1 if rex else 0
    if raw[p] == 0x0F and raw[p + 1] == 0x50 and raw[p + 2] >> 6 == 3 and rex in (0, 0x40, 0x41, 0x44, 0x45):
        reg = (raw[p + 2] >> 3 & 7) | (rex >> 2 & 1) << 3
        rm = (raw[p + 2] & 7) | (rex & 1) << 3
        row = x.Insn(va, p + 3, "movmskps", ("r", reg), ("x", rm), 4)
        LOCAL_SITES[va] = (raw[:row.size].hex(), row.op, row.width, repr(row.a), repr(row.b))
        return row
    if not (rex == 0x48 and raw[p] == 0x0F and raw[p + 1] == 0xA5):
        raise x.EvidenceError("undecodable form at %#x: %s" % (va, raw[:6].hex()))
    sub = raw[:p + 1] + bytes([0xAD]) + raw[p + 2:]
    row = SHARED_DECODE(lambda at, count: sub[at - va:at - va + count], va)
    require(row.op == "shrd" and row.target is None, "shld by cl")
    row.op = "shld"
    LOCAL_SITES[va] = (raw[:row.size].hex(), row.op, row.width, repr(row.a), repr(row.b))
    return row


SHARED_DECODE = x.decode


class local_forms:
    def __enter__(self):
        x.decode = decode_local_forms

    def __exit__(self, *exc):
        x.decode = SHARED_DECODE


class LocalMachine(x.Machine):
    def step(self, row):
        if row.va == DRIFT_CMP:
            self.drift_bits = self.xmm[0] & x.MASK[8]
        elif row.va == PARENT_CMP:
            self.order.append("p")
        elif row.va == GENESIS_CMP:
            self.order.append("g")
        elif row.va == TX_CHECKED:
            # t1/t2: the entry of the first or second map whose value 0x2e1f740 returned (its
            # key byte); t0: no entry, with the byte of the hash at rsp+0x80 that was sought.
            found = self.regs[x.RAX]
            if found:
                tag, key = self.batch_found.get(found, ("?", None))
            else:
                tag, key = "0", self.memory.bytes_at(self.regs[x.RSP] + 0x80, 32)
            self.order.append("t%s:%s" % (tag, key_name(key)))
        if row.op == "movmskps":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, sum((value >> (32 * lane + 31) & 1) << lane for lane in range(4)))
            return row.next
        if row.va in CVT32_SITES:
            raw = bytes(self.read_code(row.va, row.size))
            require(raw[:3] == b"\xf2\x0f\x2a" and raw[3] >> 6 == 3, "32-bit cvtsi2sd form")
            src, dst = raw[3] & 7, raw[3] >> 3 & 7
            value = self.regs[src] & 0xFFFFFFFF
            value -= (1 << 32) if value & 0x80000000 else 0
            self.set_low(dst, x.to_bits(float(value)))
            LOCAL_SITES[row.va] = (raw.hex(), "cvtsi2sd", 4, f"x{dst}", f"r{src}")
            return row.next
        return super().step(row)


class Run:
    def __init__(self, img, case, patches=None, layout=LAYOUT):
        self.img, self.case, self.events, self.layout, self.height = img, case, [], layout, None
        m = LocalMachine(img, patches)
        m.drift_bits = None
        m.order = []
        m.batch_found = {}  # value pointer 0x2e1f740 may return -> (map tag, key)
        m.real = EXECUTED
        for slot, target in SLOTS.items():
            m.memory.statics[slot] = target
        m.memory.statics[MEMCPY_SLOT] = MEMCPY_MARK
        m.memory.statics[MEMCMP_SLOT] = MEMCMP_MARK
        m.calls[HASH] = self.on_hash
        m.calls[REQUEST] = self.on_request
        m.calls[DROP_SET] = lambda cpu: self.events.append(("drop_set",))
        m.calls[DROP_JUSTIFICATION] = lambda cpu: self.events.append(("drop_justification",))
        m.calls[DROP_ERROR] = lambda cpu: self.events.append(("drop_error", cpu.memory.read(cpu.regs[x.RDI], 1)))
        m.slots[0x595E5C0] = self.on_stake
        m.slots[0x4D3E310] = self.on_member
        m.slots[0x595CB30] = self.on_proposer
        m.slots[0x1588750] = self.on_sign
        m.slots[0x1560A40] = lambda cpu: self.events.append(("lazy",))
        m.slots[0x635DE30] = lambda cpu: self.events.append(("free", cpu.regs[x.RSI]))
        m.slots[MEMCPY_MARK] = self.on_memcpy
        m.slots[MEMCMP_MARK] = self.on_memcmp
        for target in (0x59631F0, 0x6355830, 0x1681E40, 0x1680C10):
            m.slots[target] = self.on_unexpected
        m.memory.reset()
        self.m = m

    def on_unexpected(self, cpu):
        raise x.Panicked("unexpected callee")

    def on_hash(self, cpu):
        r, mem = cpu.regs, cpu.memory
        tag = mem.read(r[x.RSI], 8)
        require(tag in (0, 1), "hash input tag")
        self.events.append(("hash", tag))
        mem.put_bytes(r[x.RDI], bytes([0xB0 | tag]) * 32)

    def on_stake(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "stake schedule pointer")
        self.events.append(("stake", r[x.RDX]))
        if self.case["stake"]:
            mem.write(r[x.RDI], 1, 0x2E)
            mem.write(r[x.RDI] + 8, 8, STAKE_SET)
        else:
            mem.write(r[x.RDI], 1, 0x28)
            mem.write(r[x.RDI] + 8, 8, r[x.RDX])

    def on_member(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == STAKE_SET and mem.bytes_at(r[x.RSI], 20) == SELF, "membership arguments")
        self.events.append(("member",))
        cpu.regs[x.RAX] = int(self.case["member"])

    def on_proposer(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "proposer schedule pointer")
        self.events.append(("proposer", r[x.RDX], r[x.RCX]))
        answer = self.case["proposer"]
        if answer in ("self", "other"):
            mem.write(r[x.RDI], 1, 0x2E)
            mem.put_bytes(r[x.RDI] + 1, SELF if answer == "self" else OTHER)
        else:
            mem.write(r[x.RDI], 1, 0x13)

    def on_sign(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0xAF8 and mem.bytes_at(r[x.RDX], 32) == bytes([0xB1]) * 32, "sign arguments")
        self.events.append(("sign",))
        mem.put_bytes(r[x.RDI], bytes([0x5A]) * 0x48)

    def on_memcpy(self, cpu):
        r, mem = cpu.regs, cpu.memory
        mem.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        cpu.regs[x.RAX] = r[x.RDI]

    def on_memcmp(self, cpu):
        r, mem = cpu.regs, cpu.memory
        a, b = mem.bytes_at(r[x.RDI], r[x.RDX]), mem.bytes_at(r[x.RSI], r[x.RDX])
        cpu.regs[x.RAX] = 0 if a == b else 1 if a > b else x.MASK[8]

    def on_request(self, cpu):
        # 0x2e082a4: (out, state+0xb8, clock copy, parent hash, reason); no message returned.
        # The whole 32-byte hash is recorded.
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0xB8, "request state pointer")
        self.events.append(("request", r[x.R8] & 0xFF, mem.bytes_at(r[x.RCX], 32).hex()))
        mem.write(r[x.RDI], 1, 0)


def anc(key=0x77, qc=(8, 7, 6), time=(D_2026_12_16, 99, 0), absent=False):
    """An ancestor of the candidate: ring key byte, QC (round, f38, f40), packed time; an
    absent ancestor is linked to but not stored in the ring."""
    return dict(key=key, qc=qc, time=time, absent=absent)


def key_name(key):
    """A 32-byte key as its key byte (uniform or 31-byte prefix), else in full."""
    if key is None:
        return "?"
    if key[:31] == bytes([key[0]]) * 31:
        return "%02x" % key[31]
    return key.hex()


FILLER_QC, FILLER_TIME = (1, 0, 0), T0  # a filler's QC round 1 never makes it the candidate


def key_of(c, byte):
    """The 32-byte map key of a key byte: 32 copies of it, or, when the vector has a prefix
    (review fix), 31 copies of the prefix byte followed by it, so that only byte 31 tells
    the keys apart and orders them."""
    return bytes([byte]) * 32 if c["prefix"] is None else bytes([c["prefix"]]) * 31 + bytes([byte])


def cases():
    """cur/voted/committed/zero: state+0xae0/+0xae8/+0x380/+0x388; min/clock: packed
    (date, second, nanosecond) at +0xb90/+0xb9c; pacing: byte +0xbd4; qc: (round, f38, f40)
    of the block's QC; time: packed block time at block +0x110; chain: the ancestors the
    parent hashes link, nearest first (empty: zero parent hash); ring: (capacity, head) of the
    pending ring, None for the default; stake/member/timed_out/proposer: stub answers and the
    byte at +0x8d0; form: the pending map's ring or tree form (tree_cases); prefix: None for
    uniform keys, else the byte of the 31-byte prefix every key shares (key_of); fill: key
    bytes of filler blocks that are neither candidates nor ancestors; txs/parent_txs: key
    bytes of the transaction hashes of the candidate and of its nearest ancestor;
    first/second: (form, key bytes[, (capacity, head) of a ring]) of the batch maps at
    +0x280 and +0x2a0 (None: not written)."""
    epoch = (EPOCH, 0, 0)
    base = dict(cur=10, voted=9, committed=8, zero=8, min=epoch, clock=T0, pacing=1,
                qc=(9, 8, 7), time=T0, chain=(), ring=None, stake=True, member=True, timed_out=0,
                proposer="other", form="ring", prefix=None, fill=(), txs=(), parent_txs=(),
                first=None, second=None)
    empty = ("ring", ())
    # A wrapped batch ring (capacity 5, head 3): front slice 40,44 at physical 3,4, back slice
    # 48,4c,50 at physical 0..2.
    wrapped = ("ring", (0x40, 0x44, 0x48, 0x4C, 0x50), (5, 3))
    with_44 =(0x10, 0x20, 0x30, 0x38, 0x40, 0x44, 0x48, 0x50, 0x58, 0x60, 0x68, 0x70)
    without_44 = (0x10, 0x20, 0x30, 0x38, 0x40, 0x42, 0x48, 0x50, 0x58, 0x60, 0x68, 0x70)
    d16, d17 = D_2026_12_16, D_2026_12_17
    leap = (d16, 86_399, 1_500_000_000)  # 23:59:60.5
    m1 = (D_YEAR_M1, 0, 0)
    rows = [
        # Constructor state: both times at the epoch; the block is one second later.
        ("V01", dict(clock=epoch, time=(EPOCH, 1, 0))),
        ("V02", dict(clock=epoch, time=(EPOCH, 1, 0), pacing=0)),
        # Pacing gate: clock against the earliest vote time, field by field.
        ("V03", dict(min=(D_2026_12_16, 100, 1))),
        ("V04", dict(min=(D_2026_12_16, 101, 0))),
        ("V05", dict(min=(D_2026_12_17, 0, 0))),
        ("V06", dict(min=T0)),
        ("V07", dict(min=(D_2026_12_16, 99, 999_999_999))),
        ("V08", dict(min=(D_YEAR_M1, 86_399, 999_999_999))),
        ("V09", dict(min=(D_2026_12_16, 100, 1_500_000_000), clock=(D_2026_12_16, 100, 1_200_000_000),
                     time=(D_2026_12_16, 101, 0))),
        ("V10", dict(min=(D_2026_12_16, 0x8000_0000, 0))),
        # Round gates and the candidate search.
        ("V11", dict(voted=10)),
        ("V12", dict(voted=11)),
        ("V13", dict(committed=10, zero=10)),
        ("V14", dict(qc=(10, 9, 8))),
        # Genesis parent: the block must be later than 1970-01-01 00:00:00.
        ("V15", dict(clock=epoch, time=epoch)),
        ("V16", dict(clock=epoch, time=(EPOCH, 0, 1))),
        ("V17", dict(zero=7)),
        # Stake, membership, timeout flag.
        ("V18", dict(stake=False)),
        ("V19", dict(member=False)),
        ("V20", dict(timed_out=1)),
        # Absolute drift against .rodata 0x459518 (3.5): both directions, both boundaries.
        ("V21", dict(time=(D_2026_12_16, 103, 500_000_000))),
        ("V22", dict(time=(D_2026_12_16, 103, 500_000_001))),
        ("V23", dict(time=(D_2026_12_16, 96, 500_000_000))),
        ("V24", dict(time=(D_2026_12_16, 96, 499_999_999))),
        ("V25", dict(clock=(D_2026_12_16, 86_398, 500_000_000), time=(D_2026_12_17, 2, 0))),
        ("V26", dict(clock=(D_2026_12_16, 86_398, 500_000_000), time=(D_2026_12_17, 2, 1))),
        ("V27", dict(clock=(D_2026_12_31, 86_399, 0), time=(D_2027_01_01, 2, 500_000_000))),
        ("V28", dict(clock=(D_2026_12_31, 86_399, 0), time=(D_2027_01_01, 2, 500_000_001))),
        ("V29", dict(clock=(D_2026_12_17, 100, 0))),
        ("V30", dict(clock=(D_2026_12_16, 59, 1_500_000_000), time=(D_2026_12_16, 63, 0))),
        ("V31", dict(clock=(D_2026_12_16, 59, 1_500_000_000), time=(D_2026_12_16, 63, 1))),
        ("V32", dict(clock=(D_2026_12_16, 86_399, 1_500_000_000), time=(D_2026_12_17, 3, 0))),
        ("V33", dict(clock=(D_2026_12_16, 86_399, 1_500_000_000), time=(D_2026_12_17, 4, 1))),
        # Earliest vote time written after the vote: pacing off, day roll, leap second, MAX.
        ("V34", dict(pacing=0)),
        ("V35", dict(clock=(D_2026_12_16, 86_399, 990_000_000), time=(D_2026_12_16, 86_399, 0))),
        ("V36", dict(clock=(D_2026_12_16, 59, 1_500_000_000), time=(D_2026_12_16, 59, 0))),
        ("V37", dict(clock=(D_2026_12_16, 59, 1_960_000_000), time=(D_2026_12_16, 59, 0))),
        ("V38", dict(clock=(D_MAX, 86_399, 990_000_000), time=(D_MAX, 86_399, 0))),
        # Next leader and set rounds; proposer failure.
        ("V39", dict(qc=(9, 3, 7))),
        ("V40", dict(cur=U64, voted=5, qc=(U64 - 1, U64 - 2, 0))),
        ("V41", dict(proposer="error")),
        ("V42", dict(proposer="self")),
        # Day counts through the leap-day table 0x46bcaa and 400-year floor division: the
        # end of the leap year 2024 and of the common year 2100, 1970 to 2400, year -1.
        ("V43", dict(clock=(D_2025_01_01, 0, 0), time=(D_2024_12_31, 0, 0))),
        ("V44", dict(clock=(D_2101_01_01, 0, 0), time=(D_2100_12_31, 0, 0))),
        ("V45", dict(clock=(D_2400_01_01, 0, 0), time=(EPOCH, 0, 1))),
        ("V46", dict(min=(D_YEAR_M1, 0, 0), clock=(D_YEAR_M1, 0, 0), time=(EPOCH, 0, 1))),
        # Parent time order (0x2e07eeb..0x2e07f48) with the parent found by 0x24c5ba0. The
        # parent (round 9) is above the committed round 8 unless stated, so its own zero
        # parent hash also meets the genesis bound. Voting vectors keep the clock at the
        # block time.
        ("V47", dict(chain=(anc(),))),
        ("V48", dict(chain=(anc(time=T0),))),
        ("V49", dict(chain=(anc(time=(d16, 100, 1)),))),
        ("V50", dict(time=(d16, 100, 1), chain=(anc(time=T0),))),
        ("V51", dict(chain=(anc(time=(d16, 99, 999_999_999)),))),
        ("V52", dict(clock=(d16, 0, 0), time=(d16, 0, 0), chain=(anc(time=(D_2026_12_15, 86_399, 0)),))),
        # Leap seconds: the nanosecond field is compared as stored, at least 1e9 inside one.
        ("V53", dict(clock=(d17, 0, 0), time=(d17, 0, 0), chain=(anc(time=leap),))),
        ("V54", dict(clock=(d16, 86_399, 1_000_000_000), time=(d16, 86_399, 1_000_000_000),
                     chain=(anc(time=(d16, 86_399, 999_999_999)),))),
        ("V55", dict(clock=leap, time=leap, chain=(anc(time=leap),))),
        ("V56", dict(clock=(d16, 86_399, 999_999_999), time=(d16, 86_399, 999_999_999),
                     chain=(anc(time=(d16, 86_399, 1_000_000_000)),))),
        ("V57", dict(clock=(d16, 60, 0), time=(d16, 60, 0), chain=(anc(time=(d16, 59, 1_500_000_000)),))),
        # Before 1970: a parent at the committed round 9 is compared but not bounded (the
        # earliest vote time moves to year -1 where the clock does).
        ("V58", dict(committed=9, zero=9, clock=epoch, time=epoch,
                     chain=(anc(time=(D_1969_12_31, 86_399, 999_999_999)),))),
        ("V59", dict(committed=9, zero=9, min=m1, clock=(D_1969_12_31, 86_399, 0),
                     time=(D_1969_12_31, 86_399, 0), chain=(anc(time=m1),))),
        ("V60", dict(committed=9, zero=9, min=m1, clock=m1, time=m1, chain=(anc(time=(D_1969_12_31, 0, 0)),))),
        ("V61", dict(clock=(EPOCH, 0, 1), time=(EPOCH, 0, 1),
                     chain=(anc(time=(D_1969_12_31, 86_399, 999_999_999)),))),
        ("V62", dict(clock=(EPOCH, 0, 2), time=(EPOCH, 0, 2), chain=(anc(time=(EPOCH, 0, 1)),))),
        # Field signedness; the stake error stops the vote before the drift.
        ("V63", dict(time=(d16, 1, 0), stake=False, chain=(anc(time=(d16, 0x8000_0000, 0)),))),
        ("V64", dict(time=(d16, 100, 0x8000_0000), stake=False, chain=(anc(time=(d16, 100, 1)),))),
        # A parent hash the ring does not hold goes to the request at 0x2e082a4 (reason 4).
        ("V65", dict(chain=(anc(absent=True),))),
        # Ring layouts: wrapped (capacity 2, head 1) and the parent key below the candidate's.
        ("V66", dict(chain=(anc(),), ring=(2, 1))),
        ("V67", dict(chain=(anc(key=0x22),))),
        # Three blocks above the committed round 7: every edge is compared, then the bound.
        ("V68", dict(committed=7, zero=7, chain=(anc(), anc(key=0x22, qc=(7, 6, 5), time=(d16, 98, 0))))),
        ("V69", dict(committed=7, zero=7, chain=(anc(), anc(key=0x22, qc=(7, 6, 5), time=(d16, 99, 0))))),
        # The committed parent ends the walk; its own parent is never looked up.
        ("V70", dict(committed=9, zero=9, chain=(anc(), anc(key=0x22, absent=True)))),
        # Genesis bound (review fix): its date has its own signed setle at 0x2e07e93, so year -1
        # is before 1970 for the candidate (V71) and for an ancestor above the committed round
        # (V72). Its second and nanosecond use the parent order's 0x2e07f14 and 0x2e07f2f, so
        # 0x80000000 in either compares unsigned and passes (V73, V74; the stake error stops).
        ("V71", dict(min=m1, clock=m1, time=m1)),
        ("V72", dict(min=m1, clock=(D_YEAR_M1, 1, 0), time=(D_YEAR_M1, 1, 0), chain=(anc(time=m1),))),
        ("V73", dict(time=(EPOCH, 0x8000_0000, 0), stake=False)),
        ("V74", dict(time=(EPOCH, 0, 0x8000_0000), stake=False)),
        # Late-byte keys (review fix): every key is 31 zero bytes and its key byte, so the 32-byte
        # memcmp of each search decides on byte 31 only, and the parent hash is zero in its first
        # 31 bytes. V75..V77 are V47, V65 and V67 with such keys (TWINS). V78 is V68 with the
        # parent 0x40 between fillers in a wrapped ring (capacity 10, head 7: front slice
        # 10,22,30, back slice 38,40,48,4b,50,60), so 0x24c5ba0 compares the back slice's first
        # key, halves the back slice for the parent and the front slice for 0x22. V79 is V65 with
        # the absent parent 0x44 inside the back slice 40,48,4b,50,60 of the same layout.
        ("V75", dict(prefix=0, chain=(anc(),))),
        ("V76", dict(prefix=0, chain=(anc(absent=True),))),
        ("V77", dict(prefix=0, chain=(anc(key=0x22),))),
        ("V78", dict(prefix=0, committed=7, zero=7, ring=(10, 7), fill=(0x10, 0x30, 0x38, 0x48, 0x50, 0x60),
                     chain=(anc(key=0x40), anc(key=0x22, qc=(7, 6, 5), time=(d16, 98, 0))))),
        ("V79", dict(prefix=0, ring=(10, 7), fill=(0x10, 0x30, 0x38, 0x40, 0x48, 0x50, 0x60),
                     chain=(anc(key=0x44, absent=True),))),
        # Batch loop 0x2e07d67..0x2e07dc1 with 0x2e1f740 executed (00-prefix keys, so the
        # hashes and map keys differ in byte 31 only). A hash found in either map continues;
        # V80, V81, V84 and V85 then stop at 0x2e20b00 (+0x388 = 7). A hash in neither map ends
        # the vote at 0x2e07f73 with a request (reason 3) for the block hash (V82, V83, V86);
        # the loop stops at the first miss (V83) and also runs for an ancestor above the
        # committed round, after its child's parent lookup (V87).
        ("V80", dict(prefix=0, zero=7, txs=(0x44,), first=("ring", (0x44,)), second=empty)),
        ("V81", dict(prefix=0, zero=7, txs=(0x44,), first=("ring", (0x40, 0x48)), second=("ring", (0x44,)))),
        ("V82", dict(prefix=0, txs=(0x44,), first=("ring", (0x40, 0x48)), second=("ring", (0x40, 0x48)))),
        ("V83", dict(prefix=0, txs=(0x40, 0x44, 0x48), first=("ring", (0x40,)), second=("ring", (0x48,)))),
        ("V84", dict(prefix=0, zero=7, txs=(0x44,), first=("tree", with_44), second=empty)),
        ("V85", dict(prefix=0, zero=7, txs=(0x44,), first=("tree", without_44), second=("tree", with_44))),
        ("V86", dict(prefix=0, txs=(0x44,), first=("tree", without_44), second=("tree", without_44))),
        ("V87", dict(prefix=0, chain=(anc(),), parent_txs=(0x44,), first=empty, second=empty)),
        # V88 and V89 search the wrapped ring in the first and in the second map: 40 is found
        # in the front slice (the halving step compares 44 first), 4c in the back slice (its
        # index wraps to physical 1) and 4a, between 48 and 4c, is missing, so the vote
        # requests. With the unwrapped rings above they reach all five memcmp sites of
        # 0x24c87d0 and of 0x24c4f90 with keys that byte 31 alone tells apart.
        ("V88", dict(prefix=0, txs=(0x40, 0x4C, 0x4A), first=wrapped, second=empty)),
        ("V89", dict(prefix=0, txs=(0x40, 0x4C, 0x4A), first=empty, second=wrapped)),
    ]
    return [(ident, {**base, **over}) for ident, over in rows]


# Each late-byte vector must end as its uniform-key twin; only the hash a request names differs.
TWINS = {"V75": "V47", "V76": "V65", "V77": "V67", "V78": "V68", "V79": "V65"}


def tree_cases():
    """(id, ring vector it must equal, case): V01..V74 again with the pending map in its tree
    form (one leaf), then V68 with 10 and V65 with 11 filler blocks (keys 0x30..), 13 and 12
    blocks, over a two-level tree whose root key is a filler: the scan descends edge 0,
    climbs back to the root and descends edge 1 before it reaches the candidate 0x4b; the
    lookups of 0x77 and of 0x22 descend edges 1 and 0, and V65's absent 0x77 fails in a leaf
    below the root. T77..T81 are the late-byte vectors V75..V79 in one leaf; T82 is V78 with
    four more fillers (13 blocks), whose root key 00..48 sends the lookups of 00..40 and
    00..22 down edge 0 by byte 31 alone. T83..T92 are the batch vectors V80..V89 in one leaf."""
    ring = dict(cases())
    rows = [("T" + ident[1:], ident, {**case, "form": "tree"}) for ident, case in ring.items()
            if int(ident[1:]) <= 74]
    rows += [("T75", "V68", {**ring["V68"], "form": "tree", "fill": tuple(range(0x30, 0x3A))}),
             ("T76", "V65", {**ring["V65"], "form": "tree", "fill": tuple(range(0x30, 0x3B))})]
    rows += [("T%02d" % (n + 2), "V%02d" % n, {**ring["V%02d" % n], "form": "tree"}) for n in range(75, 80)]
    rows += [("T82", "V78", {**ring["V78"], "form": "tree", "fill": ring["V78"]["fill"] + (0x44, 0x70, 0x78, 0x80)})]
    rows += [("T%02d" % (n + 3), "V%02d" % n, {**ring["V%02d" % n], "form": "tree"}) for n in range(80, 90)]
    return rows


def put_time(mem, at, t):
    mem.write(at, 4, t[0])
    mem.write(at + 4, 4, t[1])
    mem.write(at + 8, 4, t[2])


def get_time(mem, at):
    date = mem.read(at, 4)
    return (date - (1 << 32) if date & 0x80000000 else date, mem.read(at + 4, 4), mem.read(at + 8, 4))


def fmt_time(t):
    return "%#x:%d:%d" % (t[0] & 0xFFFFFFFF, t[1], t[2])


def put_block(mem, block, qc_rounds, parent, time, txs=(), tx_at=0):
    """A 0x178-byte block with a QC justification whose signature collection is an empty
    tree; parent is the 32-byte hash in the QC (+0x48). Its transaction hashes are a Vec of
    32-byte hashes (+0x0 capacity, +0x8 pointer, +0x10 length) at tx_at, or empty."""
    w = mem.write
    w(block + 0x00, 8, len(txs))
    w(block + 0x08, 8, tx_at if txs else 1)
    w(block + 0x10, 8, len(txs))
    for i, tx in enumerate(txs):
        mem.put_bytes(tx_at + 0x20 * i, tx)
    w(block + 0x18, 8, NONE_QC)
    qc = block + 0x20
    w(qc + 0x00, 8, TREE)
    w(qc + 0x08, 8, 0)
    w(qc + 0x10, 8, 0)
    w(qc + 0x18, 8, 0)
    mem.put_bytes(qc + 0x20, bytes(range(0xC0, 0xD0)))
    w(qc + 0x30, 8, qc_rounds[0])
    w(qc + 0x38, 8, qc_rounds[1])
    w(qc + 0x40, 8, qc_rounds[2])
    mem.put_bytes(qc + 0x48, parent)
    w(block + 0xA8, 8, NONE_QC)
    put_time(mem, block + 0x110, time)
    mem.put_bytes(block + 0x11C, bytes(range(0xE0, 0xF4)))


def ring_elements(c):
    """(key, QC rounds, parent hash, time) of the candidate, every stored ancestor and the
    fillers (QC round 1, so never a candidate, and a zero parent hash)."""
    chain = c["chain"]
    link = [key_of(c, a["key"]) for a in chain] + [bytes(32)]
    txs = [tuple(key_of(c, b) for b in c[name]) for name in ("txs", "parent_txs")] + [()] * len(chain)
    rows = [(key_of(c, CANDIDATE), c["qc"], link[0], c["time"], txs[0])]
    rows += [(link[i], a["qc"], link[i + 1], a["time"], txs[i + 1]) for i, a in enumerate(chain)
             if not a["absent"]]
    rows += [(key_of(c, f), FILLER_QC, bytes(32), FILLER_TIME, ()) for f in c["fill"]]
    keys = [row[0] for row in rows]
    require(len(set(keys)) == len(keys), "distinct keys")
    return sorted(rows, key=lambda row: row[0])


def build_tree(mem, elements, layout, tx_at):
    """Write the tree form's nodes: one leaf for up to 11 blocks, otherwise a root holding the
    middle block over two leaves of at least five (std's B = 6 bounds). Children record their
    parent and index; the root's parent is None and its parent index is left unwritten (std
    leaves it uninitialized). Returns (root, height)."""
    def fill(at, rows, parent, idx):
        mem.write(at + layout["parent"], 8, parent)
        if parent:
            mem.write(at + layout["parent_idx"], 2, idx)
        mem.write(at + layout["len"], 2, len(rows))
        for i, (key, qc_rounds, parent_hash, time, txs) in enumerate(rows):
            mem.put_bytes(at + layout["keys"] + 0x20 * i, key)
            put_block(mem, at + layout["vals"] + 0x178 * i, qc_rounds, parent_hash, time, txs, tx_at[key])

    root = NODES
    if len(elements) <= NODE_CAPACITY:
        fill(root, elements, 0, 0)
        return root, 0
    mid = len(elements) // 2
    halves = (elements[:mid], elements[mid + 1:])
    require(all(5 <= len(h) <= NODE_CAPACITY for h in halves), "two-level tree bounds")
    fill(root, elements[mid:mid + 1], 0, 0)
    for i, rows in enumerate(halves):
        leaf = NODES + (i + 1) * NODE_STRIDE
        fill(leaf, rows, root, i)
        mem.write(root + layout["edges"] + 8 * i, 8, leaf)
    return root, 1


def setup(run):
    c, mem = run.case, run.m.memory
    w = mem.write
    w(STATE + 0xAE0, 8, c["cur"])
    w(STATE + 0xAE8, 8, c["voted"])
    w(STATE + 0x380, 8, c["committed"])
    w(STATE + 0x388, 8, c["zero"])
    put_time(mem, STATE + 0xB90, c["min"])
    put_time(mem, STATE + 0xB9C, c["clock"])
    w(STATE + 0xBD4, 1, c["pacing"])
    w(STATE + 0x8D0, 1, c["timed_out"])
    mem.put_bytes(STATE + 0xBC0, SELF)
    # Outbound queue at +0x3c0: capacity, buffer, length.
    w(STATE + 0x3C0, 8, QUEUE_CAP)
    w(STATE + 0x3C8, 8, QUEUE)
    w(STATE + 0x3D0, 8, 0)
    for which in ("first", "second"):
        if c[which] is not None:
            run.m.batch_found.update(put_batch_map(mem, c, which))
    elements = ring_elements(c)
    tx_at = {row[0]: TX_HASHES + 0x800 * i for i, row in enumerate(elements)}
    if c["form"] == "tree":
        # Pending blocks at +0x2c0 in the tree form: the tag, then root, height and length.
        root, height = build_tree(mem, elements, run.layout, tx_at)
        w(STATE + 0x2C0, 8, TREE)
        w(STATE + 0x2C8, 8, root)
        w(STATE + 0x2D0, 8, height)
        w(STATE + 0x2D8, 8, len(elements))
        run.height = height
        return
    # Pending blocks at +0x2c0 in the ring form: capacity, buffer, head, length. Elements are
    # sorted by key in logical order; logical i sits at physical (head + i) mod capacity.
    cap, head = c["ring"] or (max(2, len(elements)), 0)
    w(STATE + 0x2C0, 8, cap)
    w(STATE + 0x2C8, 8, RING)
    w(STATE + 0x2D0, 8, head)
    w(STATE + 0x2D8, 8, len(elements))
    for i, (key, qc_rounds, parent, time, txs) in enumerate(elements):
        at = RING + (head + i) % cap * ELEMENT
        mem.put_bytes(at, key)
        put_block(mem, at + 0x20, qc_rounds, parent, time, txs, tx_at[key])


def put_batch_map(mem, c, which):
    """Write one batch map of 0x2e1f740 from (form, key bytes[, ring layout]), keys sorted,
    values zero: a ring of the given (capacity, head), by default max(2, n) and 0, with
    logical i at physical (head + i) mod capacity, or a B-tree (one leaf up to 11 keys, else
    a root holding the middle key over two leaves). Returns {pointer 0x2e1f740 returns for
    an entry: (map tag, key)}."""
    spec, (form, key_bytes, *layout) = BATCH_MAPS[which], c[which]
    keys = sorted(key_of(c, b) for b in key_bytes)
    head, w, found = STATE + spec["at"], mem.write, {}

    def entry(at, key, value):
        mem.put_bytes(at, key)
        mem.put_bytes(value, bytes(spec["value"]))
        found[value + spec["ret"]] = (spec["tag"], key)

    if form == "ring":
        cap, start = layout[0] if layout else (max(2, len(keys)), 0)
        require(len(keys) <= cap and start < cap, "batch ring layout")
        w(head, 8, cap)
        w(head + 0x8, 8, spec["base"])
        w(head + 0x10, 8, start)
        w(head + 0x18, 8, len(keys))
        for i, key in enumerate(keys):
            at = spec["base"] + (start + i) % cap * (0x20 + spec["value"])
            entry(at, key, at + 0x20)
        return found
    require(not layout, "a B-tree has no ring layout")

    def node(at, rows, parent, idx):
        w(at + 0x160, 8, parent)
        if parent:
            w(at + spec["parent_idx"], 2, idx)
        w(at + spec["len"], 2, len(rows))
        for i, key in enumerate(rows):
            entry(at + 0x20 * i, key, at + 0x168 + spec["value"] * i)

    root, height = spec["base"], 0
    if len(keys) <= NODE_CAPACITY:
        node(root, keys, 0, 0)
    else:
        mid, height = len(keys) // 2, 1
        node(root, keys[mid:mid + 1], 0, 0)
        for i, rows in enumerate((keys[:mid], keys[mid + 1:])):
            require(5 <= len(rows) <= NODE_CAPACITY, "batch tree bounds")
            leaf = spec["base"] + (i + 1) * BATCH_NODE_STRIDE
            node(leaf, rows, root, i)
            w(root + spec["edges"] + 8 * i, 8, leaf)
    w(head, 8, TREE)
    w(head + 0x8, 8, root)
    w(head + 0x10, 8, height)
    w(head + 0x18, 8, len(keys))
    return found


def run_case(img, ident, case, patches=None, layout=LAYOUT):
    run = Run(img, case, patches, layout)
    setup(run)
    mem = run.m.memory
    before = mem.bytes_at(STATE, STATE_SIZE)
    run.m.run(VOTE, {x.RDI: STATE})
    after = mem.bytes_at(STATE, STATE_SIZE)
    tracked = {"voted": (0xAE8, 8), "min": (0xB90, 12), "queue_len": (0x3D0, 8)}
    covered = set()
    out = {}
    for name, (off, size) in tracked.items():
        covered.update(range(off, off + size))
        out[name] = after[off:off + size] != before[off:off + size]
    stray = [i for i in range(STATE_SIZE) if before[i] != after[i] and i not in covered]
    require(not stray, f"{ident}: untracked state writes at {[hex(i) for i in stray[:4]]}")
    out["voted"] = str(mem.read(STATE + 0xAE8, 8)) if out["voted"] else "="
    out["min"] = fmt_time(get_time(mem, STATE + 0xB90)) if out["min"] else "="
    qlen = mem.read(STATE + 0x3D0, 8)
    if qlen:
        require(qlen == 1, f"{ident}: queue length {qlen}")
        msg = QUEUE
        require(mem.read(msg, 8) == NONE_QC, f"{ident}: message tag")
        vote = msg + 8
        voter = mem.bytes_at(vote + 0x48, 20)
        recipient = mem.bytes_at(msg + 0xB0, 20)
        out["message"] = "vote:%d:%d:%d:%s:%s:%s" % (
            mem.read(vote + 0x30, 8), mem.read(vote + 0x38, 8), mem.read(vote + 0x40, 8),
            mem.bytes_at(vote, 32)[:1].hex(), "self" if voter == SELF else voter.hex(),
            "self" if recipient == SELF else "other" if recipient == OTHER else recipient.hex())
    else:
        out["message"] = "-"
    out["drift"] = "-" if run.m.drift_bits is None else repr(x.to_float(run.m.drift_bits))
    out["order"] = ",".join(run.m.order) or "-"
    out["exit"] = classify(run.m.seen)
    out["events"] = run.events
    out["height"] = run.height
    out["via"] = ",".join("%#x" % va for va in MAP_CODE if va in run.m.seen) or "-"
    return out


# Map code a vector reaches: the B-tree iterator and lookup, 0x2e20b00's own B-tree search
# (its key count load), and the ring search.
MAP_CODE = (TREE_NEXT, SEARCH_TREE, 0x2E20C6C, SEARCH_RING)


EXITS = [  # (label, first address that the path must reach, first address it must not reach)
    ("pacing", VOTE, 0x2E07A51),
    ("voted", 0x2E07A67, 0x2E07A7B),
    ("committed", 0x2E07A7B, 0x2E07A88),
    ("no_block", 0x2E07A88, 0x2E07D0A),
    ("batch_missing", 0x2E07F95, 0x2E07F5D),
    ("parent_missing", 0x2E082A4, 0x2E07F5D),
    ("time_order", 0x2E07D0A, 0x2E07F5D),
    ("ancestors", 0x2E0808B, 0x2E0809A),
    ("stake", 0x2E0840D, 0x2E08421),
    ("member", 0x2E0844F, 0x2E0845D),
    ("timed_out", 0x2E0845D, 0x2E0846A),
    ("drift", DRIFT_CMP, 0x2E084AA),
    ("proposer", 0x2E08507, 0x2E0851B),
    ("vote", 0x2E0851B, 0x2E08058 + 0x10000000),
]


def classify(seen):
    for label, reached, missed in EXITS:
        if reached in seen and missed not in seen:
            return label
    raise Mismatch("unclassified exit")


def describe(out):
    effects = []
    for ev in out["events"]:
        effects.append(":".join(str(v) for v in ev))
    return {"exit": out["exit"], "order": out["order"], "voted_out": out["voted"], "min_out": out["min"],
            "drift": out["drift"], "message": out["message"], "effects": ";".join(effects) or "-"}


COLUMNS = ("id", "cur", "voted", "committed", "zero", "min", "clock", "pacing", "qc", "time", "chain", "ring",
           "prefix", "fill", "txs", "parent_txs", "first", "second", "stake", "member", "timed_out", "proposer",
           "exit", "order", "voted_out", "min_out", "drift", "message", "effects")


def fmt_chain(chain):
    return ",".join("%02x/absent" % a["key"] if a["absent"] else
                    "%02x/%d:%d:%d/%s" % (a["key"], *a["qc"], fmt_time(a["time"])) for a in chain) or "-"


def fmt_ring(c):
    cap, head = c["ring"] or (max(2, len(ring_elements(c))), 0)
    return "%d/%d" % (cap, head)


def fmt_prefix(c):
    return "-" if c["prefix"] is None else "%02x" % c["prefix"]


def fmt_fill(c):
    """Filler blocks as ancestors are written: key byte, QC rounds and time (parent hash zero)."""
    return ",".join("%02x/%d:%d:%d/%s" % (f, *FILLER_QC, fmt_time(FILLER_TIME)) for f in c["fill"]) or "-"


def fmt_bytes(key_bytes):
    return ",".join("%02x" % b for b in key_bytes) or "-"


def fmt_map(spec):
    """A batch map as form:key bytes (ring@capacity/head:key bytes for a ring with its own
    layout), "-" when it is not written."""
    if spec is None:
        return "-"
    form = spec[0] if len(spec) == 2 else "%s@%d/%d" % (spec[0], *spec[2])
    return "%s:%s" % (form, fmt_bytes(spec[1]))


OUTCOME = COLUMNS[COLUMNS.index("exit"):]  # what a tree vector must share with its ring vector


def outcome(img, ident, c, patches=None, layout=LAYOUT):
    """The outcome columns of one run, plus the map code reached; a halt fills the columns."""
    try:
        out = run_case(img, ident, c, patches, layout)
        fields = describe(out)
        return tuple(fields[k] for k in OUTCOME), out["via"], out["height"]
    except (x.Halt, x.Panicked, x.EvidenceError, Mismatch) as exc:
        return (("halt",) + ("-",) * (len(OUTCOME) - 2)
                + (type(exc).__name__ + ":" + str(exc)[:60].replace(" ", "_"),)), "-", None


def vote_table(img, patches=None, via=None):
    rows = []
    for ident, c in cases():
        head = (ident, str(c["cur"]), str(c["voted"]), str(c["committed"]), str(c["zero"]), fmt_time(c["min"]),
                fmt_time(c["clock"]), str(c["pacing"]), "%d:%d:%d" % c["qc"], fmt_time(c["time"]),
                fmt_chain(c["chain"]), fmt_ring(c), fmt_prefix(c), fmt_fill(c), fmt_bytes(c["txs"]),
                fmt_bytes(c["parent_txs"]), fmt_map(c["first"]), fmt_map(c["second"]),
                "ok" if c["stake"] else "err", str(int(c["member"])), str(c["timed_out"]), c["proposer"])
        fields, reached, _ = outcome(img, ident, c, patches)
        rows.append(head + fields)
        if via is not None:
            via[ident] = reached
    return rows


TREE_COLUMNS = ("id", "ring_vector", "prefix", "fill", "blocks", "height", "via") + OUTCOME


def tree_table(img, patches=None, layout=LAYOUT):
    rows = []
    for ident, mirror, c in tree_cases():
        fields, reached, height = outcome(img, ident, c, patches, layout)
        rows.append((ident, mirror, fmt_prefix(c), fmt_fill(c), str(len(ring_elements(c))),
                     "-" if height is None else str(height), reached) + fields)
    return rows


def check_tree(table, tree, via):
    """Every tree vector ends as its ring vector; each form reaches only its own map code."""
    ring = {row[0]: row[COLUMNS.index("exit"):] for row in table}
    first, at_via = TREE_COLUMNS.index("exit"), TREE_COLUMNS.index("via")
    for row in tree:
        ident, mirror, reached = row[0], row[1], row[at_via]
        require(row[first:] == ring[mirror], f"{ident}: differs from {mirror}")
        require("%#x" % SEARCH_RING not in reached, f"{ident}: ring search in the tree form")
        require("%#x" % TREE_NEXT in reached or row[first] in ("pacing", "voted", "committed"),
                f"{ident}: B-tree iterator not reached")
    for ident, reached in via.items():
        require(all("%#x" % va not in reached for va in MAP_CODE[:3]), f"{ident}: tree code in the ring form")


def check_twins(table):
    """Each late-byte vector ends as its uniform-key twin once request hashes are masked."""
    first = COLUMNS.index("exit")
    masked = {row[0]: tuple(re.sub(r"(request:\d+):[0-9a-f]{64}", r"\1:*", cell) for cell in row[first:])
              for row in table}
    for ident, twin in TWINS.items():
        require(masked[ident] == masked[twin], f"{ident}: differs from its twin {twin}")


CONTROLS = [
    ("C01", 0x2E07A20, "0f9c", "0f92", "setl->setb: unsigned date comparison in the pacing gate"),
    ("C02", 0x2E07A31, "0f92", "0f9c", "setb->setl: signed second comparison in the pacing gate"),
    ("C03", 0x2E07A42, "73", "77", "jae->ja: an equal clock no longer passes the pacing gate"),
    ("C04", 0x2E07A75, "0f86", "0f82", "jbe->jb: a current round equal to the last voted round passes"),
    ("C05", 0x2E07F2F, "77", "73", "ja->jae: an equal time passes the genesis bound and the parent order"),
    ("C06", 0x2E084A4, "0f87", "0f83", "ja->jae: a drift of exactly 3.5 s is rejected"),
    ("C07", 0x2E0854D, "0f85", "0f84", "pacing byte sense inverted for the earliest vote time"),
    ("C08", 0x2E08463, "00", "01", "timeout byte compared with 1"),
    ("C09", 0x2E084E8, "02", "01", "next leader round is the QC round plus 1"),
    ("C10", 0x1567BFC, "7c", "7d", "jl->jge: every finite drift becomes 0.0"),
    ("C11", 0x162A37B, "01", "00", "no forward leap-second adjustment in 0x162a290"),
    ("C12", 0x162A2E3, "c3", "c4", "leap-day table at 0x46bcaa read one entry later"),
    ("C13", 0x2E07F08, "400f9ec6", "400f96c6", "setle->setbe: unsigned date order against the parent"),
    ("C14", 0x2E07F14, "400f96c6", "400f9ec6", "setbe->setle: signed second order in the time comparison"),
    ("C15", 0x2E07F2F, "77", "7f", "ja->jg: signed nanosecond order in the time comparison"),
    ("C16", 0x2E07EAD, "0f85", "0f84", "the ring search result read inverted: found parents missing"),
    ("C17", 0x24C5C8F, "4d0f4fec", "4d0f4cec", "cmovg->cmovl: the ring binary search halves the wrong way"),
    ("C18", 0x2E07E93, "400f9ec6", "400f96c6", "setle->setbe: unsigned date in the genesis bound"),
    ("C19", 0x2E07E5D, "753f", "743f", "jne->je: the parent lookup dispatch reads each form as the other"),
    ("C20", 0x2E07AA6, "752b", "742b", "jne->je: the candidate scan dispatch reads each form as the other"),
    ("C21", 0x243CC32, "3c01", "3cff", "cmp $1->$-1: 0x243cbb0 descends on Greater and walks on Less"),
    # Review fix: each memcmp length 0x20 cut to 0x1f, so keys equal in their first 31 bytes
    # compare equal; the late-byte vectors must notice every site.
    ("C22", 0x24C5BD9, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c5ba0, back slice's first key"),
    ("C23", 0x24C5C76, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c5ba0, front slice halving"),
    ("C24", 0x24C5CA6, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c5ba0, front slice last probe"),
    ("C25", 0x24C5D16, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c5ba0, back slice halving"),
    ("C26", 0x24C5D44, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c5ba0, back slice last probe"),
    ("C27", 0x243CC09, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x243cbb0 node key"),
    ("C28", 0x2E20C99, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x2e20b00's own B-tree search"),
    ("C29", 0x2E07E26, "f30f6f4858", "f30f6f4848", "parent hash zero test reads bytes 0..15 twice"),
    # Batch loop and 0x2e1f740.
    ("C30", 0x2E1F761, "0f81", "0f80", "jno->jo: the first batch map's form read as the other"),
    ("C31", 0x2E1F88C, "0f85", "0f84", "jne->je: the second batch map's form read as the other"),
    ("C32", 0x2E1F7C9, "ba20000000", "ba1f000000", "memcmp of 31 bytes: first batch map B-tree"),
    ("C33", 0x2E1F8E9, "ba20000000", "ba1f000000", "memcmp of 31 bytes: second batch map B-tree"),
    ("C34", 0x24C88D0, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c87d0 front slice last probe"),
    ("C35", 0x24C5090, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c4f90 front slice last probe"),
    ("C36", 0x2E1F7E0, "4983c758", "4983c750", "first map value stride 0x50: another value returned"),
    ("C37", 0x2E1F901, "4983c748", "4983c740", "second map value stride 0x40: another value returned"),
    ("C38", 0x2E07DBF, "75bf", "74bf", "jne->je: a found batch requests, a missing one continues"),
    ("C39", 0x2E07F8F, "41b803000000", "41b804000000", "the missing batch request gets reason 4"),
    # The other four memcmp sites of each batch ring search (V88, V89: wrapped rings) and the
    # physical index wrap of each ring result in 0x2e1f740.
    ("C40", 0x24C8809, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c87d0 back slice's first key"),
    ("C41", 0x24C88A3, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c87d0 front slice halving"),
    ("C42", 0x24C8933, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c87d0 back slice halving"),
    ("C43", 0x24C895E, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c87d0 back slice last probe"),
    ("C44", 0x24C4FC9, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c4f90 back slice's first key"),
    ("C45", 0x24C5063, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c4f90 front slice halving"),
    ("C46", 0x24C50F3, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c4f90 back slice halving"),
    ("C47", 0x24C511E, "ba20000000", "ba1f000000", "memcmp of 31 bytes: 0x24c4f90 back slice last probe"),
    ("C48", 0x2E1F857, "490f43c6", "490f42c6", "cmovae->cmovb: the first ring's index wraps the wrong way"),
    ("C49", 0x2E1F973, "490f43c6", "490f42c6", "cmovae->cmovb: the second ring's index wraps the wrong way"),
]
# Model controls: each inferred node field moved by 8 bytes (16 for the edges) must change a
# tree vector, so every offset of LAYOUT is load-bearing in tree.tsv.
LAYOUT_CONTROLS = [
    ("L01", "keys", 0x8, "keys written 8 bytes later"),
    ("L02", "vals", 0x8, "values written at +0x170"),
    ("L03", "len", -0x2, "key count written at +0x1190"),
    ("L04", "parent", -0x8, "parent pointer written at +0x158"),
    ("L05", "parent_idx", 0x4, "parent index written at +0x1194"),
    ("L06", "edges", 0x10, "edges written from +0x11a8"),
]


def control_table(img, base, tree):
    rows = []
    for ident, va, old, new, label in CONTROLS:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(old) // 2]).hex()
        require(got == old, f"{ident}: original bytes at {va:#x} are {got}")
        patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
        changed = [a[0] for a, b in zip(base, vote_table(img, patches)) if a != b]
        changed += [a[0] for a, b in zip(tree, tree_table(img, patches)) if a != b]
        require(changed, f"{ident}: mutation not detected")
        rows.append((ident, f"{va:#x}", old, new, label, str(len(changed)), ",".join(changed)))
    for ident, field, delta, label in LAYOUT_CONTROLS:
        layout = {**LAYOUT, field: LAYOUT[field] + delta}
        changed = [a[0] for a, b in zip(tree, tree_table(img, layout=layout)) if a != b]
        require(changed, f"{ident}: layout change not detected")
        rows.append((ident, "model", "%s+%#x" % (field, LAYOUT[field]), "%s+%#x" % (field, layout[field]), label,
                     str(len(changed)), ",".join(changed)))
    return rows


def dynamic_names(blob):
    """GLOB_DAT relocation offset -> dynamic symbol name, from the section headers."""
    shoff, = struct.unpack_from("<Q", blob, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    headers = [struct.unpack_from("<IIQQQQIIQQ", blob, shoff + i * shentsize) for i in range(shnum)]
    names = headers[shstrndx][4]

    def name_at(table, at):
        end = blob.find(b"\0", table + at)
        return bytes(blob[table + at:end]).decode()

    sections = {name_at(names, h[0]): h for h in headers}
    rela, dynsym, dynstr = sections[".rela.dyn"], sections[".dynsym"], sections[".dynstr"]
    out = {}
    for off in range(rela[4], rela[4] + rela[5], 24):
        r_offset, r_info, _ = struct.unpack_from("<QQq", blob, off)
        if r_info & 0xFFFFFFFF == 6:  # R_X86_64_GLOB_DAT
            st_name, = struct.unpack_from("<I", blob, dynsym[4] + (r_info >> 32) * 24)
            out[r_offset] = name_at(dynstr[4], st_name)
    return out


def static_facts(img):
    rows = []
    for start in (VOTE, *sorted(EXECUTED)):
        s, e = img.exact_fde(start)
        body = img.blob[img.offset(s):img.offset(e)]
        rows.append(("fde", f"{s:#x}", f"{e:#x}", str(e - s), hashlib.sha256(body).hexdigest()))
    require(img.fde(VOTE)[1] == VOTE_END, "vote extent")
    require((packed_date(1970, 1), packed_date(2026, 350), packed_date(2027, 1), packed_date(2024, 366),
             packed_date(2100, 365), packed_date(2400, 1)) ==
            (EPOCH, D_2026_12_16, D_2027_01_01, D_2024_12_31, D_2100_12_31, D_2400_01_01), "packed dates")
    rel = img.relative()
    for slot, target in sorted(SLOTS.items()):
        require(rel.get(slot) == target, f"slot {slot:#x}")
        rows.append(("slot", f"{slot:#x}", f"{target:#x}", "R_X86_64_RELATIVE", "-"))
    require(MEMCPY_SLOT not in rel and MEMCMP_SLOT not in rel, "memcpy and memcmp slots are imports")
    names = dynamic_names(img.blob)
    for slot, name in ((MEMCMP_SLOT, "memcmp"), (MEMCPY_SLOT, "memcpy")):
        require(names.get(slot) == name, f"import name at {slot:#x}")
        rows.append(("import", f"{slot:#x}", "R_X86_64_GLOB_DAT", name, "-"))
    for va in (DRIFT_LIMIT, PACING_F64, NANOS_F64):
        raw = img.blob[img.offset(va):img.offset(va) + 8]
        rows.append(("f64", f"{va:#x}", repr(struct.unpack("<d", raw)[0]), raw.hex(), "-"))
    rows.append(("mask", f"{ABS_MASK:#x}", img.blob[img.offset(ABS_MASK):img.offset(ABS_MASK) + 16].hex(), "-", "-"))
    table = img.blob[img.offset(YEAR_DELTAS):img.offset(YEAR_DELTAS) + 401]
    formula = bytes((y + 3) // 4 - (y + 99) // 100 + (y + 399) // 400 for y in range(401))
    require(table == formula, "year delta table")
    rows.append(("year_deltas", f"{YEAR_DELTAS:#x}", "401", hashlib.sha256(table).hexdigest(),
                 "(y+3)/4-(y+99)/100+(y+399)/400"))
    rows.append(("fallback", f"{FALLBACK_TIME:#x}",
                 img.blob[img.offset(FALLBACK_TIME):img.offset(FALLBACK_TIME) + 12].hex(), "-", "-"))
    for va, raw, field, what in LAYOUT_SITES:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(raw) // 2]).hex()
        require(got == raw, f"layout site {va:#x}: {got}")
        rows.append(("node_" + field, f"{va:#x}", raw, "%#x" % LAYOUT[field], what))
    for va, raw, what in DISPATCH_SITES:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(raw) // 2]).hex()
        require(got == raw, f"dispatch site {va:#x}: {got}")
        rows.append(("dispatch", f"{va:#x}", raw, "%#x" % TREE, what))
    for va, raw, what in BATCH_SITES:
        got = bytes(img.blob[img.offset(va):img.offset(va) + len(raw) // 2]).hex()
        require(got == raw, f"batch site {va:#x}: {got}")
        rows.append(("batch_map", f"{va:#x}", raw, "-", what))
    return rows


FILES = {
    "facts.tsv": ("kind", "a", "b", "c", "d"),
    "vote.tsv": COLUMNS,
    "tree.tsv": TREE_COLUMNS,
    "controls.tsv": ("id", "va", "original", "patched", "mutation", "changed_vectors", "vector_ids"),
}


def render(header, rows):
    return "\n".join("\t".join(r) for r in [header, *rows]) + "\n"


def derive(img, with_controls=True):
    LOCAL_SITES.clear()
    with local_forms():
        via = {}
        table = vote_table(img, via=via)
        for row in table:
            require(row[COLUMNS.index("exit")] != "halt", f"{row[0]} halted: {row[-1]}")
        tree = tree_table(img)
        check_tree(table, tree, via)
        check_twins(table)
        local = [("local_decode", f"{va:#x}", raw, f"{op}/{width}", f"{a} {b}")
                 for va, (raw, op, width, a, b) in sorted(LOCAL_SITES.items())]
        controls = control_table(img, table, tree) if with_controls else []
    return {"facts.tsv": render(FILES["facts.tsv"], static_facts(img) + local),
            "vote.tsv": render(FILES["vote.tsv"], table),
            "tree.tsv": render(FILES["tree.tsv"], tree),
            "controls.tsv": render(FILES["controls.tsv"], controls)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--print", action="store_true", help="print the vote table only")
    args = ap.parse_args()
    img = x.load_image()
    if args.print:
        with local_forms():
            for row in vote_table(img):
                print("\t".join(row))
        return 0
    texts = derive(img)
    status = 0
    for name, text in texts.items():
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(f"MISMATCH {name}")
            status = 1
    print(f"vote vectors {len(texts['vote.tsv'].splitlines()) - 1}; tree-form vectors "
          f"{len(texts['tree.tsv'].splitlines()) - 1} equal to their ring vectors; controls "
          f"{len(texts['controls.tsv'].splitlines()) - 1} detected")
    print("OK" if status == 0 else "FAILED")
    return status


if __name__ == "__main__":
    sys.exit(main())
