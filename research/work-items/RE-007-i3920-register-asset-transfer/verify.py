#!/usr/bin/env python3
"""Run the node #115 RegisterAsset transfer 0x2a80930 offline on crafted spot ledgers.

0x2a80930 (FDE to 0x2a80bb5) has one direct caller, the RegisterAsset handler
0x2c46270 at 0x2c47148, which round 9 (RE-007-i3920-register-asset-charge)
replaced by a stand-in. Arguments: RDI out (u16 status), RSI exchange, RDX the
payer (20 bytes), RCX the fee helper's {price, token, reserve byte +0x10},
R8 a 32-byte block passed through, R9 the context pointer (exchange +0x3a40 in
the handler, or 0), stack +8 the event constructor (0x2bdd230 in the handler).

Every instruction runs from the pinned binary's bytes: the transfer, the hold
reservation 0x3bf4b00 (GOT 0x64e5af8) with the SipHash-1-3 user hash 0x4717440,
the table probe 0x3ee69c0, the token entry 0x3ccabb0 and its or_default
0x3f16820; the balance update 0x3bfa910 with the user entry or_default
0x4717fb0 (and the IndexMap insert it reaches); the token_fees_collected entry
0x2dbaf90 and or_insert 0x24247b0; the token name 0x421b2e0 (GOT 0x64e5050)
with the alias lookup 0x3c087b0 (GOT 0x64e5a60); the event constructor
0x2bdd230; the event sink 0x3fbb2a0 (GOT 0x64e6ad0). Python stand-ins: the
jemalloc entry points, libc memcpy/memmove/memset/bcmp, the panic entry points
(a call stops the run as a panic), and the alert 0x4524e40 (GOT 0x64e4ea8),
whose arguments are recorded and which returns. The binary is never executed.

Fixtures: exchange block with the spot ledger at +0x80: meta at +0x90 (tokens
Vec {cap, ptr, len} at +0xa8, rows of 0x158 bytes: name String +0x30, sz
decimals +0x48, wei decimals +0x49; the alias IndexMap at meta +0x48 is empty),
the user IndexMap at +0x3f0 {cap, ptr, len, ctrl, mask, growth, items, k0, k1}
with 0x70-byte entries (value: token map +0x00, Vec +0x20; hash +0x50, key
+0x58), token_fees_collected at +0x5b0, a 12-byte stamp at +0x60. A token map
is a VecDeque {cap, ptr, head, len} of 32-byte (token, total, hold, entry_ntl)
elements or a BTreeMap {1 << 63, root, height, len}; token_fees_collected is a
VecDeque of 16-byte (token, amount) elements or a BTreeMap with 8-byte values.

    python3 -B research/work-items/RE-007-i3920-register-asset-transfer/verify.py --check --self-test
"""
from __future__ import annotations

import argparse
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / "research/work-items" / rel / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


L = _load("creation_limits_115", "RE-007-i3920-dex-creation-limits")
IMG = L.IMG
ORACLE = HERE / "oracle.tsv"
MAX = 2 ** 64 - 1
M64 = MAX

FDES = {
    "transfer": (0x2A80930, 0x2A80BB5),
    "hold": (0x3BF4B00, 0x3BF4C25),
    "delta": (0x3BFA910, 0x3BFAC09),
    "hash": (0x4717440, 0x47175AB),
    "find": (0x3EE69C0, 0x3EE6AEC),
    "user_or_default": (0x4717FB0, 0x4718056),
    "token_entry": (0x3CCABB0, 0x3CCAF89),
    "token_or_default": (0x3F16820, 0x3F1691C),
    "fees_entry": (0x2DBAF90, 0x2DBB373),
    "fees_or_insert": (0x24247B0, 0x242487E),
    "name": (0x421B2E0, 0x421B42B),
    "alias": (0x3C087B0, 0x3C08902),
    "event": (0x2BDD230, 0x2BDD250),
    "sink": (0x3FBB2A0, 0x3FBB420),
}
ALERT = 0x4524E40
GOT = {0x64E5AF8: 0x3BF4B00, 0x64E5050: 0x421B2E0, 0x64E6AD0: 0x3FBB2A0, 0x64E4EA8: ALERT,
       0x64E5A60: 0x3C087B0}
PANICS = {0x64DF620: "index", 0x64DF830: "panic", 0x64DF770: "slice", 0x64DF490: "alloc", 0x64DF498: "alloc"}
SITES = {  # (va, bytes, meaning)
    0x2A80983: ("ff 15 6f 51 a6 03", "transfer: hold reservation through GOT 0x64e5af8"),
    0x2A80989: ("66 b9 8f 01", "transfer: 0x18f when the reservation fails"),
    0x2A8099A: ("40 84 ed", "transfer: context written only when the reserve byte is 0"),
    0x2A8099F: ("48 c7 03 01 00 00 00", "transfer: context word +0 = 1"),
    0x2A809AB: ("48 89 43 08", "transfer: context +0x08 = price"),
    0x2A809CF: ("b9 01 00 00 00", "transfer: 0x3bfa910 debit flag 1"),
    0x2A809DC: ("45 31 c9", "transfer: 0x3bfa910 without entry_ntl pricing (r9 = 0)"),
    0x2A809E4: ("49 8d b7 b0 05 00 00", "transfer: token_fees_collected = exchange +0x5b0"),
    0x2A80A09: ("48 01 e9", "transfer: fees + price"),
    0x2A80A15: ("bf 14 00 00 00", "transfer: 20-byte users vector"),
    0x2A80A94: ("49 69 d5 58 01 00 00", "transfer: token row stride 0x158"),
    0x2A80AB0: ("0f b6 4c 11 49", "transfer: wei decimals byte +0x49"),
    0x2A80AC1: ("48 8d 15 a0 a0 d4 fd", "transfer: powers of ten 0x7cab68"),
    0x2A80B11: ("ff 15 b9 5f a6 03", "transfer: event sink through GOT 0x64e6ad0"),
    0x2A80B17: ("66 b9 a2 01", "transfer: 0x1a2"),
    0x3BF4B10: ("48 3b 57 38", "hold: token < ledger +0x38 (token count)"),
    0x3BF4B1C: ("48 85 c9", "hold: price 0 -> true before any lookup"),
    0x3BF4BCD: ("49 01 d5", "hold: hold + price"),
    0x3BF4BE1: ("4c 89 69 08", "hold: hold written"),
    0x421B3C9: ("c7 00 55 53 44 43", "name: token 0 is the literal USDC"),
    0x2BDD242: ("48 b9 13 00 00 00 00 00 00 80", "event: tag 0x8000000000000013"),
}
NODE_LEN_TOKENS, NODE_LEN_FEES = 0x16A, 0xBA

H = X.HEAP_BASE
OUT, PAYER, CHG, R8BUF, CTX = H, H + 0x40, H + 0x80, H + 0xC0, H + 0x100
EXB, TOKENS, NAMES, KEYBUF = H + 0x1000, H + 0x3000, H + 0x5000, H + 0x5800
ARENA = H + 0x10000
EXB_SIZE = 0x1000
USERS, FEES = EXB + 0x3F0, EXB + 0x5B0
STAMP = bytes(range(0x31, 0x3D))
K0, K1 = 0x0706050403020100, 0x0F0E0D0C0B0A0908
EMPTY_GROUP = 0x450150
UNSET = 0xCD


class Panic(Exception):
    pass


def addr(byte):
    return bytes([byte]) * 20


ADDR = {"D": addr(0x5D), "O": addr(0x0E), "P": addr(0xA7), "Q": addr(0x33), "R": addr(0x01), "S": addr(0x02),
        "T": addr(0xFE), "U": addr(0x80), "V": addr(0x7F)}
NAME_OF = {v: k for k, v in ADDR.items()}


def sip13(k0, k1, data):
    def rotl(x, b):
        return ((x << b) | (x >> (64 - b))) & M64
    v0, v1, v2, v3 = k0 ^ 0x736F6D6570736575, k1 ^ 0x646F72616E646F6D, k0 ^ 0x6C7967656E657261, k1 ^ 0x7465646279746573

    def rnd():
        nonlocal v0, v1, v2, v3
        v0 = (v0 + v1) & M64; v1 = rotl(v1, 13); v1 ^= v0; v0 = rotl(v0, 32)
        v2 = (v2 + v3) & M64; v3 = rotl(v3, 16); v3 ^= v2
        v0 = (v0 + v3) & M64; v3 = rotl(v3, 21); v3 ^= v0
        v2 = (v2 + v1) & M64; v1 = rotl(v1, 17); v1 ^= v2; v2 = rotl(v2, 32)
    n = len(data)
    tail = n & ~7
    for i in range(0, tail, 8):
        m = int.from_bytes(data[i:i + 8], "little")
        v3 ^= m; rnd(); v0 ^= m
    b = (n & 0xFF) << 56 | int.from_bytes(data[tail:], "little")
    v3 ^= b; rnd(); v0 ^= b
    v2 ^= 0xFF
    rnd(); rnd(); rnd()
    return v0 ^ v1 ^ v2 ^ v3


def buckets_for(n):
    if n < 8:
        return 4 if n < 4 else 8
    return 1 << (n * 8 // 7 - 1).bit_length()


def capacity_of(mask):
    return mask if mask < 8 else (mask + 1) // 8 * 7


def table_model(hashes, buckets):
    mask = buckets - 1
    ctrl = [0xFF] * (buckets + 16)
    slots = {}
    for idx, h in enumerate(hashes):
        pos, stride = h & mask, 0
        while True:
            free = [j for j, c in enumerate(ctrl[pos:pos + 16]) if c & 0x80]
            if free:
                at = (pos + free[0]) & mask
                if not ctrl[at] & 0x80:
                    at = [j for j, c in enumerate(ctrl[:16]) if c & 0x80][0]
                break
            stride += 16
            pos = (pos + stride) & mask
        ctrl[at] = h >> 57
        ctrl[((at - 16) & mask) + 16] = h >> 57
        slots[at] = idx
    return ctrl, slots


class Transfer:
    def __init__(self, patches=None):
        self.vm = X.Machine(IMG, patches)
        self.vm.step_limit = 2_000_000
        self.mem = self.vm.memory
        rel = IMG.relative()
        self.rel = rel
        self.mem.statics.update(rel)
        hooks = {L.MALLOC: self.malloc, L.FREE: self.free, L.REALLOC: self.realloc, L.CALLOC: self.calloc,
                 ALERT: self.alert}
        for slot, label in PANICS.items():
            hooks[rel[slot]] = self.panic(label)
        for slot, name in L.imports().items():
            base = name.split("@")[0]
            if base in L.LIBC:
                self.mem.statics[slot] = slot
                hooks[slot] = {"memcpy": self.move, "memmove": self.move, "memset": self.fill}.get(base, self.compare)
        self.vm.slots.update(hooks)
        self.vm.calls.update(hooks)
        self.vm.real = L.Text(frozenset(hooks))
        inner = self.vm.step

        def step(row):
            if row.va == FDES["sink"][0]:
                self.capture_event()
            elif row.va == FDES["hold"][0]:
                self.order.append("hold")
            elif row.va == FDES["delta"][0]:
                self.order.append("debit")
            elif row.va == FDES["fees_entry"][0]:
                self.order.append("fees")
            elif row.va == 0x2A8099F:
                self.order.append("ctx")
            return inner(row)
        self.vm.step = step

    # -- stubs -------------------------------------------------------------------
    def malloc(self, vm, size=None):
        size = vm.regs[X.RDI] if size is None else size
        self.cursor = (self.cursor + 15) & ~15
        if not 0 < size or self.cursor + size >= H + X.HEAP_SIZE:
            raise X.Halt("allocation of %d" % size)
        vm.regs[X.RAX] = self.cursor
        self.live[self.cursor] = size
        self.cursor += size

    def calloc(self, vm):
        size = vm.regs[X.RDI] * vm.regs[X.RSI]
        self.malloc(vm, size)
        self.mem.put_bytes(vm.regs[X.RAX], bytes(size))

    def free(self, vm):
        ptr, size = vm.regs[X.RDI], vm.regs[X.RSI]
        if self.live.pop(ptr, None) != size:
            raise X.Halt("free of %#x size %d" % (ptr, size))
        self.freed.append(ptr)

    def realloc(self, vm):
        old, size = vm.regs[X.RDI], vm.regs[X.RSI]
        previous = self.live.pop(old)
        vm.regs[X.RDI] = size
        self.malloc(vm)
        self.mem.copy(vm.regs[X.RAX], old, min(previous, size))

    def move(self, vm):
        dst, src, n = vm.regs[X.RDI], vm.regs[X.RSI], vm.regs[X.RDX]
        if n:
            self.mem.copy(dst, src, n)
        vm.regs[X.RAX] = dst

    def fill(self, vm):
        dst, byte, n = vm.regs[X.RDI], vm.regs[X.RSI] & 0xFF, vm.regs[X.RDX]
        self.mem.put_bytes(dst, bytes([byte]) * n)
        vm.regs[X.RAX] = dst

    def compare(self, vm):
        a, b, n = vm.regs[X.RDI], vm.regs[X.RSI], vm.regs[X.RDX]
        diff = next((p - q for p, q in zip(self.mem.bytes_at(a, n), self.mem.bytes_at(b, n)) if p != q), 0)
        vm.regs[X.RAX] = diff & M64

    def alert(self, vm):
        self.alerts.append("%#x" % vm.regs[X.RSI])

    def panic(self, label):
        def hook(vm):
            raise Panic(label)
        return hook

    def capture_event(self):
        r, m = self.vm.regs, self.mem
        users = r[X.RSI]
        cap, ptr, n = m.read(users, 8), m.read(users + 8, 8), m.read(users + 16, 8)
        who = "+".join(NAME_OF.get(m.bytes_at(ptr + 20 * i, 20), "?") for i in range(n))
        ev = r[X.R8]
        tag = m.read(ev, 8)
        scap, sptr, slen = m.read(ev + 8, 8), m.read(ev + 16, 8), m.read(ev + 24, 8)
        name = m.bytes_at(sptr, slen).decode("utf-8", "replace") if slen else ""
        amount = m.read(ev + 32, 8)
        stamp = m.bytes_at(r[X.RDX], 12)
        self.event = "users=%s/cap%d tag=%#x name=%s amount=%016x stamp=%s r8=%s rdi=%s" % (
            who, cap, tag, name, amount, "ok" if stamp == STAMP else stamp.hex(),
            "zero" if m.bytes_at(r[X.RCX], 0x20) == bytes(0x20) else "SET",
            "+0xb9b" if r[X.RDI] == EXB + 0xB9B else "%#x" % r[X.RDI])
        if scap != slen:
            self.event += " scap=%d" % scap

    # -- fixture -----------------------------------------------------------------
    def q(self, at, value):
        self.mem.write(at, 8, value)

    def own(self, size):
        self.cursor = (self.cursor + 15) & ~15
        at = self.cursor
        self.cursor += size
        self.live[at] = size
        self.mem.put_bytes(at, bytes(size))
        return at

    def token_map(self, at, form, entries, value_size, len_off, cap=None, head=0):
        """Write a deque or one-leaf/two-level BTreeMap header at `at`."""
        entries = sorted(entries)
        elem = 8 + value_size
        if form == "deque":
            cap = len(entries) if cap is None else cap
            ptr = self.own(elem * cap) if cap else 8
            for i, e in enumerate(entries):
                slot = ptr + elem * ((head + i) % cap)
                for k, w in enumerate(e):
                    self.q(slot + 8 * k, w)
            self.q(at, cap), self.q(at + 8, ptr), self.q(at + 16, head), self.q(at + 24, len(entries))
            return
        leaf = (len_off + 2 + 7) & ~7
        if form == "btree":
            node = self.own(leaf)
            self.leaf(node, entries, value_size, len_off)
            self.q(at, 1 << 63), self.q(at + 8, node), self.q(at + 16, 0), self.q(at + 24, len(entries))
            return
        # tree2: one key in the root, the rest split into two leaves
        mid = len(entries) // 2
        edges = (len_off + 2 + 7) & ~7
        root = self.own(edges + 12 * 8)
        a, b = self.own(leaf), self.own(leaf)
        self.leaf(root, [entries[mid]], value_size, len_off)
        self.q(root + edges, a), self.q(root + edges + 8, b)
        self.leaf(a, entries[:mid], value_size, len_off, (root, 0))
        self.leaf(b, entries[mid + 1:], value_size, len_off, (root, 1))
        self.q(at, 1 << 63), self.q(at + 8, root), self.q(at + 16, 1), self.q(at + 24, len(entries))

    def leaf(self, node, entries, value_size, len_off, parent=(0, 0)):
        self.q(node, parent[0])
        for i, e in enumerate(entries):
            self.q(node + 8 + 8 * i, e[0])
            for k, w in enumerate(e[1:]):
                self.q(node + 0x60 + value_size * i + 8 * k, w)
        self.mem.write(node + len_off - 2, 2, parent[1]), self.mem.write(node + len_off, 2, len(entries))

    def build(self, s):
        m = self.mem
        m.reset()
        self.live, self.freed, self.cursor = {}, [], ARENA
        m.put_bytes(EXB, bytes(EXB_SIZE))
        m.put_bytes(EXB + 0x60, STAMP)
        m.write(EXB + 0xB9B, 1, 0x5A)
        toks = s["tokens"]
        m.put_bytes(TOKENS, bytes(0x158 * len(toks)))
        cursor = NAMES
        for i, (name, sz, wei) in enumerate(toks):
            row = TOKENS + 0x158 * i
            m.put_bytes(cursor, name)
            self.q(row + 0x30, len(name)), self.q(row + 0x38, cursor), self.q(row + 0x40, len(name))
            m.write(row + 0x48, 1, sz), m.write(row + 0x49, 1, wei)
            cursor += 0x20
        self.q(EXB + 0xA8, len(toks)), self.q(EXB + 0xB0, TOKENS), self.q(EXB + 0xB8, len(toks))
        # alias IndexMap at meta +0x48 (exchange +0xd8): empty
        for k, v in enumerate((0, 8, 0, EMPTY_GROUP, 0, 0, 0, K0, K1)):
            self.q(EXB + 0xD8 + 8 * k, v)
        # users IndexMap
        users = s["users"]
        n = len(users)
        ptr = self.own(0x70 * n) if n else 8
        hashes = []
        for i, (who, form, entries, extra) in enumerate(users):
            row = ptr + 0x70 * i
            key = ADDR[who]
            h = sip13(K0, K1, key)
            hashes.append(h)
            self.token_map(row, form, entries, 24, NODE_LEN_TOKENS, **extra)
            self.q(row + 0x20, 0), self.q(row + 0x28, 8)
            self.q(row + 0x50, h)
            m.put_bytes(row + 0x58, key)
        if n:
            buckets = buckets_for(n)
            base = self.own(((8 * buckets + 15) & ~15) + buckets + 16)
            ctrl = base + ((8 * buckets + 15) & ~15)
            cb, slots = table_model(hashes, buckets)
            m.put_bytes(ctrl, bytes(cb))
            for slot, idx in slots.items():
                self.q(ctrl - 8 * (slot + 1), idx)
            mask, growth = buckets - 1, capacity_of(buckets - 1) - n
        else:
            ctrl, mask, growth = EMPTY_GROUP, 0, 0
        for k, v in enumerate((n, ptr, n, ctrl, mask, growth, n, K0, K1)):
            self.q(USERS + 8 * k, v)
        form, entries, extra = s["fees"]
        self.token_map(FEES, form, entries, 8, NODE_LEN_FEES, **extra)
        # arguments
        m.put_bytes(OUT, bytes([UNSET]) * 0x10)
        m.put_bytes(PAYER, ADDR[s["payer"]])
        self.q(CHG, s["price"]), self.q(CHG + 8, s["token"]), m.write(CHG + 0x10, 1, s["reserve"])
        m.put_bytes(R8BUF, bytes(0x20))
        m.put_bytes(CTX, bytes([0xEE]) * 0x38)
        m.write(CTX, 4, 1 if s["reserve"] else 0)
        self.q(CTX + 8, 777), self.q(CTX + 0x30, s["token"])

    # -- readers -----------------------------------------------------------------
    def walk_map(self, at, value_size, len_off, refs):
        """Entries of a deque or BTreeMap header at `at`; collect owned pointers into refs."""
        m = self.mem
        cap, ptr, head, n = (m.read(at + 8 * k, 8) for k in range(4))
        elem = 8 + value_size
        out = []
        if cap != 1 << 63:
            if cap:
                refs.add(ptr)
            for i in range(n):
                slot = ptr + elem * ((head + i) % cap)
                out.append(tuple(m.read(slot + 8 * k, 8) for k in range(elem // 8)))
            return "deque", out
        edges = (len_off + 2 + 7) & ~7

        def walk(node, height):
            refs.add(node)
            cnt = m.read(node + len_off, 2)
            for i in range(cnt + 1):
                if height:
                    walk(m.read(node + edges + 8 * i, 8), height - 1)
                if i < cnt:
                    key = m.read(node + 8 + 8 * i, 8)
                    out.append((key,) + tuple(m.read(node + 0x60 + value_size * i + 8 * k, 8)
                                              for k in range(value_size // 8)))
        if ptr:
            walk(ptr, head)
        if len(out) != n:
            raise X.Halt("tree length word %d vs %d entries" % (n, len(out)))
        return "btree%d" % head, out

    def state(self):
        m = self.mem
        refs = set()
        cap, ptr, n, ctrl, mask, growth, items, k0, k1 = (m.read(USERS + 8 * k, 8) for k in range(9))
        if items != n or n > cap or (k0, k1) != (K0, K1):
            raise X.Halt("user map header")
        if cap:
            refs.add(ptr)
        users = []
        found = set()
        if mask:
            refs.add(ctrl - ((8 * (mask + 1) + 15) & ~15))
            cb = m.bytes_at(ctrl, mask + 1 + 16)
            for sl in range(mask + 1):
                if not cb[sl] & 0x80:
                    idx = m.read(ctrl - 8 * (sl + 1), 8)
                    h = m.read(ptr + 0x70 * idx + 0x50, 8)
                    if idx >= n or idx in found or cb[sl] != h >> 57:
                        raise X.Halt("user table slot %d" % sl)
                    found.add(idx)
            if growth + n != capacity_of(mask):
                raise X.Halt("growth_left")
        elif ctrl != EMPTY_GROUP or n:
            raise X.Halt("unallocated user table")
        if len(found) != n:
            raise X.Halt("user entries not all indexed")
        for i in range(n):
            row = ptr + 0x70 * i
            key = m.bytes_at(row + 0x58, 20)
            if m.read(row + 0x50, 8) != sip13(K0, K1, key):
                raise X.Halt("stored user hash")
            if (m.read(row + 0x20, 8), m.read(row + 0x28, 8)) != (0, 8) or any(m.read(row + o, 8) for o in (0x30, 0x38, 0x40, 0x48)):
                raise X.Halt("user value words +0x20..+0x50 changed")
            form, ent = self.walk_map(row, 24, NODE_LEN_TOKENS, refs)
            users.append((NAME_OF.get(key, key.hex()), form, ent))
        fform, fees = self.walk_map(FEES, 8, NODE_LEN_FEES, refs)
        return users, (fform, fees), refs

    # -- one call ----------------------------------------------------------------
    def run(self, s):
        self.build(s)
        users0, fees0, refs0 = self.state()
        exb0 = self.mem.bytes_at(EXB, EXB_SIZE)
        tok0 = self.mem.bytes_at(TOKENS, 0x158 * len(s["tokens"]))
        live0 = dict(self.live)
        ctx0 = self.mem.bytes_at(CTX, 0x38)
        self.alerts, self.order, self.event = [], [], "-"
        self.vm.seen.clear()
        r9 = CTX if s["ctx"] else 0
        try:
            self.vm.run(FDES["transfer"][0], {X.RDI: OUT, X.RSI: EXB, X.RDX: PAYER, X.RCX: CHG,
                                              X.R8: R8BUF, X.R9: r9}, stack=(FDES["event"][0],))
            status = "%#x" % self.mem.read(OUT, 2)
        except Panic as exc:
            status = "panic:%s" % exc
        users1, fees1, refs1 = self.state()
        # bytes outside the user map, the fee map and their buffers must not change
        exb1 = self.mem.bytes_at(EXB, EXB_SIZE)
        for lo, hi in ((0, 0x3F0), (0x3F0 + 0x48, 0x5B0), (0x5B0 + 0x20, EXB_SIZE)):
            if exb0[lo:hi] != exb1[lo:hi]:
                raise X.Halt("exchange bytes %#x..%#x changed" % (lo, hi))
        if self.mem.bytes_at(TOKENS, len(tok0)) != tok0:
            raise X.Halt("token rows changed")
        if self.mem.bytes_at(PAYER, 20) != ADDR[s["payer"]] or self.mem.bytes_at(R8BUF, 0x20) != bytes(0x20):
            raise X.Halt("payer or r8 block changed")
        if self.mem.read(CHG, 8) != s["price"] or self.mem.read(CHG + 8, 8) != s["token"]:
            raise X.Halt("charge block changed")
        if not status.startswith("panic"):
            new = set(self.live) - set(live0)
            if new - refs1:
                raise X.Halt("leak: %s" % sorted(map(hex, new - refs1)))
            gone = set(live0) - set(self.live)
            if gone - refs0:
                raise X.Halt("freed a buffer the state did not own")
        ctx = self.mem.bytes_at(CTX, 0x38)
        ctx_text = "null" if not s["ctx"] else "%x/%d" % (self.mem.read(CTX, 8), self.mem.read(CTX + 8, 8))
        if ctx[0x10:] != ctx0[0x10:] or (not s["ctx"] and ctx != ctx0):
            raise X.Halt("context bytes beyond +0x10 changed")
        return dict(status=status, order=",".join(self.order) or "-", ctx=ctx_text, users=fmt_users(users1),
                    fees=fmt_fees(fees1), event=self.event, alerts=",".join(self.alerts) or "-",
                    users0=fmt_users(users0), fees0=fmt_fees(fees0),
                    changed="same" if logical(users0, fees0) == logical(users1, fees1) else "changed")


def logical(users, fees):
    return [(who, ent) for who, _form, ent in users], fees[1]


def fmt_users(users):
    return ";".join("%s:%s:%s" % (who, form, ",".join("/".join("%d" % w for w in e) for e in ent))
                    for who, form, ent in users) or "-"


def fmt_fees(fees):
    form, ent = fees
    return "%s:%s" % (form, ",".join("%d/%d" % e for e in ent))


# -- vectors -----------------------------------------------------------------
TOKS = [(b"USDX", 2, 8), (b"PURR", 0, 5), (b"HYPE", 2, 8), (b"ZERO", 0, 0), (b"BIG", 0, 18), (b"", 0, 6)]


def sc(tag, payer="D", price=0, token=0, reserve=1, ctx=True, users=(), fees=("deque", [], {}), tokens=TOKS):
    return dict(tag=tag, payer=payer, price=price, token=token, reserve=reserve, ctx=ctx,
                users=list(users), fees=fees, tokens=tokens)


def u(who, entries, form="deque", **extra):
    return (who, form, entries, extra)


def vectors():
    one = [u("D", [(0, 1000, 100, 0)])]
    three = [u("O", [(0, 5, 0, 0)]), u("D", [(0, 1000, 100, 0), (2, 50, 0, 7)]), u("P", [(2, 9, 9, 0)])]
    many = [u(w, [(0, 10 * (i + 1), 0, 0)]) for i, w in enumerate("OPQ")] + \
        [u("D", [(1, 400, 0, 0), (2, 70, 30, 5), (4, MAX, 0, 0)], form="btree")]
    nine = [u(w, [(2, 3 + i, 0, 0)]) for i, w in enumerate("OPQRSTUVD")]
    tree = [u("D", [(t, 100 * t + 1, t, t) for t in (0, 1, 2, 3, 4)], form="tree2")]
    v = [
        # the payer's balance: hold placed then released, total debited once
        sc("usdc-300", price=300, users=one), sc("usdc-exact", price=900, users=one),
        sc("usdc-over", price=901, users=one), sc("usdc-zero-price", price=0, users=one),
        sc("hype-ntl-kept", price=20, token=2, users=three), sc("hype-over", price=51, token=2, users=three),
        sc("other-user-only", price=1, users=[u("O", [(0, 5, 0, 0)])]),
        sc("no-users-p1", price=1), sc("no-users-p0", price=0),
        sc("no-users-p0-token2", price=0, token=2),
        sc("missing-token-p1", price=1, token=1, users=three),
        sc("missing-token-p0", price=0, token=1, users=three),
        sc("token-out-of-range-p0", price=0, token=len(TOKS), users=one),
        sc("token-out-of-range-p1", price=1, token=len(TOKS), users=one),
        sc("btree-over-total", price=330, token=2, users=many), sc("btree-hold-eq", price=40, token=2, users=many),
        sc("btree-over", price=41, token=2, users=many), sc("btree-missing", price=1, token=3, users=many),
        sc("btree-max", price=MAX, token=4, users=many), sc("btree-purr", price=400, token=1, users=many),
        sc("tree2-3", price=298, token=3, users=tree), sc("tree2-3-over", price=299, token=3, users=tree),
        sc("tree2-0", price=1, token=0, users=tree),
        sc("deque-ring", price=60, token=2,
           users=[u("D", [(0, 10, 0, 0), (2, 60, 0, 0), (4, 7, 0, 0)], cap=4, head=3)]),
        sc("hold-gt-total-p0", price=0, users=[u("D", [(0, 5, 6, 0)])]),
        sc("wrap", price=10, users=[u("D", [(0, MAX, MAX - 9, 0)])]),
        sc("top", price=9, users=[u("D", [(0, MAX, MAX - 9, 0)])]),
        # token_fees_collected
        sc("fees-existing", price=300, users=one, fees=("deque", [(0, 1000), (2, 5)], {})),
        sc("fees-saturate", price=300, users=one, fees=("deque", [(0, MAX - 100)], {})),
        sc("fees-at-max", price=1, users=one, fees=("deque", [(0, MAX)], {})),
        sc("fees-other-token", price=300, users=one, fees=("deque", [(2, 5)], {})),
        sc("fees-ring", price=20, token=2, users=three, fees=("deque", [(0, 1), (2, 2), (3, 3)], {"cap": 4, "head": 2})),
        sc("fees-btree", price=20, token=2, users=three, fees=("btree", [(0, 1), (2, 2), (3, 3)], {})),
        sc("fees-btree-new", price=20, token=2, users=three, fees=("btree", [(0, 1), (3, 3)], {})),
        # context: written only when the reserve byte is 0
        sc("plain-ctx", price=300, reserve=0, users=one), sc("plain-no-ctx", price=300, reserve=0, ctx=False, users=one),
        sc("reserve-no-ctx", price=300, ctx=False, users=one),
        sc("plain-ctx-fail", price=901, reserve=0, users=one),
        # event amount: price / 10^wei_decimals of the token row
        sc("dec0", price=7, token=3, users=[u("D", [(3, 7, 0, 0)])]),
        sc("dec5", price=12345, token=1, users=[u("D", [(1, 20000, 0, 0)])]),
        sc("dec18", price=10 ** 18 + 1, token=4, users=[u("D", [(4, MAX, 0, 0)])]),
        sc("dec8-odd", price=2 ** 53 + 1, token=2, users=[u("D", [(2, MAX, 0, 0)])]),
        sc("empty-name", price=1, token=5, users=[u("D", [(5, 1, 0, 0)])]),
        sc("payer-other", payer="O", price=5, users=three),
        # the hashed user lookup: nine rows (16 buckets), and an insert that grows the table
        sc("nine-users", price=3, token=2, users=nine), sc("nine-users-over", price=12, token=2, users=nine),
        sc("grow-p0", price=0, users=[u(w, [(0, 1, 0, 0)]) for w in "OPQ"]),
        sc("grow-p1", price=1, users=[u(w, [(0, 1, 0, 0)]) for w in "OPQ"]),
    ]
    return v


COLUMNS = ("tag", "payer", "price", "token", "reserve", "ctx_in", "users_before", "fees_before",
           "status", "order", "ctx_out", "users_after", "fees_after", "event", "alerts", "effect")


def run_one(runner, s):
    r = runner.run(s)
    return [s["tag"], s["payer"], str(s["price"]), str(s["token"]), str(s["reserve"]),
            "ctx" if s["ctx"] else "null", r["users0"], r["fees0"], r["status"], r["order"], r["ctx"],
            r["users"], r["fees"], r["event"], r["alerts"], r["changed"]]


def oracle_rows(runner, only=None):
    rows = []
    for s in vectors():
        if only and s["tag"] != only:
            continue
        try:
            rows.append(run_one(runner, s))
        except X.Halt as exc:
            raise SystemExit("%s: %s" % (s["tag"], exc))
    return rows


def render(rows):
    head = "# tokens (name, sz, wei): %s\n" % " ".join("%s/%d/%d" % (n.decode(), a, b) for n, a, b in TOKS)
    return head + "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)


def check_static():
    for name, (lo, hi) in FDES.items():
        if IMG.fde(lo) != (lo, hi):
            raise SystemExit("%s FDE %#x..%#x does not match %r" % (name, lo, hi, IMG.fde(lo)))
    for va, (text, what) in SITES.items():
        want = bytes.fromhex(text)
        got = IMG.blob[IMG.offset(va):IMG.offset(va) + len(want)]
        if got != want:
            raise SystemExit("%#x (%s): %s, expected %s" % (va, what, got.hex(" "), text))
    rel = IMG.relative()
    for slot, target in GOT.items():
        if rel.get(slot) != target:
            raise SystemExit("GOT %#x does not hold %#x" % (slot, target))
    off = IMG.offset(0x7CAB68)
    pows = struct.unpack_from("<19d", IMG.blob, off)
    if pows != tuple(float(10 ** k) for k in range(19)):
        raise SystemExit("0x7cab68 is not 10^0..10^18")
    if IMG.blob[IMG.offset(EMPTY_GROUP):IMG.offset(EMPTY_GROUP) + 16] != b"\xff" * 16:
        raise SystemExit("0x450150 is not the empty control group")


MUTANTS = (  # (label, address, original byte, patched byte, scenario tag)
    ("hold: setbe -> setb at 0x3bf4bd3", 0x3BF4BD4, 0x96, 0x92, "usdc-exact"),
    ("transfer: context only for reserve 0 (jne -> je) at 0x2a8099d", 0x2A8099D, 0x75, 0x74, "plain-ctx"),
    ("transfer: debit flag 1 -> 0 at 0x2a809cf", 0x2A809D0, 0x01, 0x00, "usdc-300"),
    ("transfer: fees + price -> fees + 0 (add rbp -> add rcx) at 0x2a80a09", 0x2A80A0B, 0xE9, 0xC9, "fees-existing"),
    ("transfer: wei decimals +0x49 -> +0x48 at 0x2a80ab0", 0x2A80AB4, 0x49, 0x48, "dec5"),
    ("name: token-0 test je -> jmp at 0x421b368", 0x421B368, 0x74, 0xEB, "fees-ring"),
    ("hold: token bound jae -> jb at 0x3bf4b14", 0x3BF4B15, 0x83, 0x82, "usdc-300"),
)


def self_test(rows):
    by = {r[0]: r for r in rows}
    cases = {s["tag"]: s for s in vectors()}
    for label, va, old, new, tag in MUTANTS:
        if IMG.blob[IMG.offset(va)] != old:
            raise SystemExit("mutant %s: byte at %#x is %#x, not %#x" % (label, va, IMG.blob[IMG.offset(va)], old))
        try:
            got = run_one(Transfer({va: new}), cases[tag])
            changed = got != by[tag]
            what = "status %s users %s" % (got[COLUMNS.index("status")], got[COLUMNS.index("users_after")][:40])
        except (X.Halt, SystemExit) as exc:
            changed, what = True, "halt: %s" % str(exc)[:70]
        if not changed:
            raise SystemExit("mutant %s did not change %s" % (label, tag))
        print("mutant %-70s changes %s -> %s" % (label, tag, what))
    bad = [list(r) for r in rows]
    bad[0][COLUMNS.index("users_after")] += "x"
    if render(bad) == render(rows):
        raise SystemExit("corrupted oracle row was not detected")
    print("oracle corruption control: detected")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    check_static()
    runner = Transfer()
    rows = oracle_rows(runner, args.only)
    if args.only:
        for col, val in zip(COLUMNS, rows[0] if rows else []):
            print("%-13s %s" % (col, val))
        return
    text = render(rows)
    if args.self_test:
        self_test(rows)
    if args.write:
        ORACLE.write_text(text)
    elif args.check:
        if ORACLE.read_text() != text:
            raise SystemExit("oracle.tsv differs from the #115 run")
    else:
        sys.stdout.write(text)
    st = [r[COLUMNS.index("status")] for r in rows]
    print("%d transfer runs: %d returned 0x1a2, %d 0x18f, %d other" % (
        len(rows), st.count("0x1a2"), st.count("0x18f"), len(rows) - st.count("0x1a2") - st.count("0x18f")),
        file=sys.stderr)


if __name__ == "__main__":
    main()
