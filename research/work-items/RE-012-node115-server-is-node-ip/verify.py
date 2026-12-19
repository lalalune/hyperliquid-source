#!/usr/bin/env python3
"""RE-012 #3911: what #115 `server_is_node_ip` checks, and which startup constructor runs.

Target: Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only: the binary is never
executed.

Part 1 interprets the closure 0x4fc4e60 (reached from server arm 1 through the lock-tracking wrapper
0x4f0e050) from entry to return with tools/x86_115.py. Stubs: the clock 0x5c842e0, the duration
helper 0x5c84210 (it answers a non-Ok tag, so every measured time is 0.0), the tree iterator
0x5135060, and the slots for the lock slow paths, the stats record, the random call and panics.
The read unlock `lock xadd qword ptr [rdi], rax` (0x4fc5265, 0x4fc5677) is executed here because the
shared decoder has no xadd.

Part 2 pins the route from the ELF entry to the two startup constructors with Capstone facts,
rel32 / RIP-relative reference censuses and over-approximate CFG reachability (both edges of every
conditional branch, every call assumed to return, indirect jumps refused). The route rows are
derived from the decoded instructions, so the byte controls change them.

Default mode re-derives vectors.tsv, facts.tsv and controls.tsv and fails on any difference;
--write regenerates them.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import struct
import sys
from pathlib import Path

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CLOSURE = 0x4FC4E60
NOW, DURATION, TREE_NEXT = 0x5C842E0, 0x5C84210, 0x5135060
XADD_SITES = (0x4FC5265, 0x4FC5677)
LOCK_SLOW, UNLOCK_SLOW, RANDOM, STATS = 0x64E0FD8, 0x64E0FE8, 0x64E1028, 0x64E7058
FATAL_SLOTS = (0x64DF9F0, 0x64DF4C0)
LABEL, LABEL_LEN = 0x93B5C1, 17
OBJ = x.HEAP_BASE + 0x10000
ENV = x.HEAP_BASE + 0x20000
BUF = x.HEAP_BASE + 0x30000
TREE = x.HEAP_BASE + 0x40000
NONE_NANOS = 1_000_000_000


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


def ip_word(ip):
    return int.from_bytes(ipaddress.IPv4Address(ip).packed, "little")


def entry(key, ip):
    key = bytes([key]) * 20 if isinstance(key, int) else key
    require(len(key) == 20, "20-byte key")
    return key + ipaddress.IPv4Address(ip).packed


class Run:
    def __init__(self, m, case):
        """`m` is one x86_115.Machine per patch set, reused across cases (reset below)."""
        self.case, self.iter_at, self.yielded, self.events = case, None, 0, []
        hooks = {LOCK_SLOW: self.on_lock_slow, UNLOCK_SLOW: self.on_unlock_slow, RANDOM: self.on_random,
                 STATS: self.on_stats}
        for index, slot in enumerate(list(hooks) + list(FATAL_SLOTS)):
            mark = x.MARK_BASE + 0x720 + 0x10 * index
            m.memory.statics[slot] = mark
            m.slots[mark] = hooks.get(slot, self.on_fatal)
        m.calls[NOW] = self.on_now
        m.calls[DURATION] = self.on_duration
        m.calls[TREE_NEXT] = self.on_next
        m.memory.reset(0x50000)  # the case data lives below HEAP_BASE + 0x50000
        self.m = m

    def on_fatal(self, cpu):
        raise x.Panicked("report, Once or panic slot reached")

    def on_lock_slow(self, cpu):
        r = cpu.regs
        require(r[x.RDI] == OBJ + 0x6A8 and r[x.RSI] & 0xFF == 0 and r[x.RCX] & 0xFFFFFFFF == NONE_NANOS,
                "lock_shared_slow(lock, recursive=false, timeout=None)")
        word = cpu.memory.read(OBJ + 0x6A8, 8)
        cpu.memory.write(OBJ + 0x6A8, 8, (word & ~0x8) + 0x10)  # the writer left; one reader added
        self.events.append("lock_shared_slow")

    def on_unlock_slow(self, cpu):
        require(cpu.regs[x.RDI] == OBJ + 0x6A8, "unlock_shared_slow(lock)")
        self.events.append("unlock_shared_slow")

    def on_random(self, cpu):
        require(cpu.regs[x.RDI] & 0xFFFFFFFF == 50, "slot 0x64e1028 argument")
        self.events.append("slot_64e1028(50)")

    def on_stats(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == OBJ + 0x28, "stats target obj+0x28")
        require(struct.unpack_from("<QQQ", mem.bytes_at(r[x.RSI], 24)) == (0, LABEL, LABEL_LEN), "stats label")
        self.events.append("stats(obj+0x28,server_is_node_ip)")

    def on_now(self, cpu):
        require(cpu.regs[x.RDI] == 1, "clock id")
        cpu.regs[x.RAX], cpu.regs[x.RDX] = 7000, 0
        cpu.keep_rdx = True

    def on_duration(self, cpu):
        cpu.memory.write(cpu.regs[x.RDI], 1, 1)

    def on_next(self, cpu):
        r, mem, case = cpu.regs, cpu.memory, self.case
        root = TREE if case["live"] else 0
        if self.iter_at is None:
            self.iter_at = r[x.RDI]
            state = struct.unpack_from("<9Q", mem.bytes_at(r[x.RDI], 72))
            live = int(root != 0)
            require(state == (live, 0, root, 2, live, 0, root, 2, len(case["live"]) if root else 0),
                    "tree iterator state %r" % (state,))
        require(r[x.RDI] == self.iter_at, "one tree iterator")
        require(mem.read(OBJ + 0x6A8, 8) == (case["lock"] & ~0x8) + 0x10, "iterated under the read lock")
        if self.yielded < len(case["live"]):
            at = TREE + 0x100 + 0x20 * self.yielded
            r[x.RAX], r[x.RDX] = at, at + 0x14  # key pointer, value pointer
            self.yielded += 1
        else:
            r[x.RAX], r[x.RDX] = 0, 0
        cpu.keep_rdx = True

    def go(self):
        case, m = self.case, self.m
        mem = m.memory
        obj = bytearray(b"\x77" * 0x720)
        sampled = case["path"] == "B"
        struct.pack_into("<QQI", obj, 0x118, case.get("stats", 0), 5 if sampled else 0, 0 if sampled else NONE_NANOS)
        obj[0x6A0] = case.get("p6a0", 0)
        obj[0x718] = case.get("p718", 0)
        struct.pack_into("<Q", obj, 0x6A8, case["lock"])
        if case["form"] == "ring":
            cap, head = case["cap"], case["head"]
            struct.pack_into("<QQQQ", obj, 0x6B0, cap, BUF, head, len(case["live"]))
            for slot in range(cap):
                mem.put_bytes(BUF + 24 * slot, entry(0xEE, "0.0.0.0"))
            for slot, raw in case.get("stale", {}).items():
                mem.put_bytes(BUF + 24 * slot, raw)
            for i, raw in enumerate(case["live"]):
                mem.put_bytes(BUF + 24 * ((head + i) % cap), raw)
        else:
            root = TREE if case["live"] else 0
            struct.pack_into("<qQQQ", obj, 0x6B0, -(1 << 63), root, 2, len(case["live"]))
            for i, raw in enumerate(case["live"]):
                mem.put_bytes(TREE + 0x100 + 0x20 * i, raw)
        mem.put_bytes(OBJ, bytes(obj))
        mem.write(ENV + 0x40, 4, ip_word(case["query"]))
        mem.put_bytes(ENV + 0x60, struct.pack("<QQQ", 0, LABEL, LABEL_LEN))
        mem.put_bytes(ENV, struct.pack("<QQQ", OBJ, ENV + 0x40, ENV + 0x60))
        m.regs = [x.POISON] * 16
        for reg in x.CALLEE_SAVED:
            m.regs[reg] = 0x1111111111111100 + reg
        m.regs[x.RDI] = ENV
        m.regs[x.RSP] = x.STACK_TOP - 0x100
        m.push(x.RETURN_SENTINEL)
        top, saved = m.regs[x.RSP], {reg: m.regs[reg] for reg in x.CALLEE_SAVED}
        lo, hi = m.image.exact_fde(CLOSURE)
        pc, steps, xadds = CLOSURE, 0, 0
        while pc != x.RETURN_SENTINEL:
            steps += 1
            require(steps < 20000 and lo <= pc < hi, "left the closure at %#x" % pc)
            if pc in XADD_SITES:
                require(bytes(m.read_code(pc, 5)) == bytes.fromhex("f0480fc107"), "xadd encoding at %#x" % pc)
                old = mem.read(m.regs[x.RDI], 8)
                mem.write(m.regs[x.RDI], 8, (old + m.regs[x.RAX]) & ((1 << 64) - 1))
                m.regs[x.RAX] = old
                m.unsupported_flags.update(("cf", "of", "zf", "sf", "pf"))
                pc, xadds = pc + 5, xadds + 1
                continue
            row = m.cache.get(pc)
            if row is None:
                row = x.decode(m.read_code, pc)
                m.cache[pc] = row
            pc = m.step(row)
        require(m.regs[x.RSP] == top + 8 and all(m.regs[r] == v for r, v in saved.items()), "ABI on return")
        require(xadds == 1, "one read unlock")
        return m.regs[x.RAX] & 0xFF, mem.read(OBJ + 0x6A8, 8)


A, B, C, D = "192.0.2.10", "192.0.2.20", "198.51.100.7", "203.0.113.9"


def cases():
    """Rows 1..94 as retained, then the round-4 and round-5 rows; a case equal to an earlier one is skipped."""
    seen = []
    for name, case in retained_cases():
        seen.append(case)
        yield name, case
    for later in (round4_cases, round5_cases):
        for name, case in later():
            if case not in seen:
                seen.append(case)
                yield name, case


def retained_cases():
    key_only = bytes(16) + ipaddress.IPv4Address(A).packed
    wrap = [entry(1, A), entry(2, B), entry(3, C), entry(4, D)]  # stored at slots 6, 7, 0, 1
    stale = {2: entry(9, "10.0.0.2"), 5: entry(9, "10.0.0.5")}
    for path in ("A", "B"):
        base = dict(path=path, lock=0)
        yield "ring_empty", dict(base, form="ring", cap=4, head=0, live=[], query=A)
        yield "ring_one_hit", dict(base, form="ring", cap=4, head=0, live=[entry(1, A)], query=A)
        yield "ring_one_miss", dict(base, form="ring", cap=4, head=0, live=[entry(1, B)], query=A)
        for q in (A, B, C, D, "10.0.0.2", "10.0.0.5"):
            yield "ring_wrap_" + q, dict(base, form="ring", cap=8, head=6, live=wrap, stale=stale, query=q)
        yield "ring_head_eq_cap", dict(base, form="ring", cap=4, head=4, live=[entry(1, B), entry(2, A)], query=A)
        yield "ring_ip_in_key_only", dict(base, form="ring", cap=4, head=0, live=[entry(key_only, B)], query=A)
        yield "ring_reversed_octets", dict(base, form="ring", cap=4, head=0, live=[entry(1, "10.2.0.192")], query=A)
        yield "tree_empty", dict(base, form="tree", live=[], query=A)
        for q in (B, A, D):
            yield "tree_" + q, dict(base, form="tree", live=[entry(1, C), entry(2, B), entry(3, A)], query=q)
        yield "tree_ip_in_key_only", dict(base, form="tree", live=[entry(key_only, B)], query=A)
    one = dict(form="ring", cap=4, head=0, live=[entry(1, A)], query=A)
    yield "lock_other_reader", dict(one, path="A", lock=0x20)
    yield "lock_writer_parked", dict(one, path="A", lock=0x2)
    yield "lock_writer_held", dict(one, path="A", lock=0x8)
    yield "flags_6a0_718", dict(one, path="A", lock=0, p6a0=1, p718=1)
    yield "path_b_stats", dict(one, path="B", lock=0, stats=1)
    yield "path_b_stats_miss", dict(one, path="B", lock=0, stats=1, query=B)
    # Round-2 review rows, appended so the first 40 rows stay as retained. Arm 1 exempts only
    # exactly 127.0.0.1 before the call (cmp r15d, 0x100007f at 0x2afa760), so other 127/8 peers
    # reach this closure; it has no address-class test of its own. The ring's unused slots hold
    # 0.0.0.0 (see go()), so the zero query also shows they are not read.
    for path in ("A", "B"):
        base = dict(path=path, lock=0)
        for q in ("127.0.0.2", "127.0.0.1"):
            yield "ring_loopback_query_" + q, dict(base, form="ring", cap=4, head=0, live=[entry(1, A)], query=q)
            yield "tree_loopback_query_" + q, dict(base, form="tree", live=[entry(1, A)], query=q)
        yield "ring_zero_value_other_query", dict(base, form="ring", cap=4, head=0, live=[entry(1, "0.0.0.0")],
                                                  query=A)
        yield "tree_zero_value_other_query", dict(base, form="tree", live=[entry(1, "0.0.0.0")], query=A)
        yield "ring_zero_query_stale_zero", dict(base, form="ring", cap=4, head=0, live=[entry(1, A)],
                                                 query="0.0.0.0")
        yield "ring_duplicate_value_hit", dict(base, form="ring", cap=4, head=0, live=[entry(1, B), entry(2, B)],
                                               query=B)
        yield "tree_duplicate_value_hit", dict(base, form="tree", live=[entry(1, B), entry(2, B)], query=B)
    # Round-3 review rows, appended so the first 58 rows stay as retained. Rows 1..58 hit only for
    # documentation queries, so a predicate refusing loopback, unspecified or private peers passed
    # them. Here the second live value (ring slot 1 behind a non-matching value, or the tree's
    # second value) equals a query of another address class: loopback, unspecified, private,
    # link-local, limited broadcast, multicast and a public address.
    for path in ("A", "B"):
        base = dict(path=path, lock=0)
        for q in CLASS_HITS:
            yield "ring_class_hit_" + q, dict(base, form="ring", cap=4, head=0, live=[entry(1, A), entry(2, q)],
                                              query=q)
            yield "tree_class_hit_" + q, dict(base, form="tree", live=[entry(1, A), entry(2, q)], query=q)


CLASS_HITS = ("127.0.0.2", "127.0.0.1", "0.0.0.0", "10.0.0.2", "192.168.1.1", "169.254.1.1", "255.255.255.255",
              "224.0.0.1", "8.8.8.8")
# 172.16/12, the third private range, appears in no row before round 4.
CLASS_MISSES = CLASS_HITS + ("172.16.0.1",)
NEAR_MISSES = ("10.0.0.10", "10.0.2.10", "192.1.2.10", "192.0.3.10", "192.0.2.11")


def round4_cases():
    # Round-4 review rows (class misses). Rows 59..94 pinned only the hit direction: no miss row
    # queried a link-local, broadcast, multicast, 192.168/16 or public address against another
    # value, and no miss row held a loopback, 192.168/16, link-local, broadcast, multicast or public
    # live value. Here every class address is queried against a table holding only 192.0.2.10 and
    # held as the only live value queried with 192.0.2.10, in ring and tree form on both timing
    # paths; 172.16.0.1 also gets the round-3 hit shape. cases() drops the ones rows 41..58 hold.
    for path in ("A", "B"):
        base = dict(path=path, lock=0)
        ring = dict(base, form="ring", cap=4, head=0)
        tree = dict(base, form="tree")
        for q in CLASS_MISSES:
            yield "ring_class_miss_query_" + q, dict(ring, live=[entry(1, A)], query=q)
            yield "tree_class_miss_query_" + q, dict(tree, live=[entry(1, A)], query=q)
            yield "ring_class_miss_value_" + q, dict(ring, live=[entry(1, q)], query=A)
            yield "tree_class_miss_value_" + q, dict(tree, live=[entry(1, q)], query=A)
        for q in CLASS_MISSES[len(CLASS_HITS):]:
            yield "ring_class_hit_" + q, dict(ring, live=[entry(1, A), entry(2, q)], query=q)
            yield "tree_class_hit_" + q, dict(tree, live=[entry(1, A), entry(2, q)], query=q)
    # Round-4 review rows (partial-width compares), after all class rows. No miss row above holds a
    # value sharing the query's last octet, last two octets or octets 1..3 (192.0.2.20 differs from
    # 192.0.2.10 in the last octet only). Each value here equals the query 192.0.2.10 except in
    # octet 0 (10.0.2.10), octet 1 (192.1.2.10), octet 2 (192.0.3.10), bit 0 of octet 3
    # (192.0.2.11), or octets 0 and 2 (10.0.0.10).
    for path in ("A", "B"):
        base = dict(path=path, lock=0)
        for value in NEAR_MISSES:
            yield "ring_near_miss_" + value, dict(base, form="ring", cap=4, head=0, live=[entry(1, value)], query=A)
            yield "tree_near_miss_" + value, dict(base, form="tree", live=[entry(1, value)], query=A)


ZERO_KEY = bytes(20)
ASCENDING_KEY = bytes(range(20))  # 00 01 .. 13
FF_00_KEY = b"\xff" * 19 + b"\x00"


def round5_cases():
    # Round-5 review rows (key independence), after rows 1..184. Every hit above matches an entry
    # whose key is twenty equal non-zero bytes (0x01..0x04); the only zero-prefixed key, in the
    # ip_in_key_only rows, sits in a miss. Here the matching entry's key is all zero, 00 01 .. 13
    # or ff .. ff 00: alone, in ring slot 1 behind a non-matching entry, in slot 0 of a ring
    # wrapped at head 3, and first of two in key order in the tree, on both timing paths.
    for path in ("A", "B"):
        base = dict(path=path, lock=0)
        ring = dict(base, form="ring", cap=4, head=0)
        tree = dict(base, form="tree")
        yield "ring_zero_key_hit", dict(ring, live=[entry(ZERO_KEY, A)], query=A)
        yield "tree_zero_key_hit", dict(tree, live=[entry(ZERO_KEY, A)], query=A)
        yield "ring_zero_key_hit_second", dict(ring, live=[entry(1, B), entry(ZERO_KEY, A)], query=A)
        yield "ring_zero_key_hit_wrapped", dict(ring, head=3, live=[entry(1, B), entry(ZERO_KEY, A)], query=A)
        yield "tree_zero_key_hit_first_of_two", dict(tree, live=[entry(ZERO_KEY, A), entry(1, B)], query=A)
        for label, key in (("ascending", ASCENDING_KEY), ("ff_00", FF_00_KEY)):
            yield "ring_key_%s_hit" % label, dict(ring, live=[entry(key, A)], query=A)
            yield "tree_key_%s_hit" % label, dict(tree, live=[entry(key, A)], query=A)
    # Round-5 review rows (single-bit neighbours), after the key rows. The near-miss values of rows
    # 165..184 differ from the query in whole octets or, alone, in bits 0, 8 and 16 (u32::from
    # order: 192.0.2.11, 192.0.3.10, 192.1.2.10), so a compare ignoring any other single bit
    # passed. Here the table holds the 32 values 192.0.2.10 ^ (1 << k), k = 0..31, keyed 0x01..0x20
    # in order (ring capacity 33), queried with 192.0.2.10.
    neighbours = [entry(k + 1, ipaddress.IPv4Address(int(ipaddress.IPv4Address(A)) ^ (1 << k))) for k in range(32)]
    for path in ("A", "B"):
        base = dict(path=path, lock=0)
        yield "ring_single_bit_neighbours", dict(base, form="ring", cap=33, head=0, live=neighbours, query=A)
        yield "tree_single_bit_neighbours", dict(base, form="tree", live=neighbours, query=A)


HEADER ="case\tform\tpath\tlock_in\tobj_118\tobj_6a0\tobj_718\tcap\thead\tlive\tstale\tquery\tal\tlock_out\tevents"


def render(img, patches=None):
    out = []
    machine = x.Machine(img, patches)
    for name, case in cases():
        run = Run(machine, case)
        al, lock_out = run.go()
        live = ",".join("%s:%s" % (raw[:20].hex(), ipaddress.IPv4Address(raw[20:24])) for raw in case["live"]) or "-"
        stale = ",".join("%d:%s" % (k, ipaddress.IPv4Address(v[20:24])) for k, v in sorted(case.get("stale", {}).items())) or "-"
        out.append("\t".join(str(v) for v in (
            name, case["form"], case["path"], "%#x" % case["lock"], case.get("stats", 0), case.get("p6a0", 0),
            case.get("p718", 0), case.get("cap", "-"), case.get("head", "-"), live, stale, case["query"], al,
            "%#x" % lock_out, ",".join(run.events) or "-")))
    return out


# ---------------------------------------------------------------------------------------------
# Part 2: static facts, censuses and route derivation.

CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def text(insn):
    s = ("%s %s" % (insn.mnemonic, insn.op_str)).strip()
    for op in insn.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            s += " => %#x" % (insn.address + insn.size + op.mem.disp)
    return s


class Code:
    """Capstone views of whole FDEs, optionally over patched bytes."""

    def __init__(self, img, patches=None):
        self.img, self.patches, self.bodies = img, patches or {}, {}

    def body(self, start):
        if start not in self.bodies:
            lo, hi = self.img.exact_fde(start)
            data = bytearray(self.img.blob[self.img.offset(lo):self.img.offset(hi)])
            for va, byte in self.patches.items():
                if lo <= va < hi:
                    data[va - lo] = byte
            insns = {i.address: i for i in CS.disasm(bytes(data), lo)}
            require(sum(i.size for i in insns.values()) == hi - lo, "gap-free decode of %#x" % lo)
            self.bodies[start] = (lo, hi, insns)
        return self.bodies[start]

    def insn(self, fde, va):
        insns = self.body(fde)[2]
        require(va in insns, "no instruction at %#x" % va)
        return insns[va]

    def reach(self, fde, roots, allow_indirect=False):
        lo, hi, insns = self.body(fde)
        seen, work = set(), list(roots)
        self.indirect = []
        while work:
            va = work.pop()
            if va in seen:
                continue
            require(va in insns, "edge into the middle of an instruction or out of FDE %#x: %#x" % (fde, va))
            seen.add(va)
            i = insns[va]
            nxt = i.address + i.size
            if i.mnemonic in ("ret", "ud2", "int3", "hlt"):
                continue
            if i.mnemonic == "jmp":
                op = i.operands[0]
                if op.type != capstone.x86.X86_OP_IMM:
                    require(allow_indirect, "indirect jump at %#x" % va)
                    self.indirect.append(va)
                    continue
                if lo <= op.imm < hi:
                    work.append(op.imm)
                continue
            if capstone.x86.X86_GRP_JUMP in i.groups:
                work.extend((i.operands[0].imm, nxt))
                continue
            work.append(nxt)
        return seen

    def calls_in(self, fde, seen):
        out = []
        for va in sorted(seen):
            i = self.body(fde)[2][va]
            if i.mnemonic == "call" and i.operands[0].type == capstone.x86.X86_OP_IMM:
                out.append((va, i.operands[0].imm))
        return out

    def branch(self, fde, cmp_va, cmp_prefix, jump_va):
        """Return (immediate, equal successor, not-equal successor) of `cmp <operand>, imm; jne/je`."""
        compare = self.insn(fde, cmp_va)
        require(text(compare).startswith(cmp_prefix) and compare.mnemonic == "cmp"
                and compare.operands[1].type == capstone.x86.X86_OP_IMM, "compare at %#x" % cmp_va)
        j = self.insn(fde, jump_va)
        require(j.mnemonic in ("jne", "je"), "branch at %#x" % jump_va)
        va = cmp_va + self.insn(fde, cmp_va).size
        while va != jump_va:  # only flag-neutral moves may sit between the compare and the branch
            between = self.insn(fde, va)
            require(between.mnemonic.startswith("mov") or between.mnemonic == "lea", "flags kept to %#x" % jump_va)
            va += between.size
        target, nxt = j.operands[0].imm, j.address + j.size
        return (compare.operands[1].imm,) + ((nxt, target) if j.mnemonic == "jne" else (target, nxt))


EXECUTOR_TABLE, EXECUTOR_ENTRIES = 0x60411C, 14
COMMANDS = {0: "run-non-validator", 1: "run-validator"}  # table index -> command (CLI tags 2 and 3)
SHAPERS = {0x2AE41E0: "shaper_A", 0x2CDE430: "shaper_B"}
POLLERS = {0x2AEAEF0: 0x2AF0660, 0x2CB6500: 0x2CBBBE0}
POLL_TABLES = {0x2AEAEF0: 0x6041EC, 0x2CB6500: 0x60BB44}  # rel32 state tables; entry 0 is state 0
LISTENER_MARKS = {0x2AF22FA: "bind5", 0x2AF237E: "bind2", 0x2AF2402: "bind3", 0x2AF25EF: "server_obj_c0",
                  0x2AF2652: "alloc_0x9a0", 0x2AF268D: "server_vtable", 0x2AF26A2: "spawn",
                  0x2AF072F: "call_0x2af45f0", 0x2AF0A5F: "call_0x2b41b70"}


def table_target(img, index):
    return EXECUTOR_TABLE + struct.unpack_from("<i", img.blob, img.offset(EXECUTOR_TABLE + 4 * index))[0]


def route_rows(img, patches=None):
    code = Code(img, patches)
    rows = []
    kind = code.insn(0x2AE1690, 0x2AE16CC)
    require(kind.mnemonic == "mov" and kind.op_str.startswith("esi, "), "builder kind argument")
    require(text(code.insn(0x2AE1690, 0x2AE16D1)) == "call 0x5cf93f0", "builder call")
    kind = kind.operands[1].imm
    rows.append("route\tbuilder_kind\t0x2ae16cc\t%d" % kind)
    want, eq, ne = code.branch(0x5CF9600, 0x5CF961E, "cmp byte ptr [rsi + 0xe4], ", 0x5CF9625)
    tags = {}
    for label, root in (("eq", eq), ("ne", ne)):
        seen = code.reach(0x5CF9600, [root])
        stored = sorted(t for va, t in ((0x5CFA472, 1), (0x5CFA1C3, 0)) if va in seen)
        errors = sorted("%#x" % va for va in (0x5CF9688, 0x5CF970E) if va in seen)
        require(len(stored) == 1, "build arm %s stores one scheduler tag: %r" % (label, stored))
        tags[label] = stored[0]
        rows.append("route\tbuild_kind_%s\t%#x\t%d insns\ttag %d\terror store %s" % (
            label, root, len(seen), stored[0], ",".join(errors)))
    tag = tags["eq" if kind == want else "ne"]
    rows.append("route\tbuild_result_tag\tkind %d vs %d\t%d" % (kind, want, tag))
    want, eq, ne = code.branch(0x2AE1690, 0x2AE18CB, "cmp qword ptr [rsp + 0xe0], ", 0x2AE18D9)
    arms = {}
    for label, root in (("eq", eq), ("ne", ne)):
        seen = code.reach(0x2AE1690, [root])
        found = [(va, SHAPERS.get(t, "fallback_0x24535c0")) for va, t in code.calls_in(0x2AE1690, seen)
                 if t in SHAPERS or t == 0x24535C0]
        arms[label] = found
        rows.append("route\tblock_on_%s\t%#x\t%d insns\t%s" % (
            label, root, len(seen), ",".join("%#x:%s" % f for f in found)))
    chosen = arms["eq" if tag == want else "ne"]
    rows.append("route\tblock_on_taken\ttag %d vs %d\t%s" % (tag, want, ",".join(name for _, name in chosen)))
    if not any(name == "shaper_A" for _, name in chosen):
        return rows
    for index, command in COMMANDS.items():
        target = table_target(img, index)
        seen = code.reach(0x2AE41E0, [target])
        polls = [(va, t) for va, t in code.calls_in(0x2AE41E0, seen) if t in POLLERS]
        require(len(polls) == 1, "%s reaches one poller call" % command)
        insns = code.body(0x2AE41E0)[2]
        modes = [insns[va].operands[1].imm for va in sorted(seen)
                 if text(insns[va]).startswith("mov byte ptr [rbx + 0x248], ")]
        require(len(modes) == 1, "%s stores one mode byte" % command)
        poller = polls[0][1]
        state0 = POLL_TABLES[poller] + struct.unpack_from("<i", img.blob, img.offset(POLL_TABLES[poller]))[0]
        pseen = code.reach(poller, [state0], allow_indirect=True)
        stops = ",".join("%#x" % va for va in code.indirect) or "none"
        ctor = [t for _, t in code.calls_in(poller, pseen) if t in POLLERS.values()]
        require(ctor == [POLLERS[poller]], "poller %#x calls its constructor" % poller)
        want, eq, ne = code.branch(ctor[0], 0x2AF06D9, "cmp dl, ", 0x2AF06DC)
        roots = [eq, 0x2AF071D] if modes[0] == want else [ne]  # the equal arm also resumes at state 4
        cseen = code.reach(ctor[0], roots)
        marks = [name for va, name in sorted(LISTENER_MARKS.items()) if va in cseen]
        rows.append("route\t%s\ttable[%d]=%#x\tmode %d\tpoller %#x@%#x state0 %#x (%d insns, indirect stops %s)"
                    "\tctor %#x\tarm %s %d insns\t%s" % (
                        command, index, target, modes[0], poller, polls[0][0], state0, len(pseen), stops, ctor[0],
                        ",".join("%#x" % r for r in roots), len(cseen), ",".join(marks)))
    others = [index for index in range(EXECUTOR_ENTRIES) if index not in COMMANDS
              and any(t in POLLERS for _, t in code.calls_in(0x2AE41E0, code.reach(0x2AE41E0, [table_target(img, index)])))]
    rows.append("route\tother_executor_entries_reaching_a_poller\t%d checked\t%s" % (
        EXECUTOR_ENTRIES - len(COMMANDS), ",".join(map(str, others)) or "none"))
    return rows


FACTS = {
    # server arm 1 -> wrapper -> closure
    0x2AFA754: "mov rdi, qword ptr [rbx + 0xc0]",
    0x2AFA75B: "mov dword ptr [rsp + 0x60], r15d",
    0x2AFA769: "lea rax, [rdi + 0x10]",
    0x2AFA76D: "lea rcx, [rip - 0x21bf1b3] => 0x93b5c1",
    0x2AFA794: "add rdi, 0x140",
    0x2AFA7A3: "lea rax, [rsp + 0x60]",
    0x2AFA7C0: "lea rcx, [rip + 0x39be5d1] => 0x64b8d98",
    0x2AFA7D1: "call 0x4f0e050",
    0x2AFA7D6: "test al, al",
    0x4F0E069: "cmp byte ptr [rdi + 0x20], 0",
    0x4F0E06D: "je 0x4f0e0c5",
    0x4F0E0C5: "mov rdi, rsi",
    0x4F0E0D9: "jmp 0x4fc4e60",
    0x4F0E867: "call 0x4fc4e60",
    0x4F0E86C: "mov ebx, eax",
    0x4F0E878: "mov eax, ebx",
    0x4FC4E71: "mov rbx, qword ptr [rdi]",
    0x4FC4E74: "mov rax, qword ptr [rdi + 8]",
    0x4FC4E78: "mov rcx, qword ptr [rdi + 0x10]",
    0x4FC4E95: "movzx ecx, byte ptr [rbx + 0x718]",
    0x4FC4EA0: "mov ebp, dword ptr [rax]",
    0x4FC4EC2: "and ecx, 8",
    0x4FC4EC8: "cmp rax, -0x10",
    0x4FC4ED8: "mov ecx, 0x3b9aca00",
    0x4FC4EDD: "call qword ptr [rip + 0x151c0f5] => 0x64e0fd8",
    0x4FC4EE5: "lea rcx, [rax + 0x10]",
    0x4FC4EE9: "lock cmpxchg qword ptr [r15], rcx",
    0x4FC4F5E: "cmp dword ptr [rbx + 0x128], 0x3b9aca00",
    0x4FC4F6E: "mov rax, qword ptr [rbx + 0x6b0]",
    0x4FC4F7B: "jno 0x4fc50a4",
    0x4FC50A4: "mov rsi, qword ptr [rbx + 0x6c8]",
    0x4FC50B0: "mov rcx, qword ptr [rbx + 0x6c0]",
    0x4FC50BC: "cmovae rdx, rax",
    0x4FC5123: "mov rsi, qword ptr [rbx + 0x6b8]",
    0x4FC5142: "mov r8d, 2",
    0x4FC514D: "lea r15, [rsp + 0x18]",
    0x4FC5188: "lea r14, [rsp + 0x10]",
    0x4FC51D0: "lea rdx, [rax + 0x14]",
    0x4FC51E3: "call 0x5135060",
    0x4FC51E8: "test rax, rax",
    0x4FC51F1: "cmp dword ptr [rdx], ebp",
    0x4FC5200: "cmp dword ptr [rcx + 0x14], ebp",
    0x4FC5212: "lea rdx, [rcx + 0x18]",
    0x4FC524F: "xor r12d, r12d",
    0x4FC5254: "mov r12b, 1",
    0x4FC5257: "mov rax, 0xfffffffffffffff0",
    0x4FC5265: "lock xadd qword ptr [rdi], rax",
    0x4FC526A: "and rax, 0xfffffffffffffff2",
    0x4FC5270: "cmp rax, 0x12",
    0x4FC527A: "je 0x4fc568a",
    0x4FC533F: "call qword ptr [rip + 0x151bce3] => 0x64e1028",
    0x4FC5392: "call qword ptr [rip + 0x1521cc0] => 0x64e7058",
    0x4FC53AB: "ucomisd xmm0, qword ptr [rip - 0x4b6bdab] => 0x459608",
    0x4FC53EF: "mov eax, r12d",
    0x4FC543B: "lea r13, [rsp + 0x18]",
    0x4FC5483: "lea r14, [rsp + 0x10]",
    0x4FC54D1: "lea rdx, [rax + 0x14]",
    0x4FC54E3: "call 0x5135060",
    0x4FC54E8: "test rax, rax",
    0x4FC54F1: "cmp dword ptr [rdx], ebp",
    0x4FC5500: "cmp dword ptr [rcx + 0x14], ebp",
    0x4FC5554: "mov r12b, 1",
    0x4FC556C: "xor r12d, r12d",
    0x4FC564C: "xor r12d, r12d",
    0x4FC5677: "lock xadd qword ptr [rdi], rax",
    0x4FC568A: "call qword ptr [rip + 0x151b958] => 0x64e0fe8",
    # entry -> runtime builder -> block_on arms
    0x2CEF8F7: "lea rax, [rip - 0x1758e] => 0x2cd8370",
    0x2CD83A2: "call 0x2ae1690",
    0x2AE16CC: "mov esi, 1",
    0x2AE16D1: "call 0x5cf93f0",
    0x2AE16D6: "mov word ptr [rsp + 0x215], 0x101",
    0x2AE16F2: "call qword ptr [rip + 0x3a00068] => 0x64e1760",
    0x2AE16F8: "cmp dword ptr [rsp + 0x5aa8], 2",
    0x2AE1716: "movups xmm0, xmmword ptr [rsp + 0x5aa8]",
    0x2AE174E: "movaps xmmword ptr [rsp + 0xe0], xmm0",
    0x2AE18CB: "cmp qword ptr [rsp + 0xe0], 1",
    0x2AE18D9: "jne 0x2ae1b0a",
    0x2AE1A47: "call 0x2ae41e0",
    0x2AE1EEB: "call 0x2cde430",
    0x2AE2306: "call 0x24535c0",
    0x5CF93FC: "mov ebp, esi",
    0x5CF948E: "mov byte ptr [rbx + 0xe4], bpl",
    0x5CF94B2: "mov qword ptr [rbx + 0x68], 0x200",
    0x5CF9517: "mov dword ptr [rbx + 0xe0], 0x3d",
    0x5CF961E: "cmp byte ptr [rsi + 0xe4], 1",
    0x5CF9625: "jne 0x5cf9635",
    0x5CF964E: "mov byte ptr [rsp + 0x7a], 1",
    0x5CF9688: "mov eax, 2",
    0x5CF970E: "mov qword ptr [rbx], 2",
    0x5CFA472: "mov qword ptr [rax], 1",
    0x5CFA479: "mov qword ptr [rax + 0x30], 1",
    0x5CFA1C3: "xor eax, eax",
    0x5CFA1C9: "mov qword ptr [rbx], rax",
    # executor arms -> pollers -> constructors
    0x2AE4604: "mov byte ptr [rbx + 0x248], 2",
    0x2AE4627: "call 0x2aeaef0",
    0x2AE5469: "mov byte ptr [rbx + 0x248], 1",
    0x2AE548C: "call 0x2aeaef0",
    0x2AEC151: "call 0x2af0660",
    0x2CB7771: "call 0x2cbbbe0",
    0x2CDE6F4: "call 0x2cb6500",
    0x2CDF58B: "call 0x2cb6500",
    0x2AF06C2: "movzx edx, byte ptr [rbx]",
    0x2AF06D9: "cmp dl, 2",
    0x2AF06DC: "jne 0x2af07eb",
    0x2AF072F: "call 0x2af45f0",
    0x2AF0A5F: "call 0x2b41b70",
    0x2AF22FA: "call 0x2a64130",
    0x2AF237E: "call 0x2a64130",
    0x2AF2402: "call 0x2a64130",
    0x2AF2250: "mov rdi, qword ptr [rax + 0xc0]",
    0x2AF2261: "mov qword ptr [rbx + 0x1080], rdi",
    0x2AF25E8: "mov rcx, qword ptr [rbx + 0x1080]",
    0x2AF25EF: "mov qword ptr [rsp + 0x6b0], rcx",
    0x2AF2652: "mov edi, 0x9a0",
    0x2AF268D: "lea r8, [rip + 0x3954b7c] => 0x6447210",
    0x2AF26A2: "call 0x15d6730",
}
FDES = {0x2AFA140: 0x2AFAE1E, 0x4F0E050: 0x4F0E985, 0x4FC4E60: 0x4FC577F, 0x2CEF8F0: 0x2CEF917,
        0x2CD8370: 0x2CD83AF, 0x2AE1690: 0x2AE27B2, 0x5CF93F0: 0x5CF959F, 0x5CF9600: 0x5CFA8B1,
        0x2AE41E0: 0x2AE6D66, 0x2AEAEF0: 0x2AF0654, 0x2CB6500: 0x2CBBBDF, 0x2CDE430: 0x2CE0DD1,
        0x2AF0660: 0x2AF45E1}
CALLERS = {  # rel32 call/jmp census: target -> every site in .text
    0x4F0E050: [0x2AFA7D1], 0x4FC4E60: [0x4F0E0D9, 0x4F0E867], 0x2AE1690: [0x2CD83A2],
    0x2AE41E0: [0x2AE1A47, 0x2B40577], 0x2CDE430: [0x2AE1EEB], 0x24535C0: [0x2AE2306], 0x2B404B0: [0x2453673],
    0x2AEAEF0: [0x2AE4627, 0x2AE548C], 0x2CB6500: [0x2CDE6F4, 0x2CDF58B],
    0x2AF0660: [0x2AEC151], 0x2CBBBE0: [0x2CB7771], 0x5CF93F0: [0x15D7007, 0x15D70A3, 0x2AE16D1],
}
SLOT_USERS = {0x64E1760: [0x15D7026, 0x15D70C2, 0x2AE16F2]}
LEA_REFS = {0x2CD8370: [0x2CEF8F7], 0x2CEF8F0: [0x1419318]}


def census_rows(img):
    base, data = img.text_bytes()
    a = np.frombuffer(data, dtype=np.uint8)
    n = len(a) - 8
    rows = []

    def targets(at, opcode_len, size):
        """Gather the rel32 displacement after `opcode_len` bytes at candidate offsets `at`."""
        d = (a[at + opcode_len].astype(np.int64) | (a[at + opcode_len + 1].astype(np.int64) << 8)
             | (a[at + opcode_len + 2].astype(np.int64) << 16) | (a[at + opcode_len + 3].astype(np.int64) << 24))
        d = np.where(d >= 1 << 31, d - (1 << 32), d)
        return base + at + size + d

    head = a[:n]
    branch_at = np.nonzero((head == 0xE8) | (head == 0xE9))[0]
    branch_to = targets(branch_at, 1, 5)
    for target, want in sorted(CALLERS.items()):
        got = [base + int(i) for i in branch_at[branch_to == target]]
        require(got == want, "rel32 references to %#x: %s" % (target, [hex(v) for v in got]))
        rows.append("census\trel32_to\t%#x\t%s" % (target, ",".join("%#x" % v for v in got)))
    slot_at = np.nonzero((head == 0xFF) & ((a[1:n + 1] == 0x15) | (a[1:n + 1] == 0x25)))[0]
    slot_to = targets(slot_at, 2, 6)
    for target, want in sorted(SLOT_USERS.items()):
        got = [base + int(i) for i in slot_at[slot_to == target]]
        require(got == want, "slot users of %#x" % target)
        rows.append("census\tslot_call\t%#x\t%s" % (target, ",".join("%#x" % v for v in got)))
    lea_at = np.nonzero(((head & 0xFB) == 0x48) & (a[1:n + 1] == 0x8D) & ((a[2:n + 2] & 0xC7) == 0x05))[0]
    lea_to = targets(lea_at, 3, 7)
    for target, want in sorted(LEA_REFS.items()):
        got = [base + int(i) for i in lea_at[lea_to == target]]
        require(got == want, "lea references to %#x" % target)
        rows.append("census\tlea_rip\t%#x\t%s" % (target, ",".join("%#x" % v for v in got)))
    relative = img.relative()
    named = set(CALLERS) | set(LEA_REFS)
    require(not [slot for slot, v in relative.items() if v in named], "a RELATIVE slot names a censused target")
    rows.append("census\trelative_slots\t%d targets\tnone" % len(named))
    return rows


def static_rows(img):
    code = Code(img)
    rows = []
    entry_va = struct.unpack_from("<Q", img.blob, 0x18)[0]
    first = next(CS.disasm(img.blob[img.offset(0x1419318):img.offset(0x1419318) + 7], 0x1419318))
    require(entry_va == 0x1419300 and text(first) == "lea rdi, [rip + 0x18d65d1] => 0x2cef8f0", "ELF entry passes main")
    rows.append("fact\telf_entry\t%#x\tlea rdi => 0x2cef8f0 at 0x1419318" % entry_va)
    for lo, hi in sorted(FDES.items()):
        require(img.exact_fde(lo) == (lo, hi), "FDE %#x" % lo)
        code.body(lo)
        rows.append("fde\t%#x\t%#x\t%d" % (lo, hi, hi - lo))
    owner = sorted(FDES)
    for va, want in sorted(FACTS.items()):
        fde = max(s for s in owner if s <= va)
        got = text(code.insn(fde, va))
        require(got == want, "%#x: %r" % (va, got))
        rows.append("fact\t%#x\t%s" % (va, want))
    blob = img.blob
    require(bytes(blob[img.offset(LABEL):img.offset(LABEL) + LABEL_LEN]) == b"server_is_node_ip", "label")
    require(struct.unpack_from("<d", blob, img.offset(0x459608))[0] == 3.0, "3.0 s report threshold")
    rows.append("literal\t%#x\tserver_is_node_ip" % LABEL)
    rows.append("literal\t0x459608\tf64 3.0")
    relative = img.relative()
    path, line, column = img.location(0x64B8D98, relative)
    require((path, line, column) == ("node/src/consensus/server.rs", 515, 14), "call Location")
    rows.append("location\t0x64b8d98\t%s:%d:%d" % (path, line, column))
    for slot, want in ((LOCK_SLOW, 0x5BB1A60), (UNLOCK_SLOW, 0x5BB2110), (RANDOM, 0x1562120), (STATS, 0x4771F70),
                       (0x64E1760, 0x5CF9600)):
        require(relative.get(slot) == want, "slot %#x" % slot)
        rows.append("slot\t%#x\tRELATIVE %#x" % (slot, want))
    # Every write to r12 in the closure: the result byte comes only from the two scans.
    _, _, insns = code.body(CLOSURE)
    writes = []
    for va in sorted(insns):
        _, written = insns[va].regs_access()
        if any(insns[va].reg_name(r) in ("r12", "r12d", "r12w", "r12b") for r in written):
            writes.append("%#x:%s" % (va, text(insns[va])))
    rows.append("census\tr12_writes\t%s" % " | ".join(writes))
    fields = sorted({op.mem.disp for i in insns.values() for op in i.operands
                     if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RBX})
    rows.append("census\tclosure_rbx_fields\t%s" % ",".join("%#x" % f for f in fields))
    # Entry reads in the two scan loops: every memory operand whose base is not the object (rbx),
    # RIP or a stack address (rsp, and r13/r14/r15, set to rsp+0x10/+0x18 before the loops and not
    # written inside them); lea and nop access no memory. Neither the key bytes at entry+0..0x13
    # nor the key pointer the tree iterator returns in rax are read.
    reads = []
    for lo, hi in SCAN_LOOPS:
        for va in sorted(v for v in insns if lo <= v < hi):
            i = insns[va]
            _, written = i.regs_access()
            require(not {i.reg_name(r) for r in written} & {"r13", "r14", "r15"}, "stack base kept at %#x" % va)
            if i.mnemonic == "lea" or i.mnemonic.startswith("nop"):
                continue
            if any(op.type == capstone.x86.X86_OP_MEM and i.reg_name(op.mem.base) not in STACK_BASES
                   for op in i.operands):
                reads.append("%#x:%s" % (va, text(i)))
    rows.append("census\tscan_entry_reads\t%s" % " | ".join(reads))
    return rows


SCAN_LOOPS = ((0x4FC5190, 0x4FC5257), (0x4FC5490, 0x4FC5557))  # path A and path B scans
STACK_BASES = ("rbx", "rip", "rsp", "r13", "r14", "r15")


CLOSURE_CONTROLS = [
    ("flat_compare_key_dword", {0x4FC5202: 0x10}, 0x14),   # cmp [rcx+0x14] -> [rcx+0x10] (path A)
    ("tree_compare_key", {0x4FC51F2: 0x28}, 0x2A),         # cmp [rdx], ebp -> cmp [rax], ebp (path A)
    ("head_wrap_cmovb", {0x4FC50BE: 0x42}, 0x43),          # cmovae -> cmovb (path A)
    ("hit_stores_zero", {0x4FC5256: 0x00}, 0x01),          # mov r12b, 1 -> 0 (path A)
    ("path_b_flat_compare_key", {0x4FC5502: 0x10}, 0x14),  # path B copy of the flat compare
    ("writer_bit_ignored", {0x4FC4EC4: 0x10}, 0x08),       # and ecx, 8 -> and ecx, 0x10
    ("parked_unlock_test", {0x4FC5273: 0x02}, 0x12),       # cmp rax, 0x12 -> cmp rax, 2
]
ROUTE_CONTROLS = [
    ("builder_kind_0", {0x2AE16CD: 0x00}, 0x01),           # mov esi, 1 -> mov esi, 0
    ("block_on_select_je", {0x2AE18DA: 0x84}, 0x85),       # jne -> je
    ("ctor_mode_test_1", {0x2AF06DB: 0x01}, 0x02),         # cmp dl, 2 -> cmp dl, 1
]


def control_rows(img, vectors, route):
    rows = []
    for kind, controls, baseline, fn in (("closure", CLOSURE_CONTROLS, vectors, render),
                                         ("route", ROUTE_CONTROLS, route, route_rows)):
        for name, patch, original in controls:
            for va in patch:
                require(img.blob[img.offset(va)] == original, "control %s original byte" % name)
            try:
                got = fn(img, patch)
                changed = sum(1 for p, q in zip(got, baseline) if p != q) + abs(len(got) - len(baseline))
                require(changed > 0, "control %s changed nothing" % name)
                result = "changed %d/%d rows" % (changed, len(baseline))
            except (x.Halt, x.Panicked, x.EvidenceError, Mismatch) as error:
                result = "rejected: %s: %s" % (type(error).__name__, str(error)[:70])
            rows.append("%s\t%s\t%s\t%s" % (kind, name, ",".join("%#x=%02x" % kv for kv in patch.items()), result))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(blob).hexdigest() == SHA256, "target digest")
    img = x.Image(blob)
    vectors = render(img)
    route = route_rows(img)
    facts = static_rows(img) + census_rows(img) + route
    outputs = {"vectors.tsv": [HEADER] + vectors, "facts.tsv": facts,
               "controls.tsv": control_rows(img, vectors, route)}
    status = 0
    for name, rows in outputs.items():
        data = "\n".join(rows) + "\n"
        if args.write:
            (HERE / name).write_text(data)
        elif not (HERE / name).exists() or (HERE / name).read_text() != data:
            print("DIFF " + name)
            status = 1
    print("vectors %d, facts %d, controls %d" % (len(vectors), len(facts), len(outputs["controls.tsv"])))
    for row in route:
        print(row)
    print("FAIL" if status else ("WROTE" if args.write else "PASS"))
    return status


if __name__ == "__main__":
    sys.exit(main())
