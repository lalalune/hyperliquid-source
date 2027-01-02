#!/usr/bin/env python3
"""Replay the Bytes receivers in #3910's dependency slice. Static only."""
import argparse
import csv
from collections import Counter, defaultdict
from functools import lru_cache
import importlib.util
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = Path("research/work-items")
FP, DEP, ARC, EVM = (ROOT / ("RE-009-i3910-" + p) for p in
                     ("indirect-fp", "indirect-dep", "archive-receivers", "evm-receivers"))
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "360027885eec30a55402b7bbb4e4c2cbb3112d6ec3049cd98019bb5315f395c0"

sys.path[:0] = [str(p) for p in (EVM, ARC, FP, "tools")]
import proof as ep
import dispatch as ed
import guards
import visitors
import transfers
from flow import require, sha, via_rip, cs
from proof import EVEN, ODD, SHARED, STATIC, MUT, FREE

spec = importlib.util.spec_from_file_location("dep", DEP / "verify.py")
dep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dep)

TX_PC = (0x38, 0x210, 0xD3, 0x182, 0x2C9)
TAG_ARMS = (0x28, 0x19C, 0x52, 0xED, 0x22A)
NAMES = ("legacy", "EIP-2930", "EIP-1559", "EIP-4844", "EIP-7702")


def hx(n):
    return hex(n) if type(n) == int else n


def fingerprint(item):
    return sha(json.dumps(item, sort_keys=True, separators=(",", ":")).encode())


def layout(table):
    return {k: hex(table + delta) for k, delta in
            (("table", 0), ("buf", 8), ("len", 16), ("data", 24))}


class Local:
    """FDE with exact local predecessor edges, including the LSDA."""
    def __init__(self, b, a):
        self.b, self.a = b, a
        self.f = dep.Flow(SimpleNamespace(elf=b.image, decode=b.decode, read=b.read), a)
        self.edges = defaultdict(set)
        for pc, old in self.f.preds.items():
            for source in old:
                self.edges[source-a].add(pc-a)
        self.log = {}

    def at(self, off):
        i = self.f.ins[self.a + off]
        self.log[hex(off)] = dep.line(i)
        return i

    def check(self, pairs):
        for k, asm in pairs.items():
            i = self.at(k)
            require((i.mnemonic + " " + i.op_str).strip() == asm,
                    f"{i.address:#x} {i.mnemonic} {i.op_str}, expected {asm}")

    def branch(self, off, kind, dest):
        i = self.at(off)
        require(i.mnemonic == kind and self.b.dest(i) == self.a + dest,
                f"{i.address:#x} expected {kind} +{dest:x}")

    def call(self, off, dest=None, op="call"):
        i = self.at(off)
        got = self.b.dest(i)
        require(i.mnemonic == op and got is not None and (dest is None or dest == got),
                f"{i.address:#x} {op} to {hx(got)}, expected {hx(dest)}")
        return got

    def walk(self, start=0, omit=()):
        todo, seen = [start], set()
        while todo:
            cur = todo.pop()
            if cur not in seen:
                seen.add(cur)
                todo.extend(i for i in self.edges[cur] if (cur, i) not in omit)
        return seen

    def cut(self, pc, edge):
        require(edge[1] in self.edges[edge[0]] and pc in self.walk() and
                pc not in self.walk(omit=(edge,)), f"{self.a+pc:#x} missing edge guard {edge}")

    def site(self, off, base, disp, row):
        pc = self.a+off
        require(dep.classify(self.f, self.at(off), {}) == row, "receiver classification drift")
        i = self.f.definition(pc, "rax")
        require(dep.mem(i) == (base, disp), f"{pc:#x} table base")
        if base == "rbx":
            saved = self.f.definition(i.address, base)
            require(saved.op_str == "rbx, rdi" and self.f.defs(saved.address, "rdi") == {None},
                    "entry pointer")
        if base == "rdi" and disp > 0:
            require(self.f.defs(i.address, base) == {None}, "header base")


def tx(g, rows):
    a, f = g.a, g.f
    g.check({8: "mov rbx, rdi", 0xb: "mov rax, qword ptr [rdi]", 0xe: "cmp rax, 3",
             0x1f: "movsxd rax, dword ptr [rcx + rax*4]", 0x23: "add rax, rcx", 0x26: "jmp rax"})
    g.branch(0x12, "ja", TAG_ARMS[-1])
    switch = f.tables[a+0x26]
    require(tuple(int(x, 16)-a for x in switch["arms"]) == TAG_ARMS[:-1] and
            switch["guard"] == [hex(a+0xe), hex(a+0x12)], "wire tag switch")
    for tag, (arm, pc) in enumerate(zip(TAG_ARMS, TX_PC)):
        edge = (0x26 if tag < 4 else 0x12, arm)
        g.cut(pc, edge)
        require(g.walk(arm) & rows.keys() == {pc}, f"tag {tag} does not isolate exactly one drop")
        table = 0x30 if tag else 0x20
        g.site(pc, "rbx", table, rows[pc])
        g.check({pc+3: f"mov eax, dword ptr [rbx + {STATES[tag]:#x}]"})
        yield pc, dict(role="transaction_input", base="signed envelope", offsets=layout(table),
                       tag=tag, cache_state=hex(STATES[tag]), variant=NAMES[tag], unsigned_guard=str(tag) if tag < 4 else ">3",
                       entry_edge=list(map(hex, edge)), switch=switch["base"])
    g.log["switch"] = switch


BODY = {0xb: "mov rbx, rdi", 0xe: "mov r15, qword ptr [rdi + 8]",
        0x12: "mov r13, qword ptr [rdi + 0x10]", 0x16: "inc r13", 0x19: "mov rdi, r15",
        0x20: "cmp r13, 1", 0x26: "lea r12, [rdi + 0x150]", 0x2d: "dec r13",
        0x35: "mov rdi, r12", 0x42: "imul rsi, rax, 0x150",
        0x54: "mov r15, qword ptr [rbx + 0x20]", 0x58: "mov r13, qword ptr [rbx + 0x28]",
        0x5c: "lea rdi, [r15 + 0x58]", 0x60: "inc r13", 0x70: "cmp r13, 1",
        0x82: "lea r12, [rdi + 0x300]", 0x89: "dec r13", 0x8f: "mov rdi, r12",
        0x94: "mov rax, qword ptr [rbx + 0x18]", 0x9d: "shl rax, 8",
        0xa1: "lea rsi, [rax + rax*2]"}


def body(g, rows):
    g.check(BODY)
    g.check({0xef: "mov r14, rax", 0x100: "dec r13", 0x105: "lea rbp, [r12 + 0x300]",
             0x11c: "mov rdi, r12", 0x122: "mov r12, rbp"})
    for args in [(0x24, "je", 0x3a), (0x38, "jmp", 0x20), (0x74, "je", 0x94),
                 (0x92, "jmp", 0x70), (0x103, "je", 0x127), (0x125, "jmp", 0x100)]:
        g.branch(*args)
    tx_drop = g.call(0x30)
    g.call(0x160, tx_drop)
    g.call(0x4e, FREE)
    g.call(0xaa, FREE)
    g.cut(0x8c, (0x74, 0x76))
    g.cut(0x8c, (0x58, 0x5c))
    g.cut(0x11f, (0x8c, 0xef))
    g.cut(0x11f, (0x103, 0x105))
    require((0x8c, 3, 0xef, 0) in g.b.image.frame(g.a)["sites"], "protected Bytes drop")
    for pc, base in [(0x8c, "rdi"), (0x11f, "r12")]:
        g.site(pc, base, -24, rows[pc])
        yield pc, dict(role="ommer_extra_data" if pc == 0x8c else "ommer_unwind",
                       base="*(body+0x20) + 0x300*j", offsets=layout(0x40),
                       tx_drop=hex(tx_drop), count="body+0x28",
                       guard=("0 <= j < count" if pc == 0x8c else
                              "0 <= i < j < count, +0x8c unwound at i via +0xef"))


def header(g, n, rows):
    pc, child, cleanup = {80: (0x17, 0x2b, 0x3d), 620: (0x1e, 0x28, 0x22c),
                          696: (0x20, 0x2a, 0x232), 792: (0x55, 0x5f, 0x28c)}[n]
    prefix = 8 if g.a == 0x26b51d0 else 0
    g.site(pc, "rbx" if n == 792 else "rdi", 0x40+prefix, rows[pc])
    if n == 792:
        g.check({0x10: "cmp dword ptr [rdi], 2"})
        g.branch(0x13, "jne", 0x45)
        g.cut(pc, (0x13, 0x45))
    if n == 80:
        g.check({0x1a: "add rbx, 0x330", 0x21: "mov rdi, rbx"})
    else:
        g.check({pc+3: f"lea rdi, [rbx + {0x330+prefix:#x}]"})
    dest = g.call(child, op="jmp" if n == 80 else "call")
    g.call(cleanup, dest)
    Local(g.b, dest).check(BODY)
    if n == 620:
        g.call(0x65, 0x5b4df60)
    yield pc, dict(role="header_extra_data", base="entry", offsets=layout(0x40+prefix),
                   block_prefix=hex(prefix), body_at=hex(0x330+prefix), body_drop=hex(dest),
                   guard="u32 tag != 2" if n == 792 else "entry")


def logs(g, rows):
    g.check({0xe: "mov r12, qword ptr [rdi + 0x10]", 0x12: "test r12, r12",
             0x1b: "mov rbp, qword ptr [rdi + 8]", 0x29: "xor r15d, r15d", 0x40: "inc r15",
             0x4d: "cmp r15, r12", 0x56: "lea r14, [r15 + r15*8]", 0x5a: "shl r14, 5",
             0x5e: "add r14, rbp", 0x61: "mov rdi, r14", 0x69: "xor eax, eax",
             0x6b: "cmp rax, qword ptr [r14 + 0xe0]", 0x74: "mov r12, qword ptr [r14 + 0xe8]",
             0x7b: "mov rbp, qword ptr [r14 + 0xf0]", 0x82: "inc rbp", 0xa4: "add r12, 0x50",
             0xa8: "dec rbp", 0xae: "cmp rbp, 1", 0xb4: "mov rsi, qword ptr [r12]"})
    g.branch(0x15, "je", 0x106)
    g.branch(0x72, "jo", 0x40)
    g.branch(0xb2, "je", 0xd0)
    g.branch(0xbb, "je", 0x90)
    g.cut(0xab, (0x15, 0x1b))
    g.cut(0xab, (0x72, 0x74))
    g.cut(0xab, (0xb2, 0xb4))
    g.site(0xab, "r12", 0x18, rows[0xab])
    yield 0xab, dict(role="receipt_log_data", base="*(element+0xe8) + 0x50*j",
                     element="*(entry+8) + 0x120*i", offsets=layout(0x18),
                     first_drop=hex(g.call(0x64)),
                     guard="0 <= i < *(entry+16), *(element+0xe0) != 1<<63, 0 <= j < *(element+0xf0)")


def receivers(b):
    raw = (DEP / "records.json").read_bytes()
    require(sha(raw) == PRIOR, "wrong dependency snapshot")
    prior = json.loads(raw)
    require(prior["target_sha256"] == TARGET == ep.TARGET, "node #115 identity")
    groups = defaultdict(dict)
    for row in prior["sites"]:
        if (row["mechanism"], row["classification"]) == ("bytes_drop", "dynamic"):
            a, pc = (int(row[k], 16) for k in ("start", "pc"))
            require(pc-a not in groups[a], "duplicate dependency PC")
            groups[a][pc-a] = row
    parents = []
    for p, n in ((ARC / "sites.tsv", 4), (EVM / "bounds.tsv", 9)):
        with p.open() as file:
            seen = {int(x["pc"], 16) for x in csv.DictReader(file, delimiter="\t")}
        require(len(seen) == n, f"{p} prior PC count")
        parents += sorted(seen)
    windows = {int(k, 16): (int(e, 16), d, uid, sig) for k, e, d, uid, sig in prior["functions"]}
    proofs, sites = {}, []
    for a, rows in sorted(groups.items()):
        end, d, uid, sig = windows[a]
        require(b.image.fdes[a]["end"] == end and sha(b.image.body(a, end-a)) == sig,
                f"FDE extent/hash at {a:#x}")
        g, n = Local(b, a), end-a
        cases = dict(tx(g, rows) if n == 1056 else body(g, rows) if n in (429, 446)
                     else logs(g, rows) if n == 431 else header(g, n, rows))
        require(cases.keys() == rows.keys(), "receiver coverage")
        proofs[hex(a)] = dict(id=uid, owner=d, checks=g.log, lsda=b.image.frame(a)["sites"])
        for off, prior_row in sorted(rows.items()):
            sites.append(dict(**prior_row, receiver=cases[off]))
    unique = {int(site["pc"], 16) for site in sites}
    require(len(unique) == len(sites) == 92 and len(groups) == 44 and
            len(set(parents)) == 13 and unique.isdisjoint(parents), "PC partition")
    return sites, proofs, list(map(hex, sorted(parents)))


def refer(g, off, reg, table):
    i = g.at(off)
    slot = via_rip(i)
    require(i.op_str.startswith(reg + ", ") and
            ((i.mnemonic == "lea" and slot == table) or
             (i.mnemonic == "mov" and g.b.rela[slot] == (8, table))), "table materialization")


def from_vec(b):
    g = Local(b, 0x161cc70)
    g.check({8: "mov rbx, rdi", 0xb: "mov r15, qword ptr [rsi]",
             0xe: "mov r14, qword ptr [rsi + 8]", 0x12: "mov r12, qword ptr [rsi + 0x10]",
             0x16: "cmp r12, r15", 0x1b: "test r12, r12", 0x20: "test r14b, 1",
             0x26: "mov qword ptr [rbx + 8], r14", 0x2a: "or r14, 1",
             0x2e: "mov qword ptr [rbx + 0x10], r12", 0x32: "mov qword ptr [rbx + 0x18], r14",
             0x3f: "mov edi, 0x18", 0x4a: "test rax, rax", 0x4f: "mov qword ptr [rax], r14",
             0x52: "mov qword ptr [rax + 8], r15", 0x56: "mov qword ptr [rax + 0x10], 1",
             0x5e: "mov qword ptr [rbx + 8], r14", 0x62: "mov qword ptr [rbx + 0x10], r12",
             0x66: "mov qword ptr [rbx + 0x18], rax", 0x73: "mov qword ptr [rbx + 8], 1",
             0x7b: "xorps xmm0, xmm0", 0x7e: "movups xmmword ptr [rbx + 0x10], xmm0",
             0x8b: "mov qword ptr [rbx + 8], r14", 0x8f: "mov qword ptr [rbx + 0x10], r12",
             0x93: "mov qword ptr [rbx + 0x18], r14", 0x9e: "mov qword ptr [rbx], rax",
             0xa1: "mov rax, rbx", 0xaf: "ret"})
    for off, op, dst in [(0x19, "jne", 0x3f), (0x1e, "je", 0x73), (0x24, "jne", 0x8b),
                         (0x4d, "je", 0xb0)]:
        g.branch(off, op, dst)
    g.call(0x44, ep.MALLOC)
    for k, t in [(0x36, EVEN), (0x6a, SHARED), (0x82, STATIC), (0x97, ODD)]:
        refer(g, k, "rax", t)
    require(g.f.defs(g.a+0x9e, "rax") == {g.a+x for x in (0x36, 0x6a, 0x82, 0x97)},
            "all From<Vec> return table definitions")
    return g.log


def splits(b):
    a, z = Local(b, 0x161c9d0), Local(b, 0x161cb20)
    for g, change, zero, clone, static_ret, static_self, call in [
            (a, 0x43, 0xa5, 0x6a, 0xb4, 0x2d, 0x50), (z, 0x35, 0xa4, 0x60, 0x26, 0xba, 0x46)]:
        g.check({0xe: "mov rcx, qword ptr [rsi + 0x10]", 0x12: "cmp rdx, rcx",
                 change: "test rdx, rdx", change+5: "cmp rdx, rcx",
                 call: "lea rax, [rsi + 0x18]", call+4: "mov r9, qword ptr [rsi]",
                 call+7: "mov r8, qword ptr [rsi + 8]", call+11: "mov rdi, rsp",
                 call+17: "mov rsi, rax", call+23: "mov rdx, r8", clone: "call qword ptr [r9]"})
        g.branch(0x15, "jne", change)
        g.branch(change+3, "je", zero)
        g.branch(change+8, "ja", 0xcb if g == a else 0xdb)
        g.cut(clone, (0x15, change))
        g.cut(clone, (change+3, change+5))
        refer(g, static_ret, "rax", STATIC)
        refer(g, static_self, "rcx" if g == a else "rdx", STATIC)
    a.check({0x1b: "add rdx, qword ptr [rsi + 8]", 0x1f: "movups xmm0, xmmword ptr [rsi]",
             0x22: "movups xmm1, xmmword ptr [rsi + 0x10]", 0x26: "movups xmmword ptr [rdi + 0x10], xmm1",
             0x2a: "movups xmmword ptr [rdi], xmm0", 0x34: "mov qword ptr [rsi], rcx",
             0x37: "mov qword ptr [rsi + 8], rdx", 0x3b: "xorps xmm0, xmm0",
             0x3e: "movups xmmword ptr [rax], xmm0", 0x5e: "mov r14, rsi", 0x64: "mov r15, rdx",
             0x6d: "mov rdx, qword ptr [r14 + 0x10]", 0x71: "sub rdx, r15",
             0x7a: "mov qword ptr [r14 + 0x10], rdx", 0x7e: "add qword ptr [r14 + 8], r15",
             0x82: "mov qword ptr [rsp + 0x10], r15", 0x87: "movups xmm0, xmmword ptr [rsp]",
             0x8e: "movups xmmword ptr [rbx], xmm0", 0x9f: "mov qword ptr [rbx + 0x18], rax",
             0xb0: "movups xmmword ptr [rdi + 0x10], xmm0", 0xbb: "mov qword ptr [rdi], rax"})
    z.check({0x17: "add rdx, qword ptr [rsi + 8]", 0x1b: "mov qword ptr [rdi + 8], rdx",
             0x1f: "xorps xmm0, xmm0", 0x22: "movups xmmword ptr [rdi + 0x10], xmm0",
             0x2d: "mov qword ptr [rdi], rax", 0x54: "mov r15, rsi", 0x5a: "mov rbx, rdx",
             0x63: "mov rax, rbx", 0x66: "mov qword ptr [r15 + 0x10], rbx",
             0x6a: "mov rbx, qword ptr [rsp + 0x10]", 0x6f: "mov rcx, rbx", 0x72: "sub rcx, rax",
             0x7b: "mov qword ptr [rsp + 0x10], rcx", 0x80: "add qword ptr [rsp + 8], rax",
             0x85: "movups xmm0, xmmword ptr [rsp]", 0x8c: "movups xmmword ptr [r14], xmm0",
             0x9e: "mov qword ptr [r14 + 0x18], rax", 0xac: "movups xmm0, xmmword ptr [rsi + 0x10]",
             0xb0: "movups xmmword ptr [rdi + 0x10], xmm0", 0xb4: "movups xmm0, xmmword ptr [rsi]",
             0xb7: "movups xmmword ptr [rdi], xmm0", 0xc1: "mov qword ptr [rsi], rdx",
             0xcb: "movups xmmword ptr [rax], xmm0"})
    # Independent in-image example of *both* operations and both following drop receivers.
    c = Local(b, 0x179d460)
    c.check({0x31: "mov r15, qword ptr [rdx + 0x10]", 0x40: "mov rcx, qword ptr [rdx + 8]",
             0x44: "movzx ecx, byte ptr [rcx]", 0x4b: "movzx r12d, cl", 0x4f: "cmp r15, r12",
             0x58: "lea rdi, [rsp + 0x18]", 0x5d: "mov rsi, rdx", 0x60: "mov edx, 1",
             0x65: "mov qword ptr [rsp + 0x10], rsi", 0x87: "not r12", 0x8a: "add r15, r12",
             0x8d: "lea rdi, [rsp + 0x18]", 0x92: "mov rsi, qword ptr [rsp + 0x10]",
             0x97: "mov rdx, r15"})
    c.branch(0x52, "jbe", 0xf3)
    c.call(0x6a, a.a)
    c.call(0x9a, z.a)
    for k in [0x70, 0xa0]:
        c.check({k: "mov rax, qword ptr [rsp + 0x18]", k+5: "mov rsi, qword ptr [rsp + 0x20]",
                 k+10: "lea rdi, [rsp + 0x30]", k+15: "mov rdx, qword ptr [rsp + 0x28]",
                 k+20: "call qword ptr [rax + 0x20]"})
    return {hex(g.a): g.log for g in (a, z, c)}


def borrowed(b, statics):
    # The same FDE passes a prebuilt nonempty static descriptor and an owned
    # exact-capacity allocation to the same downstream routine via two paths.
    a, tab, ptr = 0x63f7a48, 0x63f7a20, 0x45b845
    require(tab in statics and b.rela[a] == (8, tab) and b.rela[a+8] == (8, ptr) and
            not {a+16, a+24} & b.rela.keys() and
            b.read(".data.rel.ro", a+16, 16) == struct.pack("<QQ", 1, 0) and
            b.read(".rodata", ptr, 1) == b"0", "one-byte read-only static descriptor")
    g = Local(b, 0x1463900)
    for off, address in ((0x13c, a+16), (0x14b, a)):
        i = g.at(off)
        require(i.mnemonic == "movups" and i.op_str.startswith("xmm0, ") and
                via_rip(i) == address, "static source")
    g.check({0x143: "movaps xmmword ptr [rsp + 0x90], xmm0",
             0x152: "movaps xmmword ptr [rsp + 0x80], xmm0",
             0x264: "mov qword ptr [rsp + 0x68], r14", 0x269: "mov qword ptr [rsp + 0x70], rax",
             0x26e: "mov rdi, rax", 0x271: "mov rsi, r15", 0x274: "mov rdx, r14",
             0x27d: "mov qword ptr [rsp + 0x78], r14", 0x282: "lea rdi, [rsp + 0x40]",
             0x287: "lea rsi, [rsp + 0x68]", 0x297: "movups xmm0, xmmword ptr [rsp + 0x40]",
             0x29c: "movups xmm1, xmmword ptr [rsp + 0x50]",
             0x2a1: "movaps xmmword ptr [rsp + 0x80], xmm0",
             0x2a9: "movaps xmmword ptr [rsp + 0x90], xmm1", 0x2e0: "lea rcx, [rsp + 0x80]"})
    g.branch(0x15a, "jmp", 0x2be)
    g.call(0x255, ep.MALLOC)
    g.call(0x277, "memcpy")
    g.call(0x28c, 0x161cc70)
    g.call(0x2eb, 0x1463d00)
    return dict(descriptor=hex(a), table=hex(tab), buf=hex(ptr), length=1, data=0,
                static_drop=statics[tab]["drop"], checks=g.log)


def guarded_drops(b, tables):
    # ed.drop_paths checks loads of the indirect deallocator and refcount operations.
    proved = ed.drop_paths(b, tables)
    bounds = {SHARED: [(0x19, "js", 0x48)], MUT: [],
              ODD: [(0x1e, "js", 0x88), (0x38, "jb", 0x56), (0x3a, "js", 0x63)],
              EVEN: [(0x1e, "js", 0x9f), (0x4f, "jb", 0x6d), (0x51, "js", 0x7a)]}
    offsets = {SHARED: [0x27, 0x3e], ODD: [0x25, 0x48],
               EVEN: [0x2c, 0x43, 0x5f], MUT: [0x1d, 0x2e]}
    facts = {}
    for t, checks in bounds.items():
        a = int(tables[hex(t)]["drop"], 16)
        g = Local(b, a)
        if t != MUT:
            off = 0x12 if t == SHARED else 0x17
            g.check({off: "mov rsi, qword ptr [rbx + 8]", off+4: "test rsi, rsi"})
        for k, op, dest in checks:
            g.branch(k, op, dest)
        # Normal edges under valid capacity and slice arithmetic. The caller's
        # +0x8c -> LSDA edge is kept in the receiver proof above.
        removed = [(k, dest) for k, _, dest in checks]
        for lo, size, landing, _ in b.image.frame(a)["sites"] or []:
            if landing:
                removed.extend((i.address-a, landing) for i in g.f.seq
                               if i.mnemonic == "call" and lo <= i.address-a < lo+size)
        reachable = g.walk(omit=removed)
        exits = sorted(off for off in reachable if g.f.ins[a+off].mnemonic == "call" or
                       (g.f.ins[a+off].mnemonic == "jmp" and not g.edges[off]))
        require(exits == offsets[t], f"unexpected calls before release {a:#x}")
        facts[hex(t)] = dict(checks=g.log, valid_release=[dep.line(g.at(k)) for k in exits],
                             deallocator=hex(FREE))
    return dict(shared_check=fingerprint(proved), paths=facts)


def archive(b):
    graphs = {}

    def graph(a):
        if a not in graphs:
            graphs[a] = guards.Normal(b, a)
        return graphs[a]

    # Replay the original producer and first-party proof, not a cached set of targets.
    families = visitors.dispatch(graph)
    for fn in (transfers.header, transfers.sealed, transfers.block, transfers.wrapped,
               transfers.admit, transfers.borrowed_hash, transfers.outer):
        fn(graph)
    previous = {hex(a): fingerprint(g.metadata()) for a, g in sorted(graphs.items())}
    before = {a: len(g.proof) for a, g in graphs.items()}

    # Wire body -> converted body, next to the 0x300-byte header. The 24-byte
    # ommers Vec is moved in three pieces across the two 16-byte stores.
    c = graph(0x176cc20)
    c.ops({0x10: "mov r14, rsi", 0x13: "mov rbx, rdi", 0x37: "lea r15, [r14 + 0x338]",
           0x84: "mov rcx, qword ptr [r15 + 0x10]", 0x88: "mov qword ptr [rsp + 0x28], rcx",
           0x8d: "movups xmm0, xmmword ptr [r15]", 0x91: "movups xmmword ptr [rsp + 0x18], xmm0",
           0x14a: "movaps xmm1, xmmword ptr [rsp + 0x10]", 0x14f: "movaps xmm2, xmmword ptr [rsp + 0x20]",
           0x160: "movups xmmword ptr [rbx + 0x340], xmm1", 0x167: "movups xmmword ptr [rbx + 0x350], xmm2",
           0x1e4: "mov rdi, rsp"})
    c.origins(0x84, "r15", 0x37)
    c.origins(0x8d, "r15", 0x37)
    c.origins(0x167, "rbx", "rdi")
    c.call(0x78, 0x176ef00)
    for src, dst, field in [(0x88, 0x14f, 0x28), (0x91, 0x14a, 0x18), (0x91, 0x14f, 0x20)]:
        c.cut(dst, src)
        c.stable(src, dst, field, 8)
    c.call(0x1e7, 0x176bde0)
    c.cut(0x1b4, 0x110)
    require(0x1b4 not in c.walk(exclude={(0x110, 0x1a7)}) and
            (0x1a7, 18, 0x1be, 0) in b.image.frame(c.start)["sites"], "cold tag contradiction")

    g = graph(0x41d5d90)
    g.ops({0x18b: "cmp qword ptr [rsp + 0x428], 0", 0x202: "lea r14, [rsp + 0x400]",
           0x22d: "mov rdi, r14", 0x30e: "mov rdi, r14", 0x321: "lea rdi, [rsp + 0xd0]"})
    g.branch(0x194, "jne", 0x1f5)
    for k in (0x230, 0x311):
        g.call(k, 0x4231a30)
    g.call(0x329, 0x4232010)
    g.cut(0x2df, 0x18b)
    g.cut(0x2df, exclude={(0x194, 0x196)})
    g.cut(0x230, 0x22a)
    g.stable(0x15, 0x18b, 0x428, 8, exclude={(0x27, 0x2f1)})
    g.stable(0x18b, 0x2df, 0x428, 8)
    g.stable(0x194, 0x230, 0x420, 16)
    require(0x230 in g.walk(0x1f5) and 0x2df not in g.walk(0x1f5) and
            (0x22a, 3, 0x30b, 0) in b.image.frame(g.start)["sites"], "admission exits")

    # Existing producer proof tracks the four header words to the local drop.
    # Extend it to the ommers count that those calls' following body drop uses,
    # and to the unsuccessful outer sequence with an accepted inner block.
    q = graph(0x1968f20)
    q.ops({0xe66: "lea rdi, [rsp + 0x10b0]", 0x2676: "lea rdi, [rsp + 0x1bd0]",
           0x286f: "lea rdi, [rsp + 0x10b0]", 0x24fe: "lea rdi, [rsp + 0x230]",
           0x2c46: "lea rdi, [rsp + 0x230]", 0x24d1: "test ebp, ebp", 0x24d9: "sub r12d, ebp"})
    q.branch(0x24d3, "je", 0x2932)
    q.branch(0x24dc, "jb", 0x2c34)
    for k in (0xe6e, 0x267e, 0x2877):
        q.call(k, 0x188f050)
    for k in (0x2506, 0x2c4e):
        q.call(k, 0x18a49a0)
    for src, dst, at in [(0x4ce, 0x4f7, 0x10e0), (0x4f7, 0x150c, 0x968),
                         (0x150c, 0x267e, 0x1bf8), (0xc75, 0xd94, 0x590),
                         (0xd94, 0xe33, 0xcf8), (0xe33, 0xefe, 0x1bf8),
                         (0xefe, 0x2877, 0x10d8)]:
        q.stable(src, dst, at, 8)
    q.cut(0x267e, 0x2673)
    q.cut(0x2877, 0x286c)
    require(0xe6e not in q.walk(exclude={(0xe41, 0xe43)}), "duplicate tag fallthrough")
    q.copy(0x23cc, 0x378, 0xd80, 0x18a0)
    q.copy(0x2443, 0x3c8, 0x1150, 0xd80)
    q.copy(0x249f, 0x3b8, 0x258, 0x1178)
    for src, dst, at in [(0x150c, 0x23cc, 0x18a0), (0x23cc, 0x2443, 0xd80),
                         (0x2443, 0x249f, 0x1150), (0x249f, 0x2506, 0x230)]:
        q.cut(dst, src)
        q.stable(src, dst, at+0x40, 32)
        q.stable(src, dst, at+0x358, 8)
    q.cut(0x2506, 0x4ce)
    q.cut(0x2506, 0x4f7)
    q.copy(0x2947, 0x3e0, 0x9a0, 0x230)
    q.copy(0x1616, 0x3e0, "rdi", 0x1150, 0x9a0)
    q.stable(0x249f, 0x2947, 0x270, 32)
    q.stable(0x2947, 0x1616, 0x9e0, 32)

    # A second cleanup is the 0x3e8 (height, block) row iff capacity growth
    # unwinds. The unwind edge is real. Its feasibility remains a condition.
    w = graph(0x26985d0)
    w.call(0x48, q.start)
    w.ops({0x3c: "lea rdi, [rsp + 0x78]", 0x4d: "cmp dword ptr [rsp + 0x78], 2"})
    w.branch(0x52, "jne", 0x10f)
    w.copy(0x11c, 0x3e0, "rdi", 0x78)
    w.stable(0x48, 0x11c, 0xb8, 32)
    r = graph(0x2698000)
    r.ops({0x32c: "lea rdi, [rsp + 0x4f8]", 0x33c: "mov r13, qword ptr [rsp + 0x4f8]",
           0x344: "cmp r13, 2", 0x3a7: "mov qword ptr [rsp + 0x110], r15",
           0x3af: "mov qword ptr [rsp + 0x118], r13", 0x3bc: "cmp r15, qword ptr [rsp + 0x28]",
           0x3c3: "lea rdi, [rsp + 0x28]", 0x3d3: "imul rdi, r15, 0x3e8",
           0x3dd: "mov edx, 0x3e8", 0x3e2: "lea rsi, [rsp + 0x110]", 0x4f0: "lea rdi, [rsp + 0x110]"})
    r.call(0x337, w.start)
    r.branch(0x348, "jne", 0x38c)
    r.copy(0x3a1, 0x3d8, 0x120, 0x500)
    r.branch(0x3c1, "jne", 0x3ce)
    r.call(0x3c8, 0x5963570)
    r.call(0x3ea, "memcpy")
    r.call(0x4f8, 0x26b51d0)
    r.stable(0x337, 0x3a1, 0x538, 32)
    r.stable(0x3a1, 0x3c8, 0x158, 32)
    j = Local(b, r.start)
    j.cut(0x3c8, (0x348, 0x38c))
    j.cut(0x4f8, (0x3c8, 0x4ed))
    require(0x4f8 not in r.ordinary, "exceptional pair cleanup")

    # Moving a successfully decoded Header into the ommers Vec.
    m = graph(0x2685d50)
    m.ops({0x65: "lea rbx, [rsp + 0x640]", 0x80: "lea rdi, [r13*2]", 0x88: "add rdi, r13",
           0x8b: "shl rdi, 8", 0x8f: "add rdi, qword ptr [rsp + 8]", 0x94: "mov edx, 0x300",
           0x99: "lea rsi, [rsp + 0x40]", 0x9e: "call r12", 0xa1: "inc r13",
           0xa4: "mov qword ptr [rsp + 0x10], r13", 0xb6: "lea rdi, [rsp + 0x638]",
           0xc8: "mov r13, qword ptr [rsp + 0x638]", 0xe1: "cmp r13, 2",
           0x11d: "mov qword ptr [rsp + 0x40], r13", 0x137: "mov r13, qword ptr [rsp + 0x10]"})
    m.call(0xc3, 0x1a9ef20)
    m.branch(0xe5, "je", 0x195)
    m.origins(0x9e, "r12", 0x6f)
    require(b.rela[via_rip(m.at(0x6f))] == (6, "memcpy"), "ommer append")
    m.copy(0x100, 0x2d8, 0x360, 0x660)
    m.copy(0x134, 0x2f8, 0x48, 0x340)
    for src, dst, at in [(0xc3, 0x100, 0x678), (0x100, 0x134, 0x378), (0x134, 0x9e, 0x80)]:
        m.cut(dst, src)
        m.stable(src, dst, at, 32)
    return dict(visitor_dispatch=fingerprint(families), reused=previous,
                additional={hex(a): g.proof[before.get(a, 0):] for a, g in sorted(graphs.items())
                            if len(g.proof) > before.get(a, 0)})


# For a valid signed payload, the converter is an exhaustive enum switch.
# Its selector register is reused before the actual jump. The normal archive
# visitor helper only handles adjacent table instructions.
CONVERTER = 0x176d6c0
ENUM = 0x22dbf20
WIRE = [
    (0x19db850, 0x43c, 0x1558, 0x4a, 0x1ac),
    (0x1939560, 0x430, 0x1a98, 0x164, 0x1be),
    (0x1b80670, 0x7fa, 0x1c7a, 0x101, 0x119),
    (0x1b11530, 0x5f8, 0x259b, 0x131, 0x14c),
    (0x1bf4160, 0xa5c, 0x22f1, 0xc7, 0xe6),
]
# table arm, first and cold copy, second, optional third, final, tag store
MOVES = [
    (0x9f, 0x1c0, 0x116d, 0x239, 0x2b5, 0x2e1, 0x351),
    (0xd1f, 0xe55, 0x120a, 0xece, 0xf4a, 0xf76, 0xfeb),
    (0x742, 0x87b, 0x1033, 0x8f4, 0x970, 0x99c, 0xa11),
    (0xa1d, 0xb8c, 0x10d0, 0xbfb, None, 0xc95, 0xd13),
    (0x359, 0x5a0, 0x12a7, 0x619, 0x695, 0x6c1, 0x736),
]
SIZES = [0x90, 0xa0, 0xb0, 0xd0, 0xc0]
STATES = [0x108, 0x118, 0x128, 0x148, 0x138]


class Signed(guards.Normal):
    def read_tables(self):
        lea, jmp, base, arms = {
            CONVERTER: (0x5c, 0x9d, 0x481548, [x[0] for x in MOVES]),
            ENUM: (0x32, 0x40, 0x5e9648, [0x42, 0x159, 0xf6, 0x126, 0xbc])
        }[self.start]
        raw = self.binary.read(".rodata", base, 20)
        dests = [base+d for d in struct.unpack("<5i", raw)]
        require(dests == [self.start+k for k in arms] and via_rip(self.at(lea)) == base and
                all(pc in self.ins for pc in dests), "signed dispatch")
        return {self.start+jmp: dict(lea=self.start+lea, base=base, entries=dests, digest=sha(raw))}

    def __init__(self, b, a):
        guards.Flow.__init__(self, b, a)
        self.ordinary = self.walk()
        self.proof = []
        self.returns = sorted(k for k in self.ordinary if self.at(k).mnemonic == "ret")
        js = [i.address for i in self.code if i.mnemonic == "jmp" and i.operands[0].type == cs.CS_OP_REG]
        require(js == list(self.tables), "unexpected register jump")
        if a == CONVERTER:
            self.ops({0x1d: "mov rax, qword ptr [rsi]", 0x63: "movsxd rdx, dword ptr [rcx + rax*4]",
                      0x67: "add rdx, rcx", 0x9d: "jmp rdx"})
            self.origins(0x63, "rax", 0x1d)
            self.origins(0x63, "rcx", 0x5c)
            self.origins(0x67, "rdx", 0x63)
            self.origins(0x9d, "rdx", 0x67)
        else:
            self.ops({0x23: "movzx eax, byte ptr [rsp + 1]", 0x28: "cmp cl, 9",
                      0x2d: "movzx eax, al", 0x30: "mov eax, eax",
                      0x39: "movsxd rax, dword ptr [rcx + rax*4]",
                      0x3d: "add rax, rcx", 0x40: "jmp rax", 0x189: "mov qword ptr [rbx], rax"})
            self.branch(0x2b, "jne", 0x73)
            self.origins(0x39, "rcx", 0x32)


def signed(b):
    e, g = Signed(b, ENUM), Signed(b, CONVERTER)
    g.ops({0x11: "mov qword ptr [rsp + 0x48], rdi", 0x28: "lea rbp, [rsi + 0x20]",
           0x2c: "mov rcx, qword ptr [rsi + 0x48]", 0x30: "mov qword ptr [rsp + 0x38], rcx",
           0x35: "mov rcx, qword ptr [rsi + 0x40]", 0x39: "mov qword ptr [rsp + 8], rcx",
           0x9f: "movaps xmm0, xmmword ptr [rbp]", 0xa3: "movaps xmm1, xmmword ptr [rbp + 0x10]",
           0xa7: "movaps xmmword ptr [rsp + 0xd0], xmm1", 0xaf: "movaps xmmword ptr [rsp + 0xc0], xmm0",
           0x3b2: "mov qword ptr [rsp + 0x388], rsi", 0x419: "mov rax, qword ptr [rsp + 0x388]",
           0x34e: "xorps xmm0, xmm0", 0x351: "movaps xmmword ptr [rbx], xmm0"})
    g.origins(0x11, "rdi", "rdi")
    g.origins(0x1d, "rsi", "rsi")
    g.origins(0x9f, "rbp", 0x28)
    g.origins(0x3b2, "rsi", "rsi")
    g.stable(0x3b2, 0x419, 0x388, 8)
    g.call(0x414, 0x176ed40)
    e.ops({0xf: "mov rbx, rdi"})
    for t, (arm, x, y, z, k, w, tag) in enumerate(MOVES):
        n, delta = SIZES[t], 0x20 if t else 0x10
        visitor, _, _, call, copied = WIRE[t]
        e.call(call, visitor)
        e.ops({call+5: "lea rdi, [rbx + 0x10]", copied-8: "mov rsi, rsp",
               copied-5: f"mov edx, {n:#x}", copied+6: f"mov eax, {t}" if t else "xor eax, eax"})
        e.call(copied, "memcpy")
        e.cut(copied, call)
        require({j for *_, j in WIRE} & e.walk(e.tables[ENUM+0x40]["entries"][t]-ENUM) == {copied},
                "variant isolation")
        if t:
            load, store, lo, hi, reg, simd = {
                1: (0xd2f, 0xd46, 0xd63, 0xd70, "rax", "xmm1"),
                2: (0x758, 0x76c, 0x789, 0x796, "rax", "xmm2"),
                3: (0xa69, 0xa75, 0xa92, 0xa9f, "rax", "xmm1"),
                4: (0x421, 0x425, 0x43f, 0x432, "rcx", "xmm0"),
            }[t]
            base = "rax" if t == 4 else "rsi"
            g.ops({load: f"movaps {simd}, xmmword ptr [{base} + 0x30]",
                   store: f"movaps xmmword ptr [rsp + 0xd0], {simd}",
                   lo-5: f"mov {reg}, qword ptr [rsp + 8]", hi-5: f"mov {reg}, qword ptr [rsp + 0x38]",
                   lo: f"mov qword ptr [rsp + 0xe0], {reg}", hi: f"mov qword ptr [rsp + 0xe8], {reg}",
                   tag: f"mov qword ptr [rbx], {t}"})
            g.origins(load, base, 0x419 if t == 4 else "rsi")
            g.origins(store, simd, load)
            g.stable(0x39, lo-5, 8, 8)
            g.stable(0x30, hi-5, 0x38, 8)
            pieces = [(store, 16, 0), (lo, 8, 16), (hi, 8, 24)]
        else:
            pieces = [(0xaf, 16, 0), (0xa7, 16, 16)]
        for first in (x, y):
            g.copy(first, n, 0x1f0, 0xb0)
            for src, size, offset in pieces:
                g.cut(first, src)
                g.stable(src, first, 0xb0+delta+offset, size)
            g.stable(first, z, 0x1f0+delta, 32)
        g.copy(z, n, 0x390, 0x1f0)
        g.cut(z, x, y)
        g.stable(z, k or w, 0x390+delta, 32)
        if k is not None:
            g.copy(k, n, 0x1f0, 0x390)
            g.stable(k, w, 0x1f0+delta, 32)
            g.cut(w, k)
        g.cut(w, z)
        g.cut(tag, w)
        g.cut(w, arm)
        g.copy(w, n, None, 0x1f0 if k else 0x390)
        # _origin treats LEAs through a spill as unknown. Check this final
        # destination explicitly, including the unmodified sret pointer.
        g.ops({w-0x16: "mov rbx, qword ptr [rsp + 0x48]", w-0x11: "lea rdi, [rbx + 0x10]"})
        g.origins(w, "rdi", w-0x11)
        g.origins(tag, "rbx", w-0x16)
        g.stable(0x11, tag, 0x48, 8)
        require({m[-1] for m in MOVES} & g.walk(arm) == {tag}, "distinct signed result tags")
        require(not any(g.at(j).mnemonic == "call" for j in g.region(w, tag)), "post-copy call")
    g.exits(*(m[-1] for m in MOVES))
    c, d = Local(b, 0x176ef00), Local(b, 0x176feb0)
    c.check({0x7f: "mov qword ptr [rsp + 8], rbx", 0x84: "mov qword ptr [rsp + 0x10], r14",
             0xb5: "xor ebp, ebp", 0xb7: "lea r12, [rsp + 0x50]", 0xc3: "lea r13, [rsp + 0x180]",
             0xd0: "mov edx, 0x130", 0xd5: "mov rdi, r12", 0xd8: "mov rsi, r15", 0xdb: "call rbx",
             0xdd: "mov rdi, r13", 0xe0: "mov rsi, r12", 0xe9: "add r15, 0x130",
             0xf0: "mov edx, 0x150", 0xf5: "mov rdi, r14", 0xf8: "mov rsi, r13", 0xfb: "call rbx",
             0xfd: "inc rbp", 0x100: "add r14, 0x150", 0x171: "mov qword ptr [rsp + 0x18], rbp",
             0x180: "lea rdi, [rsp + 8]"})
    require(b.rela[via_rip(c.at(0xbc))] == (6, "memcpy"), "collector copies")
    c.call(0xe3, CONVERTER)
    c.call(0x185, d.a)
    require((0xdd, 12, 0x162, 0) in b.image.frame(c.a)["sites"], "collector LSDA")
    d.check({0xe: "mov rbx, qword ptr [rdi + 8]", 0x12: "mov r13, qword ptr [rdi + 0x10]",
             0x16: "inc r13", 0x19: "mov rdi, rbx", 0x20: "cmp r13, 1",
             0x26: "lea r12, [rdi + 0x150]", 0x2d: "dec r13"})
    d.branch(0x24, "je", 0x3a)
    d.call(0x30, 0x176fa90)
    d.call(0x90, 0x176fa90)
    return {hex(g.start): g.metadata(), hex(e.start): e.metadata(),
            hex(c.a): c.log, hex(d.a): d.log}


def edges(b):
    """Call edges are positive observations. No data-flow closure follows from a call alone."""
    links = [
        (0x18eabc0, 0x1b356f0, 0x2d0, 0xef6),
        (0x1b356f0, 0x1aaa8b0, 0x3f5, 0xf87), (0x1aaa8b0, 0x2685d50, 0x1b7),
        (0x2685d50, 0x1a9ef20, 0xc3),
        (0x1b356f0, 0x1ac14d0, 0x2e1, 0xa9c), (0x1ac14d0, 0x2686f00, 0x1b7),
        (0x2686f00, 0x1a2de80, 0xae), (0x1a2de80, 0x17b6e60, 0x2c1, 0xc2e),
        (0x17b6e60, ENUM, 0xd4), (0x1968f20, 0x196d300, 0x8f3, 0x1f40),
        (0x196d300, 0x2689540, 0x1b7), (0x2689540, 0x1be2370, 0xca),
        (0x1be2370, 0x17b6e60, 0x337, 0xe7d), (0x1be2370, 0x1c49f40, 0xcdb),
        (0x1be2370, 0x22a7900, 0x12fa), (0x22a7900, 0x1c49f40, 0x9b),
        (0x1c49f40, 0x1ae5af0, 0x378, 0x192c), (0x1ae5af0, 0x267be20, 0x1b7),
        (0x267be20, 0x1ba88a0, 0x12d), (0x267be20, 0x18de720, 0x10d),
        (0x1ba88a0, 0x1af8db0, 0x283, 0x42a), (0x1af8db0, 0x18be2a0, 0x2c4, 0xeeb),
    ]
    links += [(ENUM, fn, call) for fn, _, _, call, _ in WIRE]
    links += [(fn, 0x18be2a0, k, j) for fn, k, j, _, _ in WIRE]
    rows = []
    for a, dest, *calls in links:
        code = {i.address-a: i for i in b.decode(a)}
        for k in calls:
            i = code[k]
            require(i.mnemonic == "call" and b.dest(i) == dest, f"edge {a:#x}+{k:x}")
            rows.append([hex(a), hex(i.address), hex(dest)])
    x, y, z = (Local(b, a) for a in (0x2686f00, 0x2689540, 0x267be20))
    x.check({0x70: "imul rdi, rbx, 0x130", 0x77: "add rdi, qword ptr [rsp + 8]",
             0x7c: "mov edx, 0x130", 0x81: "lea rsi, [rsp + 0x290]"})
    y.check({0x80: "lea rdi, [r13*8]", 0x88: "add rdi, r13", 0x8b: "shl rdi, 5",
             0x8f: "add rdi, qword ptr [rsp + 0x10]", 0x94: "mov edx, 0x120",
             0x99: "lea rsi, [rsp + 0x280]"})
    z.check({0x95: "lea rcx, [r14 + r14*4]", 0x99: "shl rcx, 4",
             0xca: "movups xmmword ptr [rax + rcx + 0x30], xmm3",
             0xcf: "movups xmmword ptr [rax + rcx + 0x20], xmm2",
             0xd4: "movups xmmword ptr [rax + rcx + 0x10], xmm1",
             0xf6: "cmp byte ptr [r15 + 0x24], 0"})
    z.branch(0xfb, "je", 0x120)
    z.cut(0x12d, (0xfb, 0x120))
    return dict(direct=rows, vector_strides={hex(g.a): g.log for g in (x, y, z)})


def projection(b):
    """Projection consumes the rows; address proximity alone suggests a spurious drop."""
    h = Local(b, 0x2698000)
    h.check({0x48f: "imul rax, r15, 0x3e8", 0x496: "add rax, rbp",
             0x499: "mov qword ptr [rsp + 0xb0], rbp", 0x4a1: "mov qword ptr [rsp + 0xb8], rbp",
             0x4b1: "mov qword ptr [rsp + 0xc8], rax", 0x4b9: "lea rsi, [rsp + 0xb0]"})
    h.call(0x4c4, 0x231bc30)
    g = Local(b, 0x231bc30)
    g.check({0xe: "mov rbx, rsi", 0x43: "mov rdi, qword ptr [rsi + 8]",
             0x47: "mov r14, qword ptr [rsi + 0x18]", 0x4b: "cmp rdi, r14",
             0x60: "mov rsi, rdi", 0x63: "lea r13, [rdi + 0x3e8]", 0x6a: "add rsi, 8",
             0x6e: "mov edx, 0x3e0", 0x73: "mov rdi, rbp", 0x76: "call r12",
             0x79: "mov rdi, r13", 0x7c: "add rbp, 0x3e0", 0x83: "cmp r13, r14",
             0x88: "mov qword ptr [rbx + 8], rdi", 0xba: "sub r14, rdi", 0xbd: "shr r14, 3",
             0xc1: "movabs r12, 0x1cac083126e978d5", 0xcb: "imul r12, r14",
             0xde: "mov qword ptr [rbx + 8], 8", 0xe6: "mov qword ptr [rbx + 0x18], 8",
             0xf2: "inc r12", 0x100: "cmp r12, 1", 0x190: "mov rdi, rbx", 0x1ec: "mov rdi, rbx"})
    require(b.rela[via_rip(g.at(0x50))] == (6, "memmove"), "height projection copy")
    g.branch(0x4e, "je", 0x8e)
    g.branch(0x86, "jne", 0x60)
    g.branch(0x104, "je", 0x11a)
    # Cover both normal ways to reach the subtraction and prove that the
    # compared registers carry through until the difference is taken.
    require(0xba not in g.walk(omit={(0x4e, 0x8e), (0x86, 0x88)}), "end test bypass")
    for edge, defs in [((0x4e, 0x8e), {"rdi": 0x43, "r14": 0x47}),
                       ((0x86, 0x88), {"rdi": 0x79, "r14": 0x47, "r13": 0x63})]:
        for reg, source in defs.items():
            require(g.f.defs(g.a+edge[0], reg) == {g.a+source}, "projection end register")
        for off in g.walk(edge[1]) - g.walk(0xba):
            require(not g.f.written[g.a+off] & {"rdi", "r14"}, "changed end or cursor")
    for pc in (0x110, 0x1cf):
        g.call(pc, 0x2781840)
        g.cut(pc, (0x104, 0x106))
    for pc in (0x193, 0x1ef):
        g.call(pc, 0x28262a0)
        g.cut(pc, (0xe6, 0xee))
    p = Local(b, 0x28262a0)
    p.check({0xc: "mov rdi, qword ptr [rdi + 8]", 0x10: "mov rax, qword ptr [rbx + 0x18]",
             0x14: "sub rax, rdi", 0x17: "shr rax, 3", 0x25: "imul r12, rax",
             0x2d: "inc r12", 0x30: "cmp r12, 1", 0x36: "lea r15, [rdi + 0x3e8]"})
    p.branch(0x34, "je", 0x4a)
    other = Local(b, 0x2827640)
    other.check({0x36: "lea r15, [rdi + 0x3e0]"})
    for pc in (0x40, 0x8f):
        p.call(pc, 0x2781840)
        p.cut(pc, (0x34, 0x36))
        other.call(pc, 0x2781840)
    return {hex(x.a): x.log for x in (h, g, p, other)}


def callers(b, proofs):
    from bindings import direct_users
    starts = {int(k, 16) for k in proofs}
    users = direct_users(b, starts)
    census = Counter(op for rows in users.values() for _, _, op in rows)
    require(starts == users.keys() and census == {"call": 280, "jmp": 46, "slot": 2},
            "receiver caller census")
    require(users[0x18a49a0] == [(0x1968f20, k, "call") for k in (0x2506, 0x2c4e)] and
            users[0x26b51d0] == [(0x2698000, 0x4f8, "call")] and
            users[0x4232010] == [(0x41d5d90, 0x329, "call")], "reader cleanup callers")
    require({p for p, _, _ in users[0x2781840]} == {0x231bc30, 0x28262a0, 0x2827640},
            "projection and independent user")
    require({p for p, _, _ in users[0x176fa90]} == {0x176feb0, 0x176bde0},
            "signed collector and body")
    for a in starts:
        proofs[hex(a)]["incoming"] = [[hex(p), hex(k), op] for p, k, op in sorted(users[a])]
    return dict(census)


def methods(b):
    linked = ed.linked(b)
    alts = ed.alternatives(b)
    clones = ed.clone_paths(b, linked["tables"])
    static = {int(a, 16): dict(clone=c, drop=d) for a, c, d in alts["static_table_clone_drop"]}
    transitions = {a: dict(**m, result=hex(a), kind="static") for a, m in static.items()}
    for k, d in linked["tables"].items():
        t = int(k, 16)
        if t in static:
            require(static[t] == {name: d[name] for name in ("clone", "drop")}, "static alias")
            continue
        kind = {ODD: "promotable_odd", EVEN: "promotable_even", SHARED: "shared", MUT: "frozen_mut"}[t]
        transitions[t] = dict(kind=kind, clone=d["clone"], drop=d["drop"], result=clones["returns"][k])
    require(len(transitions) == len({t["drop"] for t in transitions.values()}) == 60, "table identity")
    return transitions, dict(linked=linked, alternatives=alts, clones=clones,
                             drops=guarded_drops(b, linked["tables"]), from_vec=from_vec(b),
                             borrowed=borrowed(b, static), splits=splits(b))


def split(methods, op, t, n, index):
    """Successful call only. Return (retained table, returned table)."""
    require(t in methods and 0 <= index <= n < 1 << 63 and op in ("to", "off"), "split domain")
    if index == n:
        return (STATIC, t) if op == "to" else (t, STATIC)
    if not index:
        return (t, STATIC) if op == "to" else (STATIC, t)
    return t, int(methods[t]["result"], 16)


def selector(methods, tables):
    selected = sorted(set(tables))
    require(selected and set(selected) <= methods.keys(), "unidentified table")
    return dict(tables=list(map(hex, selected)), targets=sorted({methods[t]["drop"] for t in selected}))


def cases(methods):
    # Explicit predicates. These are alternatives, not inferred incoming edges.
    result = {}
    for name, condition, choices in [
            ("archive", "untouched successful 0x18be2a0 descriptor", [STATIC, ODD, EVEN]),
            ("empty", "exact Vec with n=cap=0", [STATIC]),
            ("positive", "exact Vec with n=cap>0", [ODD, EVEN]),
            ("positive_odd", "n=cap>0, odd allocation base", [ODD]),
            ("positive_even", "n=cap>0, even allocation base", [EVEN]),
            ("spare", "From<Vec> with 0<=n<cap including n=0", [SHARED]),
            ("promoted_original", "original after cloning a positive exact Vec", [ODD, EVEN]),
            ("cloned_positive", "returned clone or returned interior split of a positive exact Vec", [SHARED]),
            ("cloned_archive", "clone of the unmodified archive descriptor", [STATIC, SHARED]),
            ("archive_chain", "archive descriptor, moves/clones/split_to/split_off only",
             [STATIC, ODD, EVEN, SHARED]),
            ("frozen", "frozen BytesMut with the checked 0x6404170 table", [MUT]),
            ("static_literal", "one-byte static object at 0x63f7a48", [0x63f7a20]),
            ("static_family", "specific static table not known but a member of the verified 56",
             [t for t in methods if methods[t]["kind"] == "static"])]:
        result[name] = dict(condition=condition, **selector(methods, choices))
    return result


EXTRA = {
    0x18a49a0: "sequence_after_admission",
    0x26b51d0: "height_pair_growth_unwind",
    0x2781840: "projection_exhausted",
    0x4232010: "admission_earlier_unwind",
    0x2a978d0: "tag_two_skips",
    0x188f050: "reader_after_admission",
    0x4231a30: "admission_rejection",
    0x176bde0: "conversion_cold_tag",
    0x176fa90: "collector_prefix",
}


def classify_sites(sites, predicates):
    for s in sites:
        a = int(s["start"], 16)
        r = s["receiver"]
        role = r["role"]
        excluded = {
            "transaction_input": ["other_valid_tag"],
            "header_extra_data": [],
            "ommer_extra_data": ["zero_ommers", "preserved_admission_success"],
            "ommer_unwind": ["zero_ommers", "preserved_admission_success", "no_remaining_item",
                             "prior_valid_stock_release_without_foreign_unwind"],
            "receipt_log_data": ["no_system_rows", "absent_receipt", "zero_logs"]
        }[role].copy()
        if a in EXTRA:
            s["specific_path"] = EXTRA[a]
        if a in (0x26b51d0, 0x4232010):
            excluded.append("ordinary_edges_of_observed_caller")
        if a == 0x2781840:
            excluded.append("via_exhausted_0x231bc30_projection_only")
        if a == 0x2a978d0:
            excluded.append("tag_2")
        if a == 0x176bde0:
            excluded.append("via_0x176cc20_constant_tag_only")
        if a == 0x188f050:
            excluded.append("ordinary_reader_sequence_or_installed_map")
        s["excluded_if"] = excluded
        s["conditional"] = dict(
            classification="conditional",
            additional_guard=("earlier drop unwinds, further initialized item, " if role == "ommer_unwind" else "")
                      + "receiver guard holds; 0x18be2a0 result moved here without replacing its table",
            evidence={"transaction_input": "wire visitor edges; conditional 304-to-336 conversion",
                      "receipt_log_data": "nonhuman log visitor edges and matching strides",
                      "header_extra_data": "archive header transfer and receiver offsets",
                      "ommer_extra_data": "header append and body cursor",
                      "ommer_unwind": "header append and LSDA cursor"}[role],
            **predicates["archive"])
        s["other_cases"] = "predicates, only when the stated descriptor reaches this guarded element"
        require(s["targets"] == [] and s["classification"] == "dynamic", "false global closure")


def audit(sites, tables, predicates):
    unique = {(x["start"], x["pc"]) for x in sites}
    require(len(unique) == len(sites) == 92 and len({k[1] for k in unique}) == 92, "site identity")
    for t in (EVEN, ODD, MUT, SHARED, STATIC, 0x63f7a20):
        want = SHARED if t in (EVEN, ODD) else t
        require(int(tables[t]["result"], 16) == want, "wrong clone result")
        for op in ("to", "off"):
            require(split(tables, op, t, 4, 2) == (t, want), "interior split")
        require(split(tables, "to", t, 0, 0) == (STATIC, t) and
                split(tables, "off", t, 0, 0) == (t, STATIC), "empty equality precedes zero")
        require(split(tables, "to", t, 4, 4) == split(tables, "off", t, 4, 0) == (STATIC, t)
                and split(tables, "to", t, 4, 0) == split(tables, "off", t, 4, 4) == (t, STATIC),
                "move or static replacement")
    require(predicates["archive"]["targets"] == ["0x161bce0", "0x161c3f0", "0x161c4c0"] and
            predicates["spare"]["targets"] == predicates["cloned_positive"]["targets"] == ["0x161bc50"]
            and predicates["frozen"]["targets"] == ["0x161cf00"], "typed target sets")
    for s in sites:
        require(not s["targets"] and s["classification"] == "dynamic", "unsupported global targets")
        r = s["receiver"]
        pc = int(s["pc"], 16)-int(s["start"], 16)
        if r["role"] == "transaction_input":
            require(TX_PC[r["tag"]] == pc, "wrong tag")
        if r["role"] == "ommer_unwind":
            require("prior_valid_stock_release_without_foreign_unwind" in s["excluded_if"],
                    "missing protected-edge prerequisite")
        require(r["offsets"] == layout(int(r["offsets"]["table"], 16)), "wrong data word")
        require(s["conditional"]["targets"] == predicates["archive"]["targets"], "wrong preserved table")


def controls(b, sites, tables, predicates):
    import copy
    passed = {}

    def reject(name, fn):
        try:
            fn()
        except ValueError as exc:
            passed[name] = str(exc)
            return
        raise ValueError("negative control accepted: " + name)

    def mutate(role, fn):
        other = copy.deepcopy(sites)
        fn(next(s for s in other if s["receiver"]["role"] == role))
        audit(other, tables, predicates)

    reject("duplicated receiver", lambda: audit(sites[:-1]+sites[:1], tables, predicates))
    reject("global static shortcut", lambda: mutate(
        "header_extra_data", lambda r: r.update(targets=["0x161bce0"])))
    reject("input switch swapped", lambda: mutate("transaction_input", lambda r: r["receiver"].update(tag=1)))
    reject("payload owner shifted", lambda: mutate(
        "receipt_log_data", lambda r: r["receiver"]["offsets"].update(data="0x38")))
    reject("omitted unwind requirement", lambda: mutate("ommer_unwind", lambda r: r.update(excluded_if=[])))
    reject("spare target in archive", lambda: mutate(
        "ommer_extra_data", lambda r: r["conditional"].update(targets=["0x161bc50"])))
    reject("invented target table", lambda: selector(tables, [STATIC+1]))
    reject("invalid Vec", lambda: visitors.table(4, 10, 3))
    reject("index beyond len", lambda: split(tables, "to", EVEN, 1, 2))
    wrong = copy.deepcopy(tables)
    wrong[EVEN]["result"] = hex(EVEN)
    reject("promotable clone retains old table", lambda: audit(sites, wrong, predicates))
    f = Local(b, 0x4231a30)
    reject("false first-item unwind edge", lambda: f.cut(0x11f, (0x8c, 0x8f)))
    reject("normal path must unwind", lambda: f.cut(0x8c, (0x8c, 0xef)))
    g = guards.Normal(b, 0x41d5d90)
    reject("accepted ommers branch inverted", lambda: g.branch(0x194, "je", 0x1f5))
    reject("rejected block must be empty", lambda: g.cut(0x230, 0x18b))
    h = Local(b, 0x176fa90)
    reject("legacy table read as typed", lambda: h.site(0x38, "rbx", 0x30,
           dep.classify(h.f, h.at(0x38), {})))
    alt = Local(b, 0x161cc70)
    reject("spare edge as static", lambda: refer(alt, 0x6a, "rax", STATIC))
    reject("odd and even swapped", lambda: refer(alt, 0x36, "rax", ODD))
    require([visitors.table(*q) for q in ((0, 1, 0), (0, 2, 8), (1, 3, 1), (1, 2, 1), (3, 2, 4))]
            == [STATIC, SHARED, ODD, EVEN, SHARED], "capacity and parity controls")
    return passed


def build():
    b = ep.read_binary()
    sites, proofs, previous = receivers(b)
    roles = Counter(s["receiver"]["role"] for s in sites)
    require(roles == {"transaction_input": 35, "header_extra_data": 15, "ommer_extra_data": 20,
                      "ommer_unwind": 20, "receipt_log_data": 2}, "layout census")
    print(f"node #115 sha256={TARGET}")
    print(f"indirect-dep sha256={PRIOR} sites={len(sites)} fdes={len(proofs)} disjoint={len(previous)}")
    print("receiver roles", json.dumps(roles, sort_keys=True))
    tables, evidence = methods(b)
    predicates = cases(tables)
    classify_sites(sites, predicates)
    audit(sites, tables, predicates)
    print("static=56 promotable=2 shared=1 frozen=1")
    for name in ("archive", "cloned_positive", "cloned_archive", "positive", "static_literal"):
        print(name, ",".join(predicates[name]["targets"]))
    archive_proof, conversion = archive(b), signed(b)
    call_edges, projection_checks = edges(b), projection(b)
    print(f"archive producer replay={len(archive_proof['reused'])} FDEs, "
          f"additional reader checks={sum(map(len,archive_proof['additional'].values()))} "
          f"visitor edges={len(call_edges['direct'])}, signed tags=5")
    census = callers(b, proofs)
    print("incoming references", json.dumps(census, sort_keys=True))
    tests = controls(b, sites, tables, predicates)
    for label, reason in tests.items():
        print(f"REJECT {label} ({reason})")
    fdes = {}
    for a in sorted(b.visited):
        end = b.image.fdes[a]["end"]
        fdes[hex(a)] = [hex(end), sha(b.image.body(a, end-a))]
    print(f"decoded auxiliary and receiver FDEs={len(fdes)} negative controls={len(tests)}")
    print("ordinary admission with count unchanged excludes 40 ommer PCs")
    print("valid stock releases exclude 20 unwind PCs (overlap, no addition)")
    print("global fixed=0 bounded=0 dynamic=92")
    return dict(target_sha256=TARGET, dependency_sha256=PRIOR,
                summary=dict(sites=92, functions=44, roles=dict(roles), dynamic=92,
                             prior_pcs_excluded=previous, incoming=census),
                limits=[
                    "No global target closure or receiver initialization census.",
                    "Valid Rust values and matching ABI, disjoint ordinary calls, correct moves and copies.",
                    "Conditional descriptor origin; a call edge does not prove a field or error outcome.",
                    "No claim all variants, input formats, alignments or exceptional paths occur.",
                    "Custom owner tables and untraced writes remain open.",
                    "Static only. No runtime, whole-node, or registry credit."],
                sites=sites, receivers=proofs, predicates=predicates,
                transitions={hex(k): d for k, d in sorted(tables.items())},
                constructors=evidence, archive=archive_proof, signed=conversion,
                producer_edges=call_edges, projection=projection_checks, controls=tests, fdes=fdes)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--write", action="store_true", help="replace this packet's records.json")
    args = parser.parse_args()
    print(f"python={sys.version.split()[0]} capstone={cs.__version__} parser=static")
    raw = (json.dumps(build(), sort_keys=True, separators=(",", ":")) + "\n").encode()
    path = HERE / "records.json"
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, "records.json mismatch")
    print(f"PASS sha256={sha(raw)} records.json")


if __name__ == "__main__":
    main()
