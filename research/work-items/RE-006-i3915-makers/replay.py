#!/usr/bin/env python3
"""RE-006 #3915. Interpret #115 maker frames and their actual side constructors."""
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
import itertools
import json
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from fde_extents import uleb

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PATHS = [(0x5911dd0, 0x50bdcd0, 0x57ccb40, 0x3d8064, 0),
         (0x5912740, 0x50be0f0, 0x57ccf00, 0x3d80c8, 0xb70)]
# Real priority call chain, rechecked from RE-010-node115-exchange-resting-priority.
SPOT = {0x64e7810: 0x3c49220, 0x64e7168: 0x3c49360,
        0x64e7858: 0x63f08e0, 0x64dfaf8: 0x63efec0}
SLOTS = {
    0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
    0x64df4c0: 0x1680cab, 0x64df6a0: 0x1680c30, 0x64df830: 0x1680c10,
    0x64df9f0: 0x5c87d50, 0x64e4e80: 0x44895f0, 0x64e4f70: 0x4486790,
    0x64e5ae8: 0x421a520, 0x64e5b18: 0x4487fa0, 0x64e5b20: 0x447fe90,
    **SPOT,
}
MEMCPY = 0x64df508
WORLD, MAKER, TAKER, OUT, DEX, TOKENS, PRICES, ROWS, CLONES = [
    x.HEAP_BASE + i * 0x1000 for i in (0, 2, 3, 4, 5, 6, 7, 8, 9)]
HIGH = 1 << 63
MAX = HIGH * 2 - 1
EXN = 0xbeef0000
B = [MAKER + 0x78, TAKER + 0x10]


def require(cond, why):
    if not cond:
        raise ValueError(why)


def lsda(image, start, addr):
    pos = image.offset(addr)
    data, end = image.blob, pos + 100
    require(data[pos:pos+5] == bytes.fromhex("ff9b5d0157"), "LSDA encoding")
    pos += 5
    rows = []
    while pos < end - 8:
        base, pos = uleb(data, pos, end)
        length, pos = uleb(data, pos, end)
        pad, pos = uleb(data, pos, end)
        action, pos = uleb(data, pos, end)
        rows.append((start + base, start + base + length, start + pad if pad else 0, action))
    require(pos == end - 8 and len(rows) == 15, "LSDA bounds")
    return rows


def words(m, a, *values):
    for i, v in enumerate(values):
        m.write(a + 8*i, 8, v)


def user(i):
    return bytes(range(i, i + 20))


def client(i):
    return bytes(range(141 + 20*i, 157 + 20*i))


def legs(i, n):
    return b"".join(struct.pack("<Q", (i+1)*1000+j) for j in range(4*n))


@dataclass(frozen=True)
class Case:
    layout: int = 0
    asset: int = 10012
    side: int = 0
    remaining: int = 5
    size: int = 10
    price: int = 123
    reduce: int = 0
    position: int = 37
    users: int = 0
    maker_max: int = 9
    taker_max: int = 10
    margin_max: int = 10
    valid: int = 3
    bid: int = 10_000_000
    prices: int = 1
    maker_vec: int = 1
    taker_vec: int = 2
    options: int = 7
    quote: int = 1
    fault: int = 0

    def line(self):
        return " ".join(map(str, vars(self).values()))


class Fault(Exception):
    """Artificial transfer at a known call site to its parsed landing pad."""


class Stop(Exception):
    """Resume or abort observed at the model boundary."""


class Replay(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics.update(SLOTS)
        self.memory.statics[MEMCPY] = MEMCPY
        self.real = {0x45547e0, 0x4217e60, 0x434f660, 0x3c4b280,
                     0x50ee900, 0x5b118c0, 0x594a010} | set(SPOT.values())
        self.real |= {p[i] for p in PATHS for i in (1, 2)}
        self.calls = {a: self.drop for a in (0x44e0810, 0x57e1600, 0x50f0280)}
        self.calls[0x63f0a50] = self.resume
        self.slots = {MEMCPY: self.copy, 0x6355830: self.alloc, 0x635de30: self.free,
                      0x421a520: self.reserved, 0x44895f0: self.position,
                      0x4487fa0: self.fee, 0x447fe90: self.limits,
                      0x4486790: self.margins, 0x5c87d50: self.once,
                      0x1680c30: self.dex_error, 0x1680c10: self.product_error,
                      0x141e264: self.alloc_error, 0x1680cab: self.abort}
        self.tables = [lsda(image, p[0], p[3]) for p in PATHS]
        self.pads, self.charges, self.releases, self.edges = Counter(), Counter(), Counter(), set()
        self.cold = 0

    def setup(self, f, bad=""):
        self.f = f
        self.base, self.side, self.priority, _, self.shift = PATHS[f.layout]
        self.dex = DEX + (f.asset // 10000)*0x510
        self.bad = bad
        self.events = ""
        self.reason = ""
        self.npositions = 0
        self.reply = None
        self.heap = {}
        self.allocation = 0
        m = self.memory
        m.reset(0xa000)
        m.put_bytes(WORLD, bytes(0x4000))
        m.statics[0x64f01d8] = int(f.users & 16 != 0)
        m.put_bytes(WORLD + 0x60, struct.pack("<III", 31, 32, 33))
        words(m, WORLD + 0x80, int(f.prices != 0), 2)
        words(m, WORLD + 0xa8, 3, TOKENS, 3)
        for i in range(3):
            m.put_bytes(TOKENS + i*0x158 + 0x48, bytes((2, 2+i)))
        prices = [(0, 1), (1, 27), (2, 317)]
        if f.prices == 2:
            words(m, WORLD + 0x318, HIGH, PRICES, 0, 3)
            m.write(PRICES + 0xba, 2, 3)
            for k, v in prices:
                words(m, PRICES + 8 + k*8, k)
                words(m, PRICES + 0x60 + k*8, v)
        else:
            start = 3 if f.prices == 3 else 0
            words(m, WORLD + 0x318, 4, PRICES, start, 3)
            for k, v in prices:
                words(m, PRICES + 16*((k+start) % 4), k, v)
        words(m, WORLD + self.shift + 0x7c0, 2, DEX, 2)
        m.write(WORLD + self.shift + 0x7d8, 1, 41)
        m.write(WORLD + self.shift + 0xb9a, 1, 7)
        for i in range(2):
            words(m, DEX + i*0x510 + 0x50, i, f.quote)
        self.users = [user(1), user(51)]
        if f.users & 4:
            self.users[1] = self.users[0]
        elif f.users & 8:
            self.users[1] = self.users[0][:19] + bytes([21])
        self.length = [f.maker_vec, f.taker_vec]
        for i, count in enumerate(self.length):
            m.put_bytes([MAKER+0xf8, TAKER+0x60][i], self.users[i])
            m.put_bytes([MAKER+0xc1, TAKER+0x75][i], bytes([(f.options >> i) & 1]) + client(i))
            if count < 0:
                words(m, B[i], HIGH)
            else:
                src = ROWS + i*512
                m.put_bytes(src, legs(i, count))
                words(m, B[i], count+2, src, count, 88+i)
                m.put_bytes(B[i]+32, user(101+i))
            if bad == f"capacity{i}":
                words(m, B[i], 1 << 59, ROWS, 1 << 59)
        m.write(MAKER + 0xc0, 1, f.reduce)
        m.write(MAKER + 0xd2, 1, f.side ^ 1)
        words(m, MAKER + 0xe0, f.size, 0, 77)
        words(m, TAKER, (f.options >> 2) & 1, 1234)
        m.write(TAKER + 0x48, 4, int(f.bid >= 0))
        m.write(TAKER + 0x4c, 4, f.bid)
        words(m, TAKER + 0x50, f.price, 78)
        m.write(TAKER + 0x74, 1, f.side)
        self.initial = m.bytes_at(MAKER, 0x2000)

    def step(self, row):
        pc = row.va
        if self.base <= pc < self.base + 2415 and row.op in ("call", "calli"):
            self.caller = (pc, self.regs.copy())
        if pc == self.priority:
            r = self.regs
            self.reply = r[x.RDI]
            require((r[x.RSI], r[x.RDX], r[x.RCX], r[x.R9]) ==
                    (self.f.bid, self.f.asset, self.f.price, WORLD), "priority input")
            self.quantity = r[x.R8]
        if pc == self.side + 0xe4:
            self.charges[self.memory.read(self.reply, 2)] += 1
        try:
            # Explicit fault-injection controls, separate from Rust comparison.
            # Fail at a cleanup call to exercise catch/abort LSDA actions.
            if self.bad == "double" and pc - self.base in (0x8d9, 0x8f1, 0x909):
                raise Fault("abort")
            if self.bad == "owned" and pc == self.base + 0x91c:
                # Fault-only synthetic ownership state. The maker writes only
                # high-bit status tags on ordinary paths.
                words(self.memory, self.regs[x.RSP]+0x628, 13, CLONES+1536)
            nxt = super().step(row)
        except Fault as e:
            at, self.regs = self.caller
            pad, action = next((p, k) for a, b, p, k in self.tables[self.f.layout] if a <= at < b)
            require(pad != 0, "uncovered unwind")
            self.pads[pad] += 1
            self.reason = str(e)
            require(action == int(self.reason == "abort"), "LSDA action")
            self.regs[x.RAX] = EXN
            self.regs[x.RDX] = 0
            nxt = pad
        if row.op == "jcc":
            self.edges.add((pc, nxt))
        return nxt

    def copy(self, c):
        d, s, n = self.args(3)
        require(n in (0x2a8, 0x120, 0x240, 0x238, 0x26e) or
                (s in (ROWS, ROWS+512) and self.heap[d] == n), "copy count")
        require(abs(d-s) >= n, "copy overlap")
        self.memory.copy(d, s, n)
        self.regs[x.RAX] = d

    def args(self, n):
        return tuple(self.regs[i] for i in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8, x.R9)[:n])

    def alloc(self, c):
        n, = self.args(1)
        require(n > 0 and n % 32 == 0 and n <= 512, "allocation size")
        p = CLONES + self.allocation*512
        self.allocation += 1
        require(self.allocation <= 2, "too many clones")
        if self.bad == f"null{self.allocation}":
            self.regs[x.RAX] = 0
        else:
            self.heap[p] = n
            self.regs[x.RAX] = p

    def free(self, c):
        p, n, flags = self.args(3)
        if self.bad == "owned" and p == CLONES+1536:
            require((n, flags) == (13, 0), "owned release")
            self.events += "o"
            return
        require(flags == 0 and self.heap.pop(p) == n, "wrong release")
        i = self.memory.read(p, 8) // 1000 - 1
        require(self.memory.bytes_at(p, n) == legs(i, self.length[i]), "released clone")
        self.events += "dD"[i]
        self.releases[n] += 1

    def drop(self, c):
        status = self.memory.read(self.regs[x.RDI], 2)
        require(status in (0x156, 0x154, 0x10a, 0x6d, 0xb6), "diagnostic")

    def role(self, addr):
        return self.users.index(self.memory.bytes_at(addr, 20))

    def reserved(self, c):
        i = self.role(self.regs[x.RDI])
        self.events += "rR"[i]
        self.regs[x.RAX] = (self.f.users >> i) & 1

    def position(self, c):
        d, u, a = self.args(3)
        require((d, a) == (self.dex, self.f.asset), "position input")
        i = self.role(u)
        self.events += "pP"[i]
        self.npositions += 1
        if self.npositions == self.f.fault:
            raise Fault("position")
        self.regs[x.RAX] = (-29 if i else self.f.position) & MAX

    def fee(self, c):
        m, f = self.memory, self.f
        d, arg = self.args(2)
        i = self.role(arg + 24)
        require(d == self.dex and m.read(arg+8, 8) == f.asset, "fee market")
        require(m.read(arg, 8) == (B[i] if self.length[i] >= 0 else 0), "fee builder")
        require(m.read(arg+16, 8) == WORLD + self.shift + 0x7d8, "fee tracker")
        require(m.bytes_at(arg+44, 3) == bytes((7, i, f.side ^ (1-i))), "fee flags")
        self.events += "fF"[i]
        self.xmm_result = x.to_bits((-0.125, 0.25)[i])

    def limits(self, c):
        d, a, u, side, px, kind = self.args(6)
        i, f = self.role(u), self.f
        require((d, a, side, px, kind) == (self.dex, f.asset, f.side ^ (1-i), f.price, 0x4553c0),
                "limit arguments")
        require(self.memory.read(self.regs[x.RSP], 8) == 0, "flags")
        require(self.xmm[0] & MAX == x.to_bits((-0.125, 0.25)[i]), "rate")
        self.events += "lL"[i]
        self.regs[x.RAX] = f.taker_max if i else f.maker_max
        self.regs[x.RDX] = f.margin_max if i else 9999
        self.keep_rdx = True

    def participant(self, a):
        m = self.memory
        i = self.role(a+0xf8)
        def option(offset):
            tag = m.read(a+offset, 8)
            require(tag <= 1, "option")
            return str(m.read(a+offset+8, 8)) if tag else "-"
        require(m.read(a, 8) == 1 and m.read(a+0x30, 8) == 2, "position / empty extra")
        pos = int.from_bytes(m.bytes_at(a+8, 8), "little", signed=True)
        oid, present = m.read(a+0xf0, 8), m.read(a+0x10c, 1)
        if present:
            require(m.bytes_at(a+0x10d, 16) == client(i), "client bytes")
        cap, p, n, fee = struct.unpack("<4Q", m.bytes_at(a+0xb8, 32))
        if cap == HIGH:
            n = -1
        else:
            require(cap == n and fee == 88+i and m.bytes_at(a+0xd8, 20) == user(101+i), "builder fields")
            if n:
                require(p in self.heap and self.heap[p] == 32*n, "clone allocation")
                require(m.bytes_at(p, 32*n) == legs(i, n), "cloned rows")
            else:
                require(p == 8, "empty alignment")
        return f"{i},{pos},{oid},{option(16)},{option(32)},{present},{n}"

    def fill(self, a):
        m = self.memory
        fields = struct.unpack("<5Q3IB", m.bytes_at(a+0x240, 53))
        require(fields[4:8] == (0, 31, 32, 33), "time and reserved")
        if self.reply is not None:
            require(fields[2] == self.quantity, "priority uses executed lots")
        line = ",".join(map(str, fields[:4] + fields[8:]))
        return line + f"[{self.participant(a)}][{self.participant(a+0x120)}]"

    def margins(self, c):
        d, addr = self.args(2)
        require(d == self.dex, "margin clearinghouse")
        self.events += f"M({self.fill(addr)})"
        if self.f.fault == 3:
            raise Fault("margin")
        v = self.f.valid
        self.regs[x.RAX] = (v & 1) | ((v >> 1) << 8)

    def once(self, c):
        d, flag, obj, vt, loc = self.args(5)
        require((d, flag, vt, loc) == (0x64f01d8, 1, 0x63fe250, 0x63fe278), "once")
        require(self.memory.read(self.memory.read(obj, 8), 8) == 0x64f01c0, "once argument")
        self.cold += 1

    def dex_error(self, c):
        msg, n, err, vt, loc = self.args(5)
        require((msg, n, vt, loc) == (0x7d3212, 43, 0x648c5f8, 0x648b990), "dex diagnostic")
        require(self.memory.read(err, 2) == 0x156, "dex tag")
        raise Fault("dex")

    def product_error(self, c):
        require(self.regs[x.RDI] == 0x64b65a0, "product diagnostic")
        raise Fault("product")

    def alloc_error(self, c):
        a, n = self.args(2)
        require((a, n) == ((0, 0) if self.bad.startswith("capacity") else
                           (8, 32*self.length[self.f.side ^ (self.allocation == 1)])), "allocation error")
        self.reason = "alloc"
        raise Stop

    def abort(self, c):
        require(self.reason == "abort", "double unwind")
        raise Stop

    def resume(self, c):
        require(self.reason and self.regs[x.RDI] == EXN, "resume payload")
        raise Stop

    def evaluate(self, f, bad=""):
        self.setup(f, bad)
        m = self.memory
        try:
            value = self.run(self.base, {x.RDI: OUT, x.RSI: f.asset, x.RDX: MAKER,
                                        x.RCX: WORLD, x.R8: TAKER, x.R9: f.remaining})
        except Stop:
            line = "!" + self.reason
            before = self.events
        else:
            require(value == OUT, "result address")
            tag = m.read(OUT+0x278, 8) - HIGH
            status = {3: "3", 4: "4", 27: "-"}[tag]
            fill = "-" if m.read(OUT, 8) == 2 else self.fill(OUT)
            line = f"{m.read(OUT+0x2a0,1)} {status} {m.read(OUT+0x298,8)} {fill}"
            before = self.events
            self.run(0x594a010, {x.RDI: OUT})
        require(self.initial == m.bytes_at(MAKER, 0x2000), "input changed")
        require(not self.heap or bool(bad), "leaked cloned builder")
        return f"{line} |{before}|{self.events[len(before):]}"

def cases():
    for layout, side in itertools.product(range(2), repeat=2):
        c = Case(layout=layout, side=side)
        yield c
        for f in (dict(remaining=0), dict(size=0), dict(asset=20_000), dict(asset=MAX),
                  dict(asset=9999), dict(asset=10_000), dict(asset=0), dict(maker_max=0),
                  dict(taker_max=0), dict(taker_max=0, margin_max=0), dict(price=0)):
            yield replace(c, **f)
        for users in range(1, 9):
            yield replace(c, users=users)
        for v, n in itertools.product((0, 1, -1, 4, -4, 5, -5, 8, -8, -HIGH, HIGH-1), (0, 7)):
            yield replace(c, reduce=1, position=v, size=n)
        yield replace(c, reduce=1, position=0, users=16)
        for mm, tm, fm, ok in itertools.product((2, 5, 14), (1, 3, 5), (0, 2, 4, 5), range(4)):
            yield replace(c, maker_max=mm, taker_max=tm, margin_max=fm, valid=ok)
        for m, t, mask, bid in itertools.product((-1, 0, 2), (-1, 0, 3), (0, 1, 2, 4, 7), (-1, 0)):
            yield replace(c, maker_vec=m, taker_vec=t, options=mask, bid=bid)
        for p, q, b in itertools.product(range(4), (0, 1), (1, 1_000_000, 101_000_000,
                                                            101_000_001, 0xffffffff)):
            yield replace(c, prices=p, quote=q, bid=b, taker_max=4)
        for px, size in ((HIGH-2, 1), (HIGH-1, 1), (HIGH, 2), (MAX, 3),
                         (MAX//10000, 1), (MAX//10000+1, 1)):
            yield replace(c, price=px, remaining=size, quote=0)
        for fault, cap in itertools.product((1, 2, 3), (9, 3)):
            yield replace(c, fault=fault, taker_max=cap)


def compare(image, out):
    rows = list(dict.fromkeys(cases()))
    lines = "".join(f.line()+"\n" for f in rows)
    data = subprocess.run([out/"fixture"], text=True, input=lines, capture_output=True)
    if data.returncode:
        raise ValueError(f"Rust fixture failed after {len(data.stdout.splitlines())} cases: {data.stderr}")
    expected = data.stdout.splitlines()
    require(len(expected) == len(rows), "Rust count")
    replay = Replay(image)
    result = []
    for i, (f, rust) in enumerate(zip(rows, expected)):
        try:
            actual = replay.evaluate(f)
            require(actual == rust, f"node {actual} != rust {rust}")
            result.append(actual)
        except Exception as e:
            raise ValueError(f"case {i} {f.line()} failed") from e
    require(replay.cold == 4, "once coverage")
    require(set(replay.charges) == {0x1a2, 0xb6, 0x10a, 0x154, 0x6d}, "priority statuses")
    initial_seen = set(replay.seen)
    initial_steps = replay.steps
    initial_pads = replay.pads.copy()
    charges = replay.charges.copy()
    releases = replay.releases.copy()
    for layout, side, bad in itertools.product((0, 1), (0, 1), ("capacity0", "capacity1", "null1", "null2")):
        require(replay.evaluate(Case(layout=layout, side=side), bad).startswith("!alloc "), bad)
    for layout in (0, 1):
        c = Case(layout=layout)
        for f in (replace(c, fault=2), replace(c, fault=3), replace(c, asset=20_000)):
            require(replay.evaluate(f, "double").startswith("!abort "), "cleanup abort")
        require(replay.evaluate(replace(c, fault=1), "owned").endswith("o|"), "synthetic owner")
    coverage = {}
    import capstone
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for p in PATHS:
        for a in p[:2]:
            n = image.exact_fde(a)[1]-a
            off = image.offset(a)
            items = list(cs.disasm(image.blob[off:off+n], a))
            missing = [hex(i.address) for i in items if i.address not in replay.seen]
            initial_count = sum(i.address in initial_seen for i in items)
            require(missing == ([hex(a+0x6fb), hex(a+0x8cc)] if a == p[0] else []),
                    f"coverage gap {hex(a)} {missing}")
            recorded = {}
            for ins in items:
                if ins.mnemonic.startswith("j") and ins.mnemonic != "jmp":
                    edges = (int(ins.op_str, 16), ins.address + ins.size)
                    for nxt in edges:
                        recorded[f"{ins.address:x}->{nxt:x}"] = (ins.address, nxt) in replay.edges
            coverage[hex(a)] = {"decoded": len(items), "paired": initial_count,
                                "all": len(items)-len(missing), "missing": missing,
                                "conditional_edges": len(recorded),
                                "unseen_edges": [k for k, v in recorded.items() if not v]}
            print(f"{a:#x} paired={initial_count}/{len(items)} with-controls={len(items)-len(missing)}/{len(items)}")
    def counters(c):
        return {hex(k): v for k, v in sorted(c.items())}
    raw = {"cases": len(rows), "steps": initial_steps, "priority": counters(charges),
           "released_sizes": dict(releases), "cold": replay.cold,
           "landing_pads": counters(initial_pads), "pads_with_controls": counters(replay.pads),
           "coverage": coverage, "control_counts": {"allocation": 16, "abort": 6, "synthetic_owned": 2}}
    (out/"cases.txt").write_text(lines, encoding="utf-8")
    (out/"rust.txt").write_text(data.stdout, encoding="utf-8")
    (out/"node.txt").write_text("".join(v+"\n" for v in result), encoding="utf-8")
    require((out/"rust.txt").read_bytes() == (out/"node.txt").read_bytes(), "transcript mismatch")
    print(f"{len(rows)} paired rows agree, {initial_steps} interpreted steps, {sum(releases.values())} clone releases")
    return raw


def corruptions(image):
    """One-byte controls. Read each original opcode/operand from the authenticated image."""
    checks = [
        ("initial", 0, 0x5911e51, 3, 7, {"remaining": 0}),
        ("same", 0, 0x5911ee1, 2, 3, {"users": 4}),
        ("reduce", 0, 0x5911f9a, 1, 3, {"reduce": 1, "position": 0}),
        ("maker cap", 0, 0x59120df, 0, 1, {"maker_max": 1}),
        ("taker equality", 0, 0x59121b3, 0x73, 0x77, {"taker_max": 5}),
        ("margin bit", 0, 0x591257b, 1, 0, {"valid": 2}),
        ("side position", 0, 0x5912431, 1, 0, {}),
        ("maker length", 1, 0x50bddf8, 5, 6, {}),
        ("taker length", 1, 0x50bdf65, 5, 6, {}),
        ("priority tag", 1, 0x50be0c3, 0x20, 0x28, {}),
        ("extra tag", 1, 0x50be0bc, 2, 1, {}),
        ("position present", 1, 0x50be05c, 1, 0, {}),
    ]
    controls = {}
    for layout, path in enumerate(PATHS):
        for label, idx, va, old, new, args in checks:
            a = va - PATHS[0][idx] + path[idx]
            require(image.blob[image.offset(a)] == old, f"control byte {a:#x}")
            f = Case(layout=layout, **args)
            baseline = Replay(image).evaluate(f)
            try:
                changed = Replay(image, {a: new}).evaluate(f)
            except (ValueError, KeyError, x.Halt) as error:
                why = type(error).__name__ + " " + str(error)
            else:
                require(changed != baseline, f"survived {label}")
                why = "transcript mismatch"
            controls[hex(a)] = [label, old, new, why]
    print(f"detected {len(controls)}/{2*len(checks)} offline byte corruptions")
    return controls
