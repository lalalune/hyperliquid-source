"""RE-006 #3915. Direct priority fixtures interpreted offline from #115."""
from collections import Counter
from dataclasses import dataclass, replace
from itertools import product
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MAKERS = HERE.parent/"RE-006-i3915-makers"
sys.path.insert(0, str(MAKERS))
from replay import x, require, words, SPOT, WORLD, PRICES, TOKENS, DEX, HIGH, OUT, MAX, EXN, Stop, SLOTS
from verify import decode, get
from fde_extents import uleb

STARTS = [0x57ccb40, 0x57ccf00]


@dataclass(frozen=True)
class Probe:
    layout: int = 0
    table: int = 0
    asset: int = 10012
    bid: int = 10_000_000
    price: int = 123
    lots: int = 5
    special: int = 2
    quote: int = 1
    quote_price: int = 27
    hype_price: int = 317
    scale: int = 2

    def line(self):
        return " ".join(map(str, vars(self).values()))


def probes():
    for layout in range(2):
        f = Probe(layout=layout)
        yield f
        for table, quote, bid, asset in product(range(5), range(2),
                (0, 1, 99_999_999, 100_000_000, 100_000_001, 101_000_000, 101_000_001, 0xffffffff),
                (0, 9999, 10_000, 19_999)):
            yield replace(f, table=table, quote=quote, bid=bid, asset=asset)
        for table, special, q, h in product(range(4), (-1, 0, 1, 2, 3),
                                             (0, 1, 27, MAX), (0, 1, 317, MAX)):
            yield replace(f, table=table, special=special, quote_price=q, hype_price=h)
        for table, (px, lots), d in product((0, 2), (
                (0, 1), (MAX, 0), (1, 1), (HIGH-2, 1), (HIGH-1, 1),
                (HIGH, 2), (MAX, MAX), (MAX//10000-1, 1), (MAX//10000, 1),
                (MAX//10000+1, 1)), (0, 2, 8, 19)):
            yield replace(f, table=table, price=px, lots=lots, scale=d,
                          quote=0, hype_price=1, bid=101_000_000)
        for invalid, special in product((20_000, MAX), (-1, 2)):
            yield replace(f, asset=invalid, special=special)
        for d in range(20):
            yield replace(f, scale=d, hype_price=17, price=999983)
        yield replace(f, price=MAX//10000, lots=1, quote_price=101)
        yield replace(f, price=MAX//10000, lots=1, quote_price=MAX)


def table_records(data):
    require(len(data) == 36 and data[:5] == bytes.fromhex("ff9b1d0116"), "priority LSDA")
    rows = []
    pos = 5
    while pos < 27:
        a, pos = uleb(data, pos, 27)
        n, pos = uleb(data, pos, 27)
        pad, pos = uleb(data, pos, 27)
        action, pos = uleb(data, pos, 27)
        rows.append((a, a+n, pad, action))
    require(rows == [(0, 891, 0, 0), (891, 928, 930, 0), (933, 943, 951, 1),
                     (943, 957, 0, 0)], "priority LSDA call sites")
    return rows


class ProbeMachine(x.Machine):
    def __init__(self, image, pads, patches=None):
        super().__init__(image, patches)
        self.memory.statics.update(SLOTS)
        self.real = {0x45547e0, 0x434f660, 0x4217e60, 0x3c4b280, 0x44e0810, 0x57e1600} | set(SPOT.values())
        self.slots = {0x1680c10: self.token, 0x1680c30: self.dex, 0x1680cab: self.abort}
        self.calls = {0x63f0a50: self.resume}
        self.pads = pads
        self.edges = set()

    def node(self, addr, pairs):
        m = self.memory
        require(len(pairs) <= 11, "node count")
        m.write(addr+0xba, 2, len(pairs))
        for i, (key, value) in enumerate(pairs):
            words(m, addr+8+i*8, key)
            words(m, addr+0x60+i*8, value)

    def setup(self, f):
        self.start = STARTS[f.layout]
        m = self.memory
        m.reset(0x9000)
        m.put_bytes(WORLD, bytes(0x2000))
        words(m, WORLD+0x80, int(f.special >= 0), f.special)
        words(m, WORLD+0xa8, 3, TOKENS, 3)
        for i, (size, wei) in enumerate(((8, 8), (2, 3), (2, 2+f.scale))):
            m.put_bytes(TOKENS + i*0x158 + 0x48, bytes((size, wei)))
        shift = f.layout * 0xb70
        words(m, WORLD+0x7c0+shift, 2, DEX, 2)
        for k in range(2):
            words(m, DEX + 0x510*k + 0x58, f.quote if k == f.asset//10000 else 0)
        pairs = [(k, v) for k, v in enumerate((1, f.quote_price, f.hype_price, 99)) if v and (k != 3 or f.special == 3)]
        if f.table == 4:
            words(m, WORLD+0x318, HIGH, 0, 0, 0)
        elif f.table == 3:
            pairs.extend((k, k+800) for k in range(4, 16))
            words(m, WORLD+0x318, HIGH, PRICES, 1, len(pairs))
            self.node(PRICES, [(8, 808)])
            self.node(PRICES+0x200, [v for v in pairs if v[0] < 8])
            self.node(PRICES+0x400, [v for v in pairs if v[0] > 8])
            words(m, PRICES+0xc0, PRICES+0x200, PRICES+0x400)
        elif f.table == 2:
            words(m, WORLD+0x318, HIGH, PRICES, 0, len(pairs))
            self.node(PRICES, pairs)
        else:
            head = 3*f.table
            words(m, WORLD+0x318, 4, PRICES, head, len(pairs))
            for j, pair in enumerate(pairs):
                words(m, PRICES+16*((j+head) % 4), *pair)

    def token(self, cpu):
        require(self.regs[x.RDI] == 0x64768d8, "token unwrap")
        self.status = "!token"
        raise Stop

    def dex(self, cpu):
        r = self.regs
        require((r[x.RDI], r[x.RSI], r[x.RCX], r[x.R8]) == (0x7d3212, 43, 0x648c5f8, 0x648b990),
                "dex diagnostics")
        require(self.memory.read(r[x.RDX], 2) == 0x156, "dex failure payload")
        self.status = "!dex"
        raise Stop

    def resume(self, cpu):
        require(self.status == "!dex" and self.regs[x.RDI] == EXN, "resume exception")
        raise Stop

    def abort(self, cpu):
        require(self.status == "!abort", "double exception")
        raise Stop

    def pad(self, at, k):
        [(p, a)] = [(p, a) for lo, hi, p, a in self.pads if lo <= at < hi]
        require(a == k and p != 0, "cleanup action")
        self.regs[x.RAX] = EXN
        self.regs[x.RDX] = 0
        return self.start + p

    def step(self, row):
        at = row.va-self.start
        if at == 0x10b and self.fault == "index":
            # Simulate a successful binary-search callback with a stale index.
            require(self.regs[x.RAX] & 1 == 0, "expected initial lookup hit")
            self.regs[x.RDX] = MAX
        if at == 0x3aa and self.fault == "double":
            self.status = "!abort"
            return self.pad(at, 1)
        if at == 0x2d9 and self.fault == "infinity":
            self.xmm[0] = x.to_bits(float("inf"))
        try:
            nxt = super().step(row)
        except Stop:
            if at == 0x39a and self.status == "!dex":
                return self.pad(at, 0)
            raise
        if row.op == "jcc":
            self.edges.add((row.va, nxt))
        return nxt

    def evaluate(self, f, fault=None):
        self.setup(f)
        self.fault, self.status = fault, None
        try:
            returned = self.run(self.start, {x.RDI: OUT, x.RSI: f.bid, x.RDX: f.asset,
                                            x.RCX: f.price, x.R8: f.lots, x.R9: WORLD})
        except Stop:
            require(self.status, "stopped outside diagnostic")
            return self.status
        require(returned == OUT, "sret")
        status = self.memory.read(OUT, 2)
        if status == 0x1a2:
            return f"1a2 {self.memory.read(OUT+8,8)}"
        return f"{status:x}"


def verify_probes(image, pads, work):
    rows = list(dict.fromkeys(probes()))
    lines = "".join(f.line()+"\n" for f in rows)
    rust = subprocess.run([work/"fixture"], input=lines, capture_output=True, text=True, check=True)
    answers = rust.stdout.splitlines()
    require(len(answers) == len(rows), "Rust count")
    cpu = ProbeMachine(image, pads)
    observed = []
    for i, (f, answer) in enumerate(zip(rows, answers)):
        try:
            got = cpu.evaluate(f)
            require(got == answer, f"Rust {answer}, node {got}")
            observed.append(got)
        except Exception as e:
            raise ValueError(f"case {i} {f}") from e
    paired = set(cpu.seen)
    steps = cpu.steps
    counts = Counter(line.split()[0] for line in observed)
    require(set(counts) == {"1a2", "154", "10a", "b6", "6d", "!dex", "!token"}, "status coverage")
    require("1a2 0" in observed and f"1a2 {MAX}" in observed, "saturation")
    for layout in range(2):
        require(cpu.evaluate(Probe(layout=layout, asset=20_000), "double") == "!abort", "double unwind")
        require(cpu.evaluate(Probe(layout=layout), "infinity") == "1a2 0", "float guard")
        reference = cpu.evaluate(Probe(layout=layout, hype_price=0))
        require(cpu.evaluate(Probe(layout=layout), "index") == reference, "range guard fallback")
    coverage = {}
    for start in STARTS:
        ins = decode(get(image, start, 957), start)
        normal = [hex(i.address) for i in ins if i.address not in paired]
        gaps = [hex(i.address) for i in ins if i.address not in cpu.seen]
        missing_edges = []
        for i in ins:
            if i.mnemonic.startswith("j") and i.mnemonic != "jmp":
                for successor in (i.address+i.size, i.operands[0].imm):
                    if (i.address, successor) not in cpu.edges:
                        missing_edges.append([hex(i.address), hex(successor)])
        require(gaps == [hex(start + 0x3a0)] and not missing_edges, "guard coverage")
        coverage[hex(start)] = {"count": len(ins), "paired_gaps": normal,
                                "with_controls_gaps": gaps, "unseen_conditional_edges": missing_edges}
    (work/"inputs.txt").write_text(lines, encoding="utf-8")
    (work/"rust.txt").write_text(rust.stdout, encoding="utf-8")
    (work/"node.txt").write_text("".join(s+"\n" for s in observed), encoding="utf-8")
    require((work/"rust.txt").read_bytes() == (work/"node.txt").read_bytes(), "output bytes")
    print(f"{len(rows)} priority probes agree, {steps} interpreted steps, six additional controls")
    print("statuses", dict(sorted(counts.items())))
    print("instruction gaps", coverage)
    return {"cases": len(rows), "steps": steps, "counts": counts, "coverage": coverage,
            "double_fault_controls": 2, "infinity_controls": 2, "stale_index_controls": 2}


def mutation_checks(image, pads):
    checks = [
        ("special tag", 0x57ccc33, 0x0a, 0x0b, {"special": -1}),
        ("product bound", 0x57cccec, 0xfe, 0xfd, {"price": HIGH-2, "lots": 1}),
        ("conversion bound", 0x57ccd1a, 0xcc, 0xcb, {"price": MAX//10000, "lots": 1, "quote": 0}),
        ("quote factor", 0x57ccd35, 0x64, 0x65, {}),
        ("bid condition", 0x57ccde9, 0x82, 0x83, {"bid": 101_000_000}),
        ("success tag", 0x57cce87, 0xa2, 0xa3, {}),
        ("conversion tag", 0x57cce8d, 0x6d, 0x6e, {"price": MAX//10000+1, "lots": 1}),
    ]
    results = {}
    for i, base in enumerate(STARTS):
        for name, site, before, after, kwargs in checks:
            addr = site + base - STARTS[0]
            require(image.blob[image.offset(addr)] == before, "mutant byte")
            row = Probe(layout=i, **kwargs)
            normal = ProbeMachine(image, pads).evaluate(row)
            changed = ProbeMachine(image, pads, {addr: after}).evaluate(row)
            require(changed != normal, name)
            results[hex(addr)] = [name, before, after, normal, changed]
    print(f"detected {len(results)}/{len(checks)*2} interpreted code mutations")
    return results
