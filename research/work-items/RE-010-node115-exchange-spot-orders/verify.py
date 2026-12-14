"""RE-010. Compare ordinary spot preparation through the caller's priority check."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/"RE-010-node115-exchange-priority"/"verify.py"
spec = importlib.util.spec_from_file_location("priority_cases", SOURCE)
d = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = d
spec.loader.exec_module(d)
b, p, x = d.b, d.p, d.x
ROOT, WORK, OUT = p.ROOT, p.WORK, p.WORK/"spot-orders"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == d.TARGET, "node #115")
STATE, ROWS, ARG, USER, RESULT = p.STATE, p.ROWS, p.ARG, p.USER, p.RESULT
PAIRS, HALTS, LIMITS, VAULT, FIXED, AUX = [STATE+k for k in (0xd100, 0xd900, 0xdc00, 0xf100, 0xf500, 0xf600)]
MAX = (1 << 64)-1
PATHS = {
    0x2d40ae0: (0x2894fa0, 0x2d417c0, 0x2d40cdf, 0x22e7f80, 0x294d730, 0x2c2e7e0),
    0x592fd30: (0x517af50, 0x59308b0, 0x592ff3f, 0x5af1960, 0x5440250, 0x556d6c0),
    0x5932490: (0x517c040, 0x59316a0, 0x593269f, 0x5af1ba0, 0x543fb50, 0x556d6c0),
}
SLOTS = {0x64e4ec0: 0x3c11a70, 0x64e4ec8: 0x3c07600, 0x64e4ed0: 0x3c09af0,
         0x64e4ed8: 0x3c4b1a0, 0x64e6a78: 0x3d1a200, 0x64e9558: 0x38d2790, 0x64e5a60: 0x3c087b0,
         0x64e4e90: 0x3c11570, 0x64e4ee0: 0x3c0f670, 0x64e6a90: 0x3c0f840,
         0x64e8128: 0x5962af0, 0x64e8118: 0x366af60, 0x64e8d40: 0x43bbcd0}
REAL = {0x29ae8c0, 0x29aea00, 0x2892150, 0x46aae30, 0x2891cb0, 0x593d7e0,
        0x593da30, 0x5a01310, 0x5a00fc0, 0x46aa570, 0x4556d70, 0x24cd450, 0x2db0710,
        0x24c5280, 0x57f8ff0, 0x4dc0590, 0x57f47c0, 0x46df360, 0x3dc44c0, 0x452aec0,
        0x43bd550, 0x2784bd0, 0x2345cf0, 0x22f6860, 0x50f9bc0, 0x50f90b0, 0x5b8b400,
        0x5b7db70, 0x50eb1a0} | set(SLOTS.values())
REAL |= {v for path in PATHS.values() for v in (path[0], *path[3:])}


def order(price=10000, lots=1, sz=2, quote=8, asset=10000, trigger=10000,
          dp=0, ds=0, dt=0, **kwargs):
    row = bytearray(p.order(d=2, price=1, lots=1, asset=asset, trigger=1, **kwargs))
    step = 10**max(0, 8-quote+sz)
    struct.pack_into("<QQ", row, 16, price*step+dp, lots*10**max(0, 8-sz)+ds)
    if row[9] != 2:
        struct.pack_into("<Q", row, 0, trigger*step+dt)
    return bytes(row)


@dataclass(frozen=True)
class Fixture:
    rows: tuple = (order(),)
    user: bytes = b.CHILD
    sz: int = 2
    wei: int = 8
    quote: int = 8
    halt: int = 0
    limit: int = MAX
    vault: bool = False
    fixed: bool = False
    levels: tuple = (9999, 10001, 10000)
    band: float = 0.25
    active: bool = True
    grouping: int = 0
    bid: int = 0
    fee: int = -1
    approved: int = 1000
    alias: bool = False
    balance: int = MAX
    hype: int = 2

    def line(self):
        return " ".join(map(str, (self.user.hex(), self.sz, self.wei, self.quote, self.halt, self.limit,
            int(self.vault), int(self.fixed), *self.levels, x.to_bits(self.band), int(self.active),
            self.grouping, self.bid, self.fee, self.approved, int(self.alias), self.balance,
            self.hype, *(row.hex() for row in self.rows))))


class Replay(d.Replay):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        c, m = self.cpu, self.mem
        c.real |= REAL
        m.statics.update(SLOTS)
        allocate, release = c.slots[0x6355830], c.slots[0x635de30]

        def alloc(cpu):
            n = cpu.regs[x.RDI]
            if n in (8, 16, 24, 32):
                address = AUX+n*8
                require(address not in self.live, "duplicate allocation")
                self.live[address] = n
                cpu.regs[x.RAX] = address
            else:
                allocate(cpu)

        def free(cpu):
            addr, n = cpu.regs[x.RDI], cpu.regs[x.RSI]
            if addr in self.live:
                require(self.live.pop(addr) == n, "median lifetime")
            else:
                release(cpu)

        def drop(cpu):
            require(m.read(cpu.regs[x.RDI], 2) in (0x156, 0x195, 0xfc), "lookup tag")

        c.calls[0x46ec470] = drop
        c.slots.update({0x6355830:alloc, 0x635de30:free})

    def setup_spot(self, entry, f):
        shadow = PATHS[entry][1]
        self.live = {}
        self.setup(shadow, d.Fixture(inputs=((0, 1),), alias=int(f.alias), builder=int(f.fee >= 0),
            balance=f.balance, bid=f.bid, hype=f.hype, decimals=(f.quote, f.quote, f.sz, f.wei, 2, 4),
            levels=(*f.levels[:2], 9000, 11000)))
        self.case = p.Case(rows=f.rows, user=f.user)
        self.expected = b.OWNER if f.alias else f.user
        owner = STATE+p.PATHS[shadow][1]
        m = self.mem
        m.put_bytes(STATE+0x90, struct.pack("<3Q", 2, PAIRS, 2))
        m.put_bytes(owner+0x3ad8, struct.pack("<3Q", 2, d.BOOKS, 2))
        for i in range(2):
            m.put_bytes(PAIRS+32*i, struct.pack("<4Q", 1, 0, 0, 0))
        # Keep both sets of half-book headers clear of the bid level.
        m.copy(d.BOOKS+0x500, d.BOOKS+0x200, 0x88)
        m.write(d.BOOKS+0xb0, 8, d.BOOKS+0x500)
        m.write(d.BOOKS+0x108, 8, f.levels[2])
        m.copy(d.BOOKS+0x120, d.BOOKS, 0x120)
        m.put_bytes(STATE+0x378, struct.pack("<4Q", 1, HALTS, 0, int(f.halt >= 0)))
        m.put_bytes(HALTS, struct.pack("<QQ", 0, max(f.halt, 0)))
        m.put_bytes(STATE+0x590, struct.pack("<4Q", 1, LIMITS, 0, int(f.limit >= 0)))
        m.put_bytes(LIMITS, struct.pack("<QQ", 1, max(f.limit, 0)))
        if f.vault:
            m.put_bytes(owner+0xa18, struct.pack("<4Q", p.LIMIT, VAULT, 0, 1))
            m.write(VAULT+0x8ce, 2, 1)
            m.put_bytes(VAULT+0x7f0, f.user)
        if f.fixed:
            m.put_bytes(STATE+0x290, struct.pack("<3Q", FIXED, 0, 1))
            m.write(FIXED+0x62, 2, 1)
            m.write(FIXED+8, 8, 1)
        m.write(owner+0x4220, 8, x.to_bits(f.band))
        m.write(owner+0x4228, 8, int(not f.active))
        if f.fee >= 0:
            m.write(ARG+48, 8, f.fee)
            m.write(b.APPROVAL+32+24, 8, f.approved)
        m.put_bytes(USER, f.user)
        m.put_bytes(ROWS, b"".join(f.rows))
        m.put_bytes(ARG, struct.pack("<3Q", len(f.rows), ROWS, len(f.rows)))
        m.write(ARG+80, 4, f.grouping)

    def batch(self, entry, f):
        self.setup_spot(entry, f)
        c, m = self.cpu, self.mem
        c.seen.clear()
        ret = c.run(entry, {x.RDI: RESULT, x.RSI: ARG, x.RDX: USER, x.RCX: STATE})
        require(ret == RESULT, "return")
        status = m.read(RESULT, 2)
        parts = [status]
        if status == 0x1a2:
            count = m.read(RESULT+24, 8)
            require(m.read(RESULT+16, 8) == p.STORAGE and 0 < count <= 4, "vector")
            require(m.read(RESULT+88, 4) == f.grouping, "group")
            parts.extend(p.normalize(m.bytes_at(p.STORAGE+i*72, 72)) for i in range(count))
        elif status in (0x63, 0x64, 0x6c):
            parts.append(m.read(RESULT+8, 8))
        elif status == 0x104:
            n = m.read(RESULT+16, 8)
            require(n in (5, 22), "unsupported feature")
            parts.append(m.bytes_at(m.read(RESULT+8, 8), n).hex())
        elif status == 0xc8:
            parts.extend((m.read(RESULT+4, 4), m.read(RESULT+8, 8)))
        elif status in (0x78, 0x193):
            parts.append(m.read(RESULT+2, 1))
        elif status == 0x196:
            parts.append(m.read(RESULT+4, 4))
        if self.required is not None:
            parts.append(self.required)
        require(not self.live, "median release")
        require(self.released.count(ROWS) == int(bool(f.rows)), "inputs")
        require(self.released.count(d.PAIRS) == int(self.pairs), "cost release")
        require(self.released.count(p.STORAGE) == int(status != 0x1a2 and
                0x5962af0 in c.seen), "rows")
        return " ".join(map(str, parts))


def cases(image):
    yield Fixture()
    yield Fixture(rows=())
    for asset in (0, 1, 10000, 10001, 10002, 109999, 110000, 100000002):
        yield Fixture(rows=(order(asset=asset),))
    for sz in range(10):
        for quote in range(sz, 11):
            f = Fixture(sz=sz, wei=max(sz, 8), quote=quote)
            for price, lots, dp, ds in ((0, 0, 0, 0), (1, 1, 0, 0), (10000, 1, 0, 0),
                                       (10000, 1, 1, 0), (10000, 1, 0, 1), (10000, 0, 0, 0)):
                yield replace(f, rows=(order(price, lots, sz, quote, dp=dp, ds=ds),))
    for fixed in (False, True):
        for lots in (0, 1):
            for reduce in (0, 1):
                for halt in (-1, 0, 1):
                    for vault in (False, True):
                        for limit in (-1, 1_999_999, 2_000_000, 2_000_001):
                            yield Fixture(rows=(order(lots=lots, reduce=reduce),), halt=halt, limit=limit,
                                          vault=vault, fixed=fixed)
    for user in p.protected(image, 0x421a3c0):
        for reduce in (0, 1):
            for change in (0, 1):
                yield Fixture(rows=(order(reduce=reduce),), user=user[:19]+bytes([user[19]^change]))
    for tif in range(5):
        for active in (False, True):
            for client in (None, bytes(16), b"a"*16):
                for grouping in range(4):
                    yield Fixture(rows=(order(tif=tif, client=client),), active=active, grouping=grouping)
        for n in (4_999_999_999, 5_000_000_000, 5_000_000_001, 50_000_000_000, 50_000_000_001):
            yield Fixture(rows=(order(tif=tif, lots=n),))
    for lots in (0, 1, 2):
        yield Fixture(rows=(order(lots=lots),), wei=21)
    for price in (99_999, 100_000, 100_001, 100_010, 999_990, 1_000_001, 10**15, 10**15+1):
        yield Fixture(rows=(order(price=price),))
        for kind in (0, 1):
            for dt in (0, 1):
                yield Fixture(rows=(order(trigger=price, kind=kind, dt=dt),))
    for buy in (0, 1):
        for lots in (1, 45_454_545_454, 45_454_545_455, 55_555_555_555):
            for market in (0, 1):
                for grouping in range(3):
                    row = order(price=9000, kind=1, buy=buy, lots=lots, market=market)
                    yield Fixture(rows=(row,), grouping=grouping, fee=1001)
                    yield Fixture(rows=(row, order(dp=1)), grouping=grouping)
    for levels in ((0,0,0), (0,0,10000), (0,10001,0), (9999,0,0),
                   (0,10001,9998), (9997,0,10020), (9001,11002,0),
                   (9999,10005,10001), (9001,11002,8000), (9001,11002,10000), (9001,11002,12000)):
        # Probe both boundaries of the reference price band.
        median = sorted([v for v in levels[:2] if v]+[levels[2]])
        center = (median[(len(median)-1)//2]+median[len(median)//2])//2
        for factor in (0.75, 1.0, 1.25, 1.0/0.75):
            for delta in (-1, 0, 1):
                yield Fixture(rows=(order(price=max(1, int(center*factor)+delta)),), levels=levels)
    for alias in (False, True):
        for fee in (-1, 0, 101, 999, 1000, 1001, MAX):
            for approval in (99, 999, 1000, MAX):
                yield Fixture(fee=fee, approved=approval, alias=alias)
        for fee in (-1, 1000, 1001):
            for bid in (1, 99_999_999, 100_000_000, 100_000_001):
                for tif in (0, 1):
                    for levels in ((0,0,10000), (10000,10003,9999), (9999,10001,10000)):
                        yield Fixture(rows=(order(tif=tif),), bid=bid, grouping=3, fee=fee, alias=alias,
                                      levels=levels, balance=1_010_009)
    for hype in (-1, 2):
        for balance in (1_010_008, 1_010_009, 1_010_010, 1_010_011):
            yield Fixture(rows=(order(tif=0),), grouping=3, bid=100_000_000, balance=balance, hype=hype)
    for lots in (1, 2, 1844, 1845, 9224, 20000):
        yield Fixture(rows=(order(lots=lots),), levels=(10**15-2,10**15,10**15-1))
    rng = random.Random(0x115104)
    for _ in range(180):
        grouping = rng.choice((0, 0, 3))
        tif = rng.randrange(2)
        rows = tuple(order(price=rng.randint(7200, 13000), lots=rng.randint(1, 1_000_000),
                           buy=rng.randrange(2), tif=tif, asset=rng.choice((10000, 10001)))
                     for _ in range(rng.randint(1, 4)))
        yield Fixture(rows=rows, grouping=grouping, bid=rng.randint(1, 100_000_000) if grouping else 0,
                      alias=bool(rng.randrange(2)), balance=rng.randint(0, 10**10))


def target(image, tasks):
    OUT.mkdir(exist_ok=True, parents=True)
    raw = "".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"inputs").write_bytes(raw)
    result = dict(sha256=TARGET, batches=len(tasks), inputs=digest(raw), paths={})
    previous, observed = None, set()
    for entry in PATHS:
        r, replies = Replay(image), []
        for i, f in enumerate(tasks):
            try:
                replies.append(r.batch(entry, f))
            except Exception:
                print(hex(entry), i, f.line(), flush=True)
                print("recent decodes", *[hex(pc) for pc in list(r.cpu.cache)[-8:]], flush=True)
                raise
        observed.update(r.cpu.cache)
        data = "".join(reply+"\n" for reply in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(data)
        counts = Counter(hex(int(reply.split()[0])) for reply in replies)
        result["paths"][hex(entry)] = dict(statuses=counts, sha256=digest(data), steps=r.cpu.steps)
        print(hex(entry), len(tasks), dict(counts), flush=True)
        if previous is not None:
            for i, (a, c) in enumerate(zip(previous, replies, strict=True)):
                require(a == c, f"case {i}: layouts differ {a} vs {c}")
        previous = replies
    require(REAL <= observed, f"unreached helpers {list(map(hex, REAL-observed))}")
    functions = {}
    for addr in sorted(observed & (p.REAL | b.HELPERS | d.HELPERS | REAL | PATHS.keys())):
        start, end = image.exact_fde(addr)
        functions[hex(addr)] = dict(end=hex(end), sha256=digest(blob(image, start, end-start)))
    result["functions"] = functions
    return result, previous


def compare(expected):
    lib = WORK/"build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent],
                   cwd=ROOT, check=True)
    binary = OUT/"compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "--extern",
                    f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                    HERE/"compare.rs", "-o", binary], check=True)
    actual = subprocess.check_output([binary], input=(OUT/"inputs").read_bytes())
    (OUT/"rust").write_bytes(actual)
    for i, (a, b) in enumerate(zip(actual.decode().splitlines(), expected, strict=True)):
        require(a == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)


def bindings(image):
    all_slots = p.SLOTS | d.SLOTS | SLOTS
    require(all(image.relative()[s] == addr for s, addr in all_slots.items()), "slot mismatch")
    edges = []
    for entry, sites in zip(PATHS, [
        (0x289517a, 0x2d4133e, 0x2784c07, 0x2345d12, 0x294d79e, 0x2d41387, 0x2c2e8a7, 0x2d413bc),
        (0x517b12a, 0x5930538, 0x50f9bf7, 0x5b7db92, 0x54402be, 0x5930573, 0x556d787, 0x59305a2),
        (0x517c21a, 0x5932c98, 0x50f90e7, 0x5b8b422, 0x543fbbe, 0x5932cd3, 0x556d787, 0x5932d02),
    ], strict=True):
        prepare, _, call, gate, cost, balance = PATHS[entry]
        outer, inner, midpoint = (image.fde(sites[i])[0] for i in (2, 3, 4))
        require(midpoint == cost, "cost caller")
        parents = (entry, prepare, entry, outer, inner, cost, entry, balance, entry)
        targets = (prepare, gate, outer, inner, cost, 0x22f6860 if entry == 0x2d40ae0 else 0x50eb1a0,
                   balance, 0x64e7810, 0x64e7f08)
        for parent, pc, dest in zip(parents, (call, *sites), targets, strict=True):
            require(image.fde(pc)[0] == parent, "caller")
            n = 6 if dest in all_slots else 5
            raw = blob(image, pc, n)
            require(raw[:-4] == (b"\xff\x15" if n == 6 else b"\xe8") and
                    pc+n+struct.unpack("<i", raw[-4:])[0] == dest, "edge")
            edges.append([hex(parent), hex(pc), raw.hex(), hex(all_slots.get(dest, dest))])
    return dict(calls=edges, slots={hex(k): hex(v) for k, v in all_slots.items()})


def controls(image, tasks, replies):
    def find(tag, condition=lambda f: True):
        return next(i for i, (f, reply) in enumerate(zip(tasks, replies, strict=True))
                    if int(reply.split()[0]) == tag and condition(f))
    tests = [
        (find(0x1a2, lambda f: f.fee == 1000), 3, 0xe8, 0xe7),
        (find(0x104, lambda f: f.grouping == 1), 2, 4, 5),
        (tasks.index(Fixture(rows=(order(tif=1, lots=5_000_000_000),))), 3, 0x20, 0x1f),
        (find(0x84), 3, 0x84, 0x83), (find(0x85), 3, 0x85, 0x83),
        (find(0x1a2, lambda f: f.limit == 2_000_000), 0, 0x77, 0x73),
        (next(i for i, (f, r) in enumerate(zip(tasks, replies, strict=True))
              if f.bid and r.startswith("418 ") and int(r.split()[-1]) == f.balance), 1, 0x86, 0x82),
        (find(0x75), 3, 0x75, 0x74), (find(0x62), 3, 0x62, 0x61), (find(0x103), 3, 3, 2),
        (find(0x1a2, lambda f: f.levels == (0, 10001, 9998)), 3, 8, 16),
    ]
    records = []
    for entry, sites in zip(PATHS, [
        (0x2d41254, 0x2d4106a, 0x2895402, 0x28953b3, 0x289545c, 0x22e817f,
         0x2d413c5, 0x22e7fb7, 0x22e7fc1, 0x22e7fd0),
        (0x593046b, 0x59302a5, 0x517b3b2, 0x517b363, 0x517b40c, 0x5af1b5f,
         0x59305ab, 0x5af1997, 0x5af19a1, 0x5af19b0),
        (0x5932bcb, 0x5932a05, 0x517c4a2, 0x517c453, 0x517c4fc, 0x5af1d9f,
         0x5932d0b, 0x5af1bd7, 0x5af1be1, 0x5af1bf0),
    ], strict=True):
        for addr, (i, offset, old, new) in zip((*sites, 0x38d27eb), tests, strict=True):
            pc = addr + offset
            require(blob(image, pc, 1)[0] == old, f"mutation source {pc:#x}")
            changed = Replay(image, {pc: new}).batch(entry, tasks[i])
            require(changed != replies[i], f"undetected mutation {pc:#x}: {changed}")
            records.append(dict(entry=hex(entry), at=hex(pc), index=i, original=old,
                                replacement=new, before=replies[i], after=changed))
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = p.load()
    checked = bindings(image)
    tasks = list(cases(image))
    result, replies = target(image, tasks)
    result.update(checked)
    result["rust"] = compare(replies)
    result["mutations"] = controls(image, tasks, replies)
    print(TARGET, len(tasks)*len(PATHS), "matches,", len(result["mutations"]), "changes detected")
    path = HERE/"records.json"
    body = json.dumps(result, sort_keys=True, indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body == path.read_text(), "replay drift")


if __name__ == "__main__":
    main()
