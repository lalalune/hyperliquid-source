"""RE-010. Priority bids, converted requirements and available balances on node #115."""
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
SOURCE = HERE.parent/"RE-010-node115-exchange-builder-fees"/"verify.py"
spec = importlib.util.spec_from_file_location("builder_cases", SOURCE)
b = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = b
spec.loader.exec_module(b)
p, x = b.p, b.x
require, blob, digest = p.require, p.blob, p.digest
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == b.TARGET, "node #115")
ROOT, WORK, OUT = p.ROOT, p.WORK, p.WORK/"priority"
STATE, ARG, USER, RESULT, ROWS = p.STATE, p.ARG, p.USER, p.RESULT, p.ROWS
PAIRS, TOKENS, PRICES, BALANCE, PENDING, BOOKS = [
    STATE + k for k in (0xc000, 0xc900, 0xd000, 0xd300, 0xd600, 0xe000)]
MAX = (1 << 64)-1
# Batch -> collect, row cost, book selector, top of book, converted charge.
PATHS = {
    0x2d417c0: (0x234f1b0, 0x294c250, 0x276e000, 0x22f6370, 0x2c2ebc0),
    0x59308b0: (0x5ba3380, 0x543f7c0, 0x5b03ae0, 0x50eaf10, 0x556daa0),
    0x59316a0: (0x5b8b260, 0x54413e0, 0x5b03a10, 0x50eaf10, 0x556df00),
}
SLOTS = {0x64e7810: 0x3c49220, 0x64e7168: 0x3c49360, 0x64e7858: 0x63f08e0,
         0x64dfaf8: 0x63efec0, 0x64e7f08: 0x3c3b8e0, 0x64e4ea8: 0x4524e40}
HELPERS = {0x45547e0, 0x4556850, 0x4557ad0, 0x4217e60, 0x434f660}
HELPERS |= {v for vs in PATHS.values() for v in vs} | (set(SLOTS.values()) - {0x4524e40})


@dataclass(frozen=True)
class Fixture:
    # B is the full caller. C injects pairs at the conversion boundary.
    mode: str = "B"
    bid: int = 100_000_000
    hype: int = 2
    prices: tuple = (1, 350, 100)
    decimals: tuple = (8, 8, 2, 5, 2, 4)
    quotes: tuple = (0, 1)
    layout: int = 0
    alias: int = 0
    builder: int = 0
    balance: int = 2_001_000
    pending: int = 0
    levels: tuple = (9999, 10001, 11000, 11003)
    inputs: tuple = ((0, 1),)
    tif: int = 0

    def line(self):
        return " ".join(map(str, (self.mode, self.bid, self.hype, *self.prices, *self.decimals,
                                  *self.quotes, self.alias, self.builder, self.balance, self.pending,
                                  *self.levels, self.tif, *(word for pair in self.inputs for word in pair))))


class Replay(b.Builder):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        c, m = self.cpu, self.mem
        c.real |= HELPERS
        m.statics.update(SLOTS)
        allocate, release = c.slots[0x6355830], c.slots[0x635de30]
        step = c.step

        def alloc(cpu):
            if cpu.regs[x.RDI] == 64:
                require(not self.pairs, "pair reserve")
                self.pairs = True
                cpu.regs[x.RAX] = PAIRS
            else:
                allocate(cpu)

        def free(cpu):
            if cpu.regs[x.RDI] == PAIRS:
                require(cpu.regs[x.RSI] == 64, "pair release")
                self.released.append(PAIRS)
            else:
                release(cpu)

        def drop(cpu):
            require(m.read(cpu.regs[x.RDI], 2) in (0x10a, 0x6d, 0xb6), "scalar drop")

        def overflow(cpu):
            require(cpu.regs[x.RDI] == 0, "overflow diagnostic")
            self.saturated += 1

        def observe(row):
            if row.va == 0x3c3b8e0:
                require(m.bytes_at(c.regs[x.RSI], 20) == self.expected, "balance key")
                self.required = c.regs[x.RBX]
            return step(row)

        c.step = observe
        c.slots.update({0x6355830: alloc, 0x635de30: free, 0x4524e40: overflow})
        c.calls.update({a:drop for a in (0x2c94f00, 0x5630000, 0x29ec3c0)})

    def index(self, at, data, items, stride, key_at, value_stride):
        m = self.mem
        items = sorted(items)
        if self.layout == 1:
            m.put_bytes(at, struct.pack("<4Q", p.LIMIT, data, 0, len(items)))
            m.write(data+{16: 0xba, 40: 0x196, 48: 0x1ee}[stride], 2, len(items))
            for i, (k, v) in enumerate(items):
                m.put_bytes(data+key_at+i*len(k), k)
                m.write(data+{16: 0x60, 40: 0, 48: 8}[stride]+i*value_stride, 8, v)
        else:
            start = 3 if self.layout == 2 else 0
            m.put_bytes(at, struct.pack("<4Q", 4, data, start, len(items)))
            for i, (k, v) in enumerate(items):
                pos = data+((start+i) % 4)*stride
                m.put_bytes(pos, k)
                m.write(pos+(8 if stride == 16 else 24), 8, v)

    def setup(self, entry, f):
        self.layout, self.pairs, self.leaf, self.released = f.layout, False, False, []
        self.saturated, self.required = 0, None
        self.expected = b.OWNER if f.alias else b.CHILD
        self.fixture = b.Fixture(alias=f.alias, grouping=3, approval=99 if f.builder == 2 else 100)
        rows = tuple(p.order(tif=f.tif, lots=n, asset=a, reduce=int(n == 0))
                     for a, n in f.inputs) if f.mode == "B" else (p.order(),)
        self.case = p.Case(rows=rows)
        self.state(entry, self.fixture)
        m = self.mem
        owner = STATE+p.PATHS[entry][1]
        m.put_bytes(PAIRS, bytes(0x4200))
        m.write(STATE+0x80, 4, int(f.hype >= 0))
        m.write(STATE+0x88, 8, f.hype)
        m.put_bytes(STATE+0xa8, struct.pack("<3Q", 3, TOKENS, 3))
        for i in range(3):
            m.put_bytes(TOKENS+i*0x158+0x48, bytes(f.decimals[2*i:2*i+2]))
        self.index(STATE+0x318, PRICES, [(struct.pack("<Q", i), v) for i, v in enumerate(f.prices)
                                      if v >= 0], 16, 8, 8)
        for i in range(2):
            house = b.HOUSE + i*0x510
            if i:
                m.copy(house, b.HOUSE, 0x510)
                m.write(house+0x50, 8, i)
            m.write(house+0x58, 8, f.quotes[i])
            book = BOOKS+i*0x800
            m.put_bytes(b.DEXES+i*0x200, struct.pack("<3Q", 1, book, 1))
            for side in range(2):
                level = f.levels[i*2+side]
                data = book+0x200+side*0x200
                start = int(f.layout == 2)
                m.put_bytes(book+0xa8+side*32, struct.pack("<4Q", 2, data, start, int(level != 0)))
                m.write(data+start*0x88, 8, level if side else -level)
        if f.mode == "C":
            m.put_bytes(PAIRS, b"".join(struct.pack("<QQ", a, v) for a, v in f.inputs))
            return
        m.put_bytes(owner+0x3858+32, struct.pack("<3d", 0.0, 0.5, 1.0))
        for offset, addr, k, v, stride in ((0x228, BALANCE, 0x110, f.balance, 48),
                                            (0x268, PENDING, 0xb8, f.pending, 40)):
            items = [(bytes(20), 7), (bytes([255])*20, 19)]
            if v >= 0:
                items.append((self.expected, v))
            self.index(owner+0xd88+offset, addr, items, stride, k, stride-24)
        m.put_bytes(ROWS, b"".join(rows))
        m.put_bytes(ARG, struct.pack("<3Q", len(rows), ROWS, len(rows)))
        if f.builder == 0:
            m.write(ARG+24, 8, p.LIMIT)
        m.write(ARG+84, 4, f.bid)

    def run(self, entry, f):
        self.setup(entry, f)
        c, m = self.cpu, self.mem
        c.seen.clear()
        charge = PATHS[entry][-1]
        if f.mode == "C":
            ret = c.run(charge, {x.RDI: RESULT, x.RSI: STATE, x.RDX: PAIRS,
                                 x.RCX: len(f.inputs), x.R8: f.bid})
        else:
            ret = c.run(entry, {x.RDI: RESULT, x.RSI: ARG, x.RDX: USER, x.RCX: STATE})
        require(ret == RESULT, "return address")
        status = m.read(RESULT, 2)
        fields = [status]
        if f.mode == "C":
            if status == 0x1a2:
                fields.append(m.read(RESULT+8, 8))
        else:
            require(self.released.count(ROWS) == 1, "input lifetime")
            require(self.released.count(PAIRS) == int(self.pairs), "pairs lifetime")
            require(self.released.count(p.STORAGE) == int(status != 0x1a2 and
                    0x5962af0 in c.seen), "prepared lifetime")
            if status == 0x196:
                fields.append(m.read(RESULT+4, 4))
            if self.required is not None:
                fields.append(self.required)
            if status == 0x1a2:
                require(m.read(RESULT+92, 4) == f.bid, "bid output")
        return " ".join(map(str, fields))


def cases():
    rng = random.Random(0x1150b8)
    bound = MAX//10_000
    for layout in range(3):
        f = Fixture(layout=layout)
        for alias in (0, 1):
            for builder in (0, 1, 2):
                for balance, pending in ((-1, -1), (MAX, MAX), (2_000_998, 0), (2_000_999, -1),
                                         (2_001_000, 1), (2_001_000, 2), (0, 1), (MAX, 0)):
                    yield replace(f, alias=alias, builder=builder, balance=balance, pending=pending)
        for tif in (0, 1):
            for bid in (0, 1, 99, 99_999_999, 100_000_000, 100_000_001):
                for levels in ((0, 0), (0, 12345), (9000, 0), (9, 11), (10101, 10104)):
                    for asset in (0, 110_000):
                        yield replace(f, bid=bid, tif=tif, levels=levels*2, inputs=((asset, 2),))
        for levels in ((1, 2), (0, 0), (10**15-1, 10**15), (20000, 20001)):
            for lots in (0, 1, 2, 10_000, 50_000_000):
                for hype in (-1, 2):
                    yield replace(f, hype=hype, levels=levels*2, inputs=((0, lots),))
        for index in range(4):
            for n in (0, 1, 2):
                inputs = [(0, 1)]*4
                inputs[index] = (110_000, n)
                yield replace(f, levels=(1, 2, 0, 12345), inputs=tuple(inputs))
        for _ in range(70):
            samples = tuple((rng.choice((0, 110000)), rng.randint(1, 400)) for _ in range(rng.randint(1, 4)))
            yield replace(f, inputs=samples, balance=rng.randrange(2_000_000_000),
                          pending=rng.randrange(10_000), bid=rng.randint(1, 100_000_000),
                          builder=rng.randrange(2), alias=rng.randrange(2),
                          levels=(1, rng.randint(2, 60_000), 10, rng.randint(11, 40_000)))
        f = replace(f, mode="C")
        for cost in (0, 1, 999, 1000, 10_001, 2**48, bound-1, bound, bound+1, MAX):
            for bid in (0, 1, 100_000_000, 101_000_000, 101_000_001):
                for a in (0, 10000):
                    yield replace(f, bid=bid, inputs=((a, cost),))
        for price in (-1, 1, 2, 3, 99, 100, 101, 10**12, MAX):
            for amount in (1, 10_000, bound):
                for hype in (-1, 0, 1, 2):
                    yield replace(f, prices=(1, price, price), hype=hype, inputs=((10_000, amount),))
        # Isolate checked sum, base charge saturation, and the strict fallback bound.
        for n in (99, 100, 101):
            yield replace(f, inputs=((0, bound),)*n)
        for v in (MAX//100-1, MAX//100, MAX//100+1):
            yield replace(f, prices=(1, v, 100), decimals=(8, 8, 2, 4, 2, 4), inputs=((10000, 1),))
        yield replace(f, prices=(1, 1, 3), inputs=((0, 1),))
        yield replace(f, inputs=())
        for _ in range(180):
            prices = tuple(rng.choice((-1, 1, 99, rng.getrandbits(64) or 1, rng.randrange(1, 10**8)))
                           for _ in range(3))
            sd1, sd2 = (rng.randint(0, 8) for _ in range(2))
            inputs = tuple((rng.choice((0, 10000)), rng.randrange(1, bound))
                           for _ in range(rng.randint(1, 6)))
            yield replace(f, decimals=(8, 8, sd1, sd1+rng.randrange(20), sd2, sd2+rng.randrange(20)),
                          hype=rng.randrange(3), prices=prices, quotes=(rng.randrange(3), rng.randrange(3)),
                          bid=rng.randint(1, 101_000_000), inputs=inputs)


def target(image, tasks):
    OUT.mkdir(exist_ok=True, parents=True)
    inputs = "".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"inputs").write_bytes(inputs)
    result = dict(sha256=TARGET, modes=Counter(f.mode for f in tasks), inputs=digest(inputs), paths={})
    previous, observed = None, set()
    for entry, helpers in PATHS.items():
        cpu = Replay(image)
        counts, replies, saturation = Counter(), [], 0
        cpu.cpu.step_limit = max(100000, cpu.cpu.step_limit)
        for i, f in enumerate(tasks):
            try:
                reply = cpu.run(entry, f)
            except Exception:
                print(hex(entry), i, f.line()[:250])
                print("recent instructions", *[hex(pc) for pc in list(cpu.cpu.cache)[-6:]])
                raise
            replies.append(reply)
            saturation += cpu.saturated
            counts[f.mode+" "+hex(int(reply.split()[0]))] += 1
        data = "".join(line+"\n" for line in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(data)
        observed.update(cpu.cpu.cache)
        print(hex(entry), len(tasks), dict(counts), saturation, "saturations", flush=True)
        result["paths"][hex(entry)] = dict(helpers=list(map(hex, helpers)), counts=counts,
                                           saturations=saturation, stream=digest(data))
        if previous is not None:
            require(previous == replies, "layout disagreement")
        previous = replies
    require(HELPERS <= observed, f"helpers {HELPERS-observed}")
    functions = {}
    for addr in sorted(observed & (p.REAL | b.HELPERS | HELPERS | PATHS.keys())):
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
    all_slots = p.SLOTS | SLOTS
    require(all(image.relative()[s] == addr for s, addr in all_slots.items()), "slot mismatch")
    edges = []
    for entry, sites in zip(PATHS, [(0x2d42139, 0x234f1d2, 0x294c2c5, 0x294c2d4, 0x2d42177, 0x2d421a8),
                                    (0x593122c, 0x5ba33a2, 0x543f835, 0x543f844, 0x5931266, 0x5931295),
                                    (0x593201c, 0x5b8b282, 0x5441455, 0x5441464, 0x5932056, 0x5932085)],
                            strict=True):
        collect, row, *_ = PATHS[entry]
        parents = (entry, collect, row, row, entry, entry)
        for parent, pc, dest in zip(parents, sites, (*PATHS[entry], 0x3c3b8e0), strict=True):
            require(image.fde(pc)[0] == parent, "caller")
            if dest == 0x3c3b8e0:
                raw = blob(image, pc, 6)
                require(raw[:2] == b"\xff\x15" and pc+6+struct.unpack("<i", raw[2:])[0] == 0x64e7f08,
                        "staking slot")
            else:
                raw = blob(image, pc, 5)
                require(raw[0] == 0xe8 and pc+5+struct.unpack("<i", raw[1:])[0] == dest, "direct edge")
            edges.append([hex(parent), hex(pc), raw.hex(), hex(dest)])
    scalars = {0x458cd0: 100_000_000.0, 0x4590b8: 1.01, 0x459220: 1.001}
    for addr, value in scalars.items():
        require(blob(image, addr, 8) == struct.pack("<d", value), "rodata")
    return dict(calls=edges, slots={hex(k): hex(v) for k, v in all_slots.items()},
                binary64={hex(a): struct.pack("<d", v).hex() for a, v in scalars.items()})


def controls(image, tasks, replies):
    cases = [tasks.index(f) for f in [
        Fixture(balance=2_000_999, pending=-1),
        Fixture(inputs=((0, 0),), levels=(1, 2)*2, hype=-1),
        Fixture(inputs=((0, 2),), levels=(9, 11)*2),
        Fixture(mode="C", inputs=((0, MAX//10_000),)),
        Fixture(balance=MAX),
        Fixture(mode="C", prices=(1, 1, 3)),
        Fixture(balance=2_001_000, pending=2),
        Fixture(mode="C", prices=(1, MAX//100, 100), decimals=(8, 8, 2, 4, 2, 4), inputs=((10000, 1),)),
    ]]
    tests = [(0, 0x86, 0x82), (1, 0x62, 0x63), (2, 0x47, 0x42),
             (3, 0xcb, 0xca), (4, 100, 99), (5, 1, 0), (4, 0xc0, 0xc1),
             (6, 0x2b, 0x03), (7, 0x43, 0x47)]
    sites = {
        0x2d417c0: (0x2d421b2, 0x294c326, 0x294c333, 0x2c2ec86, 0x2c2eca9, 0x2c2ee23, 0x2c2ef8c),
        0x59308b0: (0x593129f, 0x543f896, 0x543f8a3, 0x556db66, 0x556db89, 0x556dd03, 0x556de6c),
        0x59316a0: (0x593208f, 0x54414b6, 0x54414c3, 0x556dfc6, 0x556dfe9, 0x556e163, 0x556e2cc),
    }
    records = []
    for entry, addresses in sites.items():
        for pc, (index, old, new) in zip((*addresses, 0x3c3bbae, 0x3c4933a), tests, strict=True):
            i = cases[index]
            require(blob(image, pc, 1)[0] == old, f"mutation source {pc:#x}")
            changed = Replay(image, {pc: new}).run(entry, tasks[i])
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
    tasks = list(cases())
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
