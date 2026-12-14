"""RE-010. Indexed outcome orders on the three #115 spot batch paths."""
import argparse
from collections import Counter
from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/"RE-010-node115-exchange-spot-orders"/"verify.py"
spec = importlib.util.spec_from_file_location("spot_cases", SOURCE)
s = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = s
spec.loader.exec_module(s)
b, p, d, x = s.b, s.p, s.d, s.x
ROOT, WORK, OUT = p.ROOT, p.WORK, p.WORK/"outcome-orders"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == s.TARGET, "node #115")
STATE, RESULT, PATHS = p.STATE, p.RESULT, s.PATHS
ROW, MAP, CTRL, PAIR, ASSOC, QUESTIONS, ACCOUNT, ASSETS, NAME = [
    STATE+k for k in (0x10000, 0x10100, 0x10200, 0x10240, 0x10280, 0x10300, 0x10400, 0x10500, 0x10600)]
SLOTS = {0x64e9620: 0x3c4a9b0, 0x64e9600: 0x3c059f0, 0x64e4eb8: 0x3c11b90,
         0x64e4ee8: 0x3c06980, 0x64e4f78: 0x3c0f570, 0x64e4f80: 0x3d1a070, 0x64e4ef0: 0x434f580}
REAL = {0x47172c0, 0x45927a0, 0x3ed2180, 0x469f430, 0x46deb90, 0x3dd6950,
        0x22f0470, 0x5b01050, 0x4716cc0, 0x46de680, 0x45584b0, 0x2894640,
        0x517a600, 0x43bd910} | set(SLOTS.values())
ID = 41
BASE = 100_000_000 + 10*ID
EMPTY = (0, 0, 0)
STANDARD = (47_000_000, 52_000_000, 50_000_000)
OTHER = (49_000_000, 51_000_000, 50_000_000)
QUOTE = b"USDC"


@dataclass(frozen=True)
class Fixture(s.Fixture):
    rows: tuple = (s.order(50_000_000, lots=2, asset=BASE),)
    levels: tuple = STANDARD
    other: tuple = OTHER
    side: int = 0
    paused: bool = False
    association: int = 0
    layout: int = 0
    total: int = 0

    def line(self):
        return " ".join(map(str, (*self.other, self.side, int(self.paused), self.association, self.layout,
                                  self.total, super().line())))


class Replay(s.Replay):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        c, m = self.cpu, self.mem
        c.real |= REAL
        m.statics.update(SLOTS)
        m.statics[0x64fd9a8] = 0
        self.hashes = {k: c.run(0x47172c0, {x.RDI: 17, x.RSI: 29, x.RDX: k}) for k in (1, 3)}
        step = c.step

        def observe(row):
            if row.va in (0x28951de, 0x517b18e, 0x517c27e):
                self.reference = c.regs[x.RAX]
            if row.va in (0x22f0470, 0x5b01050):
                ptr = c.regs[x.RDX]
                self.best = (m.read(ptr, 8), m.read(ptr+8, 8))
            return step(row)

        c.step = observe
        allocate = c.slots[0x6355830]

        def alloc(cpu):
            if cpu.regs[x.RDI] in (40, 48) or (cpu.regs[x.RDI] == 32 and self.live):
                require(NAME+0x80 not in self.live, "sort scratch")
                self.live[NAME+0x80] = cpu.regs[x.RDI]
                cpu.regs[x.RAX] = NAME+0x80
                return
            if cpu.regs[x.RDI] == len(QUOTE):
                cpu.regs[x.RAX] = NAME+0x40
            else:
                allocate(cpu)

        c.slots[0x6355830] = alloc

        def grow(cpu):
            addr, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
            require(self.live[addr] == 32 and size == 64, "median vector growth")
            self.live[addr] = size
            cpu.regs[x.RAX] = addr

        m.statics[0x64df588] = 0x64df588
        c.slots[0x64df588] = grow

    def setup_spot(self, entry, f):
        super().setup_spot(entry, f)
        self.best, self.reference = None, None
        m = self.mem
        m.write(STATE+0xa8, 8, 4)
        m.write(STATE+0xb8, 8, 4)
        m.put_bytes(d.TOKENS+0x38, struct.pack("<QQ", NAME, len(QUOTE)))
        m.put_bytes(NAME, QUOTE)
        m.write(s.PAIRS+32, 8, 3)
        m.put_bytes(PAIR, struct.pack("<2Q", 0, 1))
        for i, token in enumerate((1, 3)):
            address = d.TOKENS + token*0x158
            m.put_bytes(address+0x48, bytes((f.sz, f.wei)))
            length = 0 if f.layout == (i+1) else 1
            m.put_bytes(address+0x50, struct.pack("<3Q", 1, PAIR+i*8, length))
        # Both tokens normally have reverse entries. Construct the table
        # with hash tags and wraparound bytes from 0x47172c0.
        m.put_bytes(STATE+0xd8, struct.pack("<9Q", 2, MAP, 2, CTRL, 15, 12, 2, 17, 29))
        tags = bytearray([255]*16)
        for i, k in enumerate((1, 3)):
            h = self.hashes[k]
            slot = h & 15
            while tags[slot] != 255:
                slot = (slot+1) & 15
            tags[slot] = h >> 57
            m.write(CTRL-8-slot*8, 8, i)
            m.put_bytes(MAP+i*24, struct.pack("<3Q", h, k, ID+int(f.layout == 3+i)))
        m.put_bytes(CTRL, tags*2)
        m.put_bytes(STATE+0x168, struct.pack("<3Q", 1, ROW, int(f.layout != 5)))
        m.write(ROW+0x98, 8, ID)
        m.write(ROW+0x18+f.side*32, 8, 1)
        m.write(ROW+0x38-f.side*32, 8, 3)
        if f.association:
            m.put_bytes(STATE+0x120, struct.pack("<3Q", 1, ASSOC, 1))
            m.put_bytes(ASSOC+8, struct.pack("<2Q", ID, 71))
            m.put_bytes(STATE+0x1b0, struct.pack("<3Q", 1, QUESTIONS, 1))
            m.write(QUESTIONS+0x70, 8, 71)
            m.write(QUESTIONS+0x30, 8, ID+f.association-1)
        m.write(STATE+0x2a8, 1, int(f.paused))
        m.put_bytes(STATE+0x3f0, struct.pack("<3Q", 1, ACCOUNT, 1))
        m.put_bytes(ACCOUNT+0x58, f.user)
        m.put_bytes(ACCOUNT, struct.pack("<4Q", 1, ASSETS, 0, 1))
        m.put_bytes(ASSETS, struct.pack("<4Q", 1, f.total, f.total//2, 127))
        book = d.BOOKS+0x120
        for i, px in enumerate(f.other[:2]):
            level = d.BOOKS+0x800+i*0x100
            m.put_bytes(book+0xa8+i*32, struct.pack("<4Q", 2, level, 0, int(bool(px))))
            m.write(level, 8, px if i else -px)
        m.write(book+0x108, 8, f.other[2])

    def batch(self, entry, f):
        answer = super().batch(entry, f)
        if answer.startswith("200 ") and self.mem.read(RESULT+8, 8) == len(QUOTE):
            require(self.mem.read(RESULT+24, 8) == len(QUOTE), "quote length")
            name = self.mem.bytes_at(self.mem.read(RESULT+16, 8), len(QUOTE))
            require(name == QUOTE, "quote data")
            answer += f" {name.hex()} {self.mem.read(RESULT+32, 8)}"
        # Delivered by the two book helpers. Record only reached boundaries.
        return " ".join(map(str, [self.reference if self.reference is not None else -1,
                                  *(self.best or (-1, -1)), answer]))


def fixture(side=0, price=50_000_000, lots=2, buy=1, tif=2, asset=None,
            kind=2, market=0, trigger=50_000_000, **kwargs):
    row = s.order(price, lots, asset=BASE+side if asset is None else asset, buy=buy,
                  tif=tif, kind=kind, market=market, trigger=trigger)
    return Fixture(rows=(row,), side=side, **kwargs)


def cases(image):
    yield fixture()
    for side in (0, 1):
        for layout in (2, 4):
            for other in (EMPTY, (0, 0, 95_000_000), (12_000_000, 40_000_000, 0)):
                yield fixture(side, layout=layout, other=other, levels=(0, 20_000_000, 10_000_000))
        for asset in (10000, BASE-1, BASE, BASE+1, BASE+2, BASE+10, 0xffffffff):
            for layout in range(6):
                yield fixture(side, asset=asset, layout=layout)
        for fixed in (False, True):
            for paused in (False, True):
                for association in (0, 1, 2):
                    for halt in (0, 1):
                        for vault in (False, True):
                            yield fixture(side, fixed=fixed, paused=paused, association=association,
                                          halt=halt, vault=vault, limit=-1 if vault else s.MAX)
        for buy in (0, 1):
            for total in (0, 999_999, 1_000_000, 1_999_999, 2_000_000, 2_999_999, 3_000_000):
                for user in (b.CHILD, b"\xff"*20, b"\xee"*20, b"\xee"*19+b"\xef"):
                    for lots in (1, 2):
                        yield fixture(side, 1000, lots, buy, total=total, user=user)
            for price in (1, 999, 1000, 1001, 1_000_001, 49_999_000, 50_000_000, 50_001_000,
                          99_998_000, 99_999_000, 99_999_001, 100_000_000, 101_000_000):
                for lots in (1, 2, 100001):
                    yield fixture(side, price, lots, buy)
            for trigger in (999, 1000, 1001, 1_000_000, 50_000_000, 100_000_000):
                for market in (0, 1):
                    yield fixture(side, 50_000_000, 2, buy, kind=0, trigger=trigger, market=market)
            for levels, other in [
                (EMPTY, EMPTY), (STANDARD, EMPTY), (EMPTY, OTHER),
                ((0, 0, 1000), (0, 0, 45_000_000)), ((1000, 0, 0), EMPTY),
                ((0, 15_000_000, 0), (0, 21_000_000, 0)),
                ((48_000_000, 52_000_000, 53_000_000), (54_000_000, 66_000_000, 34_000_000)),
                ((1000, 7000, 5000), (0, 50_000_000, 100_000_000)),
                ((1000, 7000, 5000), (0, 100_000_000, 1)),
                ((1000, 7000, 5000), (0, 100_000_001, 1)),
                ((1000, 7000, 5000), (0, 100_000_001, 100_000_001)),
            ]:
                for price in (1_000, 50_000_000, 51_000_000, 99_999_000):
                    for lots in (1, 2, 3):
                        yield fixture(side, price, lots, buy, levels=levels, other=other, total=5_000_000)
        for tif in (0, 1):
            for levels in (EMPTY, (0, 52_000_000, 51_000_000), STANDARD):
                yield fixture(side, 49_000_000, 3, tif=tif, levels=levels, bid=100_000_000, grouping=3)
        for price in (1_000, 50_000_000, 100_000_000):
            yield fixture(side, price, active=False)
    rng = random.Random(0x1150193)
    for _ in range(240):
        def levels():
            lo, hi = sorted(rng.sample(range(1, 100000), 2))
            return tuple(v*1000 if rng.randrange(4) else 0 for v in (lo, hi, rng.randrange(1,100000)))
        yield fixture(rng.randrange(2), rng.randrange(1, 100001)*1000, rng.randrange(1, 8),
                      rng.randrange(2), levels=levels(), other=levels(), total=rng.randrange(1, 10)*1000000)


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
        counts = Counter(hex(int(reply.split()[3])) for reply in replies)
        result["paths"][hex(entry)] = dict(statuses=counts, sha256=digest(data), steps=r.cpu.steps)
        print(hex(entry), len(tasks), dict(counts), flush=True)
        if previous is not None:
            for i, (a, c) in enumerate(zip(previous, replies, strict=True)):
                require(a == c, f"case {i}: layouts differ {a} vs {c}")
        previous = replies
    require(REAL <= observed, f"unreached helpers {list(map(hex, REAL-observed))}")
    functions = {}
    for addr in sorted(observed & (p.REAL | b.HELPERS | d.HELPERS | s.REAL | REAL | PATHS.keys())):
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
        prices, best_bid, best_ask, reply = b.split(" ", 3)
        ra, rb, rc, actual_reply = a.split(" ", 3)
        if prices != "-1":
            require(ra == prices, f"case {i}: reference {ra}, target {prices}")
        if best_bid != "-1":
            require((rb,rc) == (best_bid,best_ask), f"case {i}: bbo {rb,rc}, target {best_bid,best_ask}")
        a, b = actual_reply, reply
        require(a == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)


def bindings(image):
    checks = s.bindings(image)
    slots = p.SLOTS | d.SLOTS | s.SLOTS | SLOTS
    require(all(image.relative()[k] == v for k, v in slots.items()), "indexed outcome slots")
    checks["slots"].update({hex(k):hex(v) for k, v in SLOTS.items()})
    def add(parent, pc, dest):
        require(image.fde(pc)[0] == parent, "parent")
        n = 6 if dest in slots else 5
        raw = blob(image, pc, n)
        require(raw[:-4] == (b"\xff\x15" if n == 6 else b"\xe8") and
                pc+n+struct.unpack("<i", raw[-4:])[0] == dest, "edge")
        checks["calls"].append([hex(parent), hex(pc), raw.hex(), hex(slots.get(dest, dest))])
    for entry, delta in zip(PATHS, [0, 0x517b188-0x28951d8, 0x517c278-0x28951d8], strict=True):
        row = PATHS[entry][0]
        for pc, dest in [(0x28951d8, 0x64e4e90), (0x2895516, 0x64e4ee0), (0x2895546, 0x64e4eb8),
                         (0x28955a0, 0x5b01050 if delta else 0x22f0470),
                         (0x28955ff, 0x5a01310 if delta else 0x2892150), (0x28956bd, 0x64e6a90)]:
            add(row, pc+delta, dest)
    for parent, pairs in {
        0x46aac00: [(0x46aac29, 0x46aa570), (0x46aac6f, 0x64e5a60)],
        0x3c11570: [(0x3c11754, 0x64e9620), (0x3c11785, 0x64e9600), (0x3c11804, 0x3dd6950),
                    (0x3c11816, 0x452aec0), (0x3c11862, 0x64e9558)],
        0x3c11b90: [(0x3c11d4b, 0x64e9620), (0x3c11d85, 0x46df360)],
        0x3c4a9b0: [(0x3c4ab2c, 0x469f430), (0x3c4ab46, 0x469f430)],
        0x469f430: [(0x469f757, 0x64e4ee8), (0x469f789, 0x64e4ee8)],
        0x46deb90: [(0x46debf0, 0x64e4ee8), (0x46dec48, 0x64e4ee8)],
        0x22f0470: [(0x22f04e1, 0x64e4f78), (0x22f050d, 0x64e4f80)],
        0x5b01050: [(0x5b010c1, 0x64e4f78), (0x5b010ed, 0x64e4f80)],
        0x3c0f570: [(0x3c0f5ad, 0x4716cc0), (0x3c0f5db, 0x46de680), (0x3c0f5eb, 0x64e4ef0)],
    }.items():
        for pc, dest in pairs:
            add(parent, pc, dest)
    fields = []
    for pc, disp, label in [(0x3bfd0d7, 0x370, b"user_states"), (0x3bfd161, 0x510, b"token_to_max_supply")]:
        data = blob(image, pc, 22)
        require(image.fde(pc)[0] == 0x3bfd020 and data[:10] ==
                b"\x48\x8d\x8b"+struct.pack("<I", disp)+b"\x48\x8d\x35", "field")
        address = pc+14+struct.unpack_from("<i", data, 10)[0]
        require(blob(image, address, len(label)) == label and data[17:] ==
                b"\xba"+struct.pack("<I", len(label)), "label")
        fields.append([hex(pc), data.hex(), hex(address), hex(disp), label.decode()])
    checks["clearinghouse"] = fields
    return checks


def controls(image, tasks, replies):
    def index(status):
        return next(i for i, r in enumerate(replies) if int(r.split()[3]) == status)
    shared = [
        (0x3d1a275, 0xe8, 0xe7, 0),  # tick
        (0x3d1a1c4, 0, 1, 0),        # minimum
        (0x3c4aba4, 0x47, 0x42, 0),  # highest bid
        (0x3c4abc5, 0x42, 0x47, 0),  # lowest ask
        (0x3c06b04, 0, 1, 0),        # complement
        (0x3c0faad, 0x18, 0x17, tasks.index(fixture(price=99_999_000))),
        (0x3c0f5f5, 0x93, 0x97, tasks.index(fixture(price=1000, lots=1, buy=0, total=1_000_000))),
        (0x3c11790, 0, 1, tasks.index(fixture(levels=EMPTY, other=EMPTY, total=5_000_000))),
        (0x3bf06ee, 0xb9, 0xba, index(0xb9)),
    ]
    records = []
    for entry, (paused, fallback, cmp) in zip(PATHS, [(0x22e812b, 0x22e8141, 0x22f05ed),
                                                     (0x5af1b0b, 0x5af1b21, 0x5b011cd),
                                                     (0x5af1d4b, 0x5af1d61, 0x5b011cd)], strict=True):
        for pc, old, new, i in shared + [(paused, 7, 6, index(0x193)),
                                         (fallback, 0x92, 0x91, index(0x192)), (cmp, 0x73, 0x77, 0)]:
            require(blob(image, pc, 1)[0] == old, f"mutation source {pc:#x}")
            changed = Replay(image, {pc: new}).batch(entry, tasks[i])
            require(changed != replies[i], f"undetected mutation {pc:#x}: {changed}")
            records.append(dict(entry=hex(entry), at=hex(pc), index=i, original=old, replacement=new,
                                before=replies[i], after=changed))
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
    result["references"] = sum(r.split()[0] != "-1" for r in replies)
    result["quotes"] = sum(r.split()[1] != "-1" for r in replies)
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
