"""RE-010. Compare perpetual preparation with three paths in Linux node #115."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
OUT = WORK / "perp-orders"
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# batch -> (row, state displacement, direct call)
PATHS = {
    0x2d417c0: (0x28946b0, 0, 0x2d419be),
    0x59308b0: (0x517a670, 0, 0x5930acc),
    0x59316a0: (0x517b760, 0xb70, 0x59318bc),
}
SLOTS = {0x64e5b38: 0x46aac00, 0x64e6a80: 0x421a3c0, 0x64e6a88: 0x4488300,
         0x64e4e88: 0x3d19870, 0x64e5ae8: 0x421a520, 0x64e5a90: 0x4488820,
         0x64e6dc0: 0x3c43150, 0x64e1890: 0x63efe40, 0x64e8130: 0x5962af0,
         0x64df4a0: 0x635de30, 0x64df480: 0x6355830}
REAL = {0x3bf0630, 0x25da0b0, 0x593d920, 0x2753840, 0x5aed270, 0x5aed4a0,
        0x2753b00, 0x5aed880, 0x5aed7f0, 0x2891f50, 0x5a01110, 0x2891e00,
        0x5a00e70, 0x276d0f0, 0x5b00f70, 0x2c6f290, 0x55ff9e0, 0x55ff970,
        0x4716be0, 0x455cb20, 0x5963650}
REAL |= {r for r, _, _ in PATHS.values()} | set(SLOTS.values()) - {0x635de30, 0x6355830}
STATE = x.HEAP_BASE
ARG, USER, RESULT, ROWS, STORAGE = [STATE + v for v in (0x5200, 0x5300, 0x5400, 0x5500, 0x5900)]
LIMIT = 1 << 63
NOW = 0x7fffd6de


def require(test, why):
    if not test:
        raise ValueError(why)


def digest(blob):
    return sha256(blob).hexdigest()


def load():
    data = x.BINARY.read_bytes()
    require(digest(data) == TARGET, "node #115 digest")
    return x.Image(data)


def blob(image, addr, size):
    i = image.offset(addr)
    return image.blob[i:i+size]


def order(d=2, price=10_000, lots=1, asset=0, kind=2, tif=2, buy=1,
          trigger=10_000, market=0, reduce=0, client=None, dp=0, ds=0, dt=0):
    row = bytearray([0x49]*56)
    if kind == 2:
        row[0] = tif
    else:
        struct.pack_into("<QB", row, 0, trigger*10**(d+2)+dt, market)
    row[9] = kind
    struct.pack_into("<QQIB", row, 16, price*10**(d+2)+dp, lots*10**(8-d)+ds, asset,
                     int(client is not None))
    if client is not None:
        row[37:53] = client
    row[53:55] = bytes([buy, reduce])
    return bytes(row)


@dataclass(frozen=True)
class Case:
    rows: tuple = (order(),)
    grouping: int = 0
    user: bytes = b"\x23"*20
    decimals: int = 2
    oracle: int = 10_000
    band: float = .25
    leverage: int = 25
    halted: int = 0
    gate: int = 0
    mode: int = 2
    present: int = 0
    full: int = 0
    nanos: int = 5
    counter: int = 5001
    base: int = 1
    threshold: int = 5001

    def line(self):
        return " ".join(map(str, [self.user.hex(), self.decimals, self.oracle, x.to_bits(self.band),
                                  self.leverage, self.halted, self.gate, self.mode, self.present, self.full,
                                  self.nanos, self.counter, self.base, self.threshold, self.grouping,
                                  *(r.hex() for r in self.rows)]))


def normalize(data):
    """Only the active fields of the order type and optional client ID."""
    out = bytearray(72)
    out[:17] = data[:17]
    if data[25] != 2:
        out[17:25] = data[17:25]
    out[25] = data[25]
    out[32:51] = data[32:51]
    if data[50]:
        out[51:67] = data[51:67]
    return out.hex()


class Replay:
    def __init__(self, image, patches=None):
        c = self.cpu = x.Machine(image, patches)
        c.real = REAL
        self.mem = m = c.memory
        m.statics.update(SLOTS)
        m.statics[0x64dfb50] = 0x64dfb50
        m.statics.update({0x64fdaf8: 0, 0x64fda80: 0, 0x64fda98: 0})

        def alloc(cpu):
            size = cpu.regs[x.RDI]
            require(size == 4*72, "row reserve")
            cpu.regs[x.RAX] = STORAGE

        def free(cpu):
            addr, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
            require((addr, size) in ((ROWS, len(self.case.rows)*56), (STORAGE, 4*72)), "row release")
            self.released.append(addr)

        def cmp(cpu):
            require(cpu.regs[x.RDX] == 20, "membership key")
            a, b = [m.bytes_at(cpu.regs[i], 20) for i in (x.RDI, x.RSI)]
            cpu.regs[x.RAX] = ((a > b) - (a < b)) & x.MASK[8]

        def drop(cpu):
            require(m.read(cpu.regs[x.RDI], 2) == 0x156, "drop lookup placeholder")

        c.slots = {0x6355830: alloc, 0x635de30: free, 0x64dfb50: cmp}
        c.calls = {0x44e0810: drop, 0x42320d0: drop, 0x46ec470: drop}

    def run(self, entry, case):
        self.case, self.released = case, []
        cpu, m = self.cpu, self.mem
        row, shift, _ = PATHS[entry]
        m.reset(0x11000)
        m.put_bytes(STATE, bytes(0x5200))
        m.put_bytes(STATE+0x6000, bytes(0xb000))
        owner = STATE+shift
        m.write(STATE+0x10, 8, case.base)
        m.write(STATE+0x28, 8, case.counter)
        m.put_bytes(STATE+0x60, struct.pack("<III", NOW, 0, case.nanos))
        m.put_bytes(owner+0x4294, struct.pack("<III", NOW, 0, 5))
        m.write(owner+0x4228, 8, case.threshold)
        m.write(owner+0x4220, 8, x.to_bits(case.band))
        m.write(owner+0xb99, 1, case.mode)
        houses = STATE+0x6000
        m.put_bytes(owner+0x7c0, struct.pack("<3Q", 2, houses, 2))
        m.put_bytes(owner+0x3ac0, struct.pack("<3Q", 2, STATE+0x6c00, 2))
        for pdi in (0, 1):
            house = houses+pdi*0x510
            start = STATE+0x8000+pdi*0x3000
            markets, oracles, tables, tiers = start, start+0x100, start+0x300, start+0x700
            halt, members, account, values = start+0x800, start+0x900, start+0xb00, start+0xd00
            m.put_bytes(house, struct.pack("<3Q", 2, markets, 2))
            m.write(house+0x50, 8, pdi)
            m.put_bytes(house+0x148, struct.pack("<3Q", 2, oracles, 2))
            for local in (0, 1):
                m.write(markets+local*32+0x18, 4, 50)
                m.write(markets+local*32+0x1c, 1, int(case.gate in (2, 3)))
                m.write(markets+local*32+0x1d, 1, case.decimals)
                m.write(oracles+local*96+32, 8, case.oracle)
            # One custom table in a leaf, with zero or one margin tier.
            m.put_bytes(house+0x30, struct.pack("<4Q", LIMIT, tables, 0, 1))
            m.write(tables+0x2f6, 2, 1)
            m.write(tables+0x2c8, 4, 50)
            m.put_bytes(tables+0x18, struct.pack("<4Q", 1, tiers, 0, int(case.leverage >= 0)))
            m.write(tiers+8+0x18, 1, case.leverage)
            if case.halted:
                m.put_bytes(house+0x4c8, struct.pack("<3Q", halt, 0, 1))
                m.write(halt+8, 8, pdi*10000)
                m.write(halt+0x62, 2, 1)
            if not case.gate:
                m.write(house+0x378, 8, LIMIT)
            else:
                if case.gate in (3, 4):
                    # Override the market default for local index zero.
                    m.put_bytes(house+0x60, struct.pack("<3Q", 1, account, 1))
                    m.put_bytes(account+0x80, case.user)
                    m.put_bytes(account, struct.pack("<4Q", 1, values, 0, 1))
                    m.write(values, 8, pdi*10000)
                    m.write(values+8, 4, int(case.gate == 4))
                m.write(house+0x498, 8, 1 if case.full else 2)
                m.put_bytes(house+0x110, struct.pack("<3Q", members, 0, 1))
                m.write(members+0xe6, 2, 1)
                m.put_bytes(members+8, case.user if case.present else bytes(20))
        m.put_bytes(USER, case.user)
        m.put_bytes(ROWS, b"".join(case.rows))
        m.put_bytes(ARG, struct.pack("<4Q", len(case.rows), ROWS, len(case.rows), LIMIT))
        m.put_bytes(ARG+80, struct.pack("<II", case.grouping, 0))
        returned = cpu.run(entry, {x.RDI: RESULT, x.RSI: ARG, x.RDX: USER, x.RCX: STATE})
        require(returned == RESULT and m.bytes_at(USER, 20) == case.user, "caller return")
        status = m.read(RESULT, 2)
        parts = [status]
        if status == 0x1a2:
            count = m.read(RESULT+24, 8)
            require(m.read(RESULT+16, 8) == STORAGE and 0 < count <= 4, "vector")
            require(m.read(RESULT+88, 4) == case.grouping and m.read(RESULT+32, 8) == LIMIT,
                    "grouping or builder")
            parts.extend(normalize(m.bytes_at(STORAGE+i*72, 72)) for i in range(count))
        elif status in (0x63, 0x6c, 0x64):
            parts.append(m.read(RESULT+8, 8))
        elif status == 0xc8:
            parts.extend((m.read(RESULT+4, 4), m.read(RESULT+8, 8)))
        elif status == 0x78:
            parts.append(m.read(RESULT+2, 1))
        require(self.released.count(ROWS) == bool(case.rows), "row lifetime")
        require(self.released.count(STORAGE) == int(status != 0x1a2 and
                0x5962af0 in cpu.seen), "prepared lifetime")
        cpu.seen.clear()
        return " ".join(map(str, parts))


def protected(image, start):
    # Each 20-byte comparison uses the trailing four bytes before the first sixteen.
    refs = []
    end = image.exact_fde(start)[1]
    pc = start
    while pc < end:
        ins = x.decode(lambda a, n: blob(image, a, n), pc)
        if ins.op == "pcmpeqb":
            refs.append(ins.next + struct.unpack("<i", blob(image, ins.next-4, 4))[0])
        pc = ins.next
    require(pc == end and len(refs) == 16, "address loads")
    return [blob(image, a, 16)+blob(image, b, 4) for b, a in zip(refs[::2], refs[1::2])]


def cases(image):
    def one(**kwargs):
        return Case(rows=(order(**kwargs),), decimals=kwargs.get("d", 2))

    a, b = [protected(image, addr) for addr in (0x421a3c0, 0x421a520)]
    require(len(set(a+b)) == 16, "two disjoint lists")
    yield Case()
    yield Case(rows=())
    yield Case(nanos=4, base=2*LIMIT-5000, counter=2*LIMIT-2)
    for who in a+b:
        for user in [who] + [who[:i]+bytes([who[i]^1])+who[i+1:] for i in range(20)]:
            # Trigger the list-A exclusion and the list-B exemption on the same row.
            yield Case(user=user, band=0.)
        yield Case(user=who, rows=(order(reduce=1),))
        yield Case(user=who, rows=(order(lots=60_000_000, tif=1),), leverage=0)
    for decimals in range(7):
        for price in (0, 1, 4, 99_999, 100_000, 100_001, 100_010, 999_999, 1_000_000, 1_000_001,
                      10**9, 10**9+1, 10**12, 10**15, 10**15+1):
            if price*10**(decimals+2) >= LIMIT:
                continue
            yield replace(one(d=decimals, price=price), oracle=price)
            yield one(d=decimals, price=price, dp=1, ds=1)
            yield one(d=decimals, kind=0, trigger=price)
        for lots in (0, 1, 10, (LIMIT-1)//10**(8-decimals)):
            for ds in (0, 1):
                for reduce in (0, 1):
                    yield one(d=decimals, lots=lots, ds=ds, reduce=reduce)
        yield one(d=decimals, kind=1, dt=1)
        yield one(d=decimals, kind=1, dt=1, ds=1)
    for asset in (0, 1, 2, 9999, 110000, 110001, 110002, 120000, 99_999_999):
        yield one(asset=asset)
        yield one(asset=asset, price=100_001)
        yield one(asset=asset, kind=1, trigger=100_001)
    for gate in range(5):
        for mode in (0, 1, 2, 255):
            for present in range(2):
                for full in range(2):
                    for reduce in range(2):
                        yield replace(one(reduce=reduce), gate=gate, mode=mode, full=full, present=present)
    for tif in range(5):
        for client in (None, bytes(16), bytes(range(16)), b"\0"*15+b"\x01"):
            for halted in range(2):
                yield replace(one(client=client, tif=tif), halted=halted)
        for n, c, base, threshold in [(4, 5001, 1, 5001), (4, 5000, 1, 5000), (5, 5001, 1, 5001),
                                      (6, 5001, 1, 5002), (4, LIMIT*2-2, LIMIT*2-2, 0),
                                      (4, LIMIT*2-1, LIMIT*2-2, 0)]:
            yield replace(one(tif=tif), nanos=n, counter=c, base=base, threshold=threshold)
    for leverage in (-1, 0, 9, 10, 19, 20, 24, 25, 255):
        for tif in range(4):
            for lots in (50_000_000, 200_000_000, 500_000_000, 3_000_000_000):
                for delta in (0, 1):
                    yield replace(one(lots=lots+delta, tif=tif), leverage=leverage)
    for val in (0, 1, 10_000, (2*LIMIT-1)//10, (2*LIMIT-1)//10+1, LIMIT, 2*LIMIT-1):
        for reduce in (0, 1):
            yield replace(one(reduce=reduce), oracle=val)
            yield replace(one(lots=0, reduce=reduce), oracle=val)
    for bound in (0., .1, .25, .5, 1., 2.):
        for price in (7499, 7500, 7501, 8999, 9000, 9001, 10_000, 12_500, 13_333, 13_334, 20_000):
            yield replace(one(price=price), band=bound)
    for buy in (0, 1):
        for kind in (0, 1):
            for market in (0, 1):
                for price in (9999, 10_000, 100_000, 100_010, 199_990):
                    for lots in (1, 454_545_454, 45_454_545, 45_450_414, 50_000_000):
                        yield replace(one(buy=buy, trigger=price, lots=lots, market=market, kind=kind),
                                      leverage=9)
    parent = order()
    for mode in range(4):
        for count in range(4):
            for child in (order(buy=0, reduce=1, kind=0), order(buy=0, reduce=0, kind=1),
                          order(buy=1, reduce=1, kind=0), order(buy=0, reduce=1, kind=0, asset=1),
                          order(kind=2), order(dp=1), order(reduce=2)):
                for prefix in ((), (parent,)):
                    yield Case(rows=prefix+(child,)*count, grouping=mode)
        yield Case(rows=(order(kind=1, reduce=1), order(kind=0, reduce=1, asset=1)), grouping=mode)
    rng = random.Random(11528946)
    for _ in range(512):
        d = rng.randrange(7)
        price = rng.choice([rng.randrange(1, 150_000), 100_000, 10_000])
        count = rng.randrange(1, 5)
        rows = tuple(order(d=d, asset=rng.choice((0, 1, 110000, 110001)), kind=rng.randrange(3),
                           buy=rng.randrange(2), price=price, reduce=rng.randrange(2),
                           client=rng.randbytes(16), lots=rng.choice((0, 1, 10, 5_000_000)),
                           tif=rng.randrange(5), trigger=price+rng.randrange(2), market=rng.randrange(2))
                     for _ in range(count))
        yield Case(rows=rows, decimals=d, oracle=price, grouping=rng.randrange(4), leverage=rng.randrange(50))


def streams(image):
    OUT.mkdir(exist_ok=True, parents=True)
    tasks = list(cases(image))
    raw = "".join(c.line()+"\n" for c in tasks)
    (OUT/"inputs").write_text(raw)
    result = dict(inputs=digest(raw.encode()), count=len(tasks), batches={})
    previous = None
    observed = set()
    for entry in PATHS:
        r = Replay(image)
        outputs = []
        for i, case in enumerate(tasks):
            try:
                outputs.append(r.run(entry, case))
            except Exception:
                print(hex(entry), i, case.line())
                print("recent decodes", *[hex(v) for v in list(r.cpu.cache)[-6:]])
                raise
        data = "".join(row+"\n" for row in outputs)
        (OUT/f"{entry:x}.target").write_text(data)
        count = Counter(hex(int(s.split()[0])) for s in outputs)
        stats = dict(status=dict(sorted(count.items())), instructions=len(r.cpu.cache),
                     steps=r.cpu.steps, sha256=digest(data.encode()))
        result["batches"][hex(entry)] = stats
        print(hex(entry), len(tasks), "batches", len(count), "statuses", count["0x1a2"], "accepted", flush=True)
        if previous is not None:
            for i, (l, h) in enumerate(zip(previous, outputs, strict=True)):
                require(l == h, f"entry difference {i}: {l} vs {h}")
        previous = outputs
        observed.update(r.cpu.cache)
    return result, tasks, outputs, observed


def bindings(image, observed):
    rel = image.relative()
    for addr, dst in SLOTS.items():
        require(rel[addr] == dst, f"slot {addr:#x}")
    functions = {}
    targets = REAL | PATHS.keys() | {0x44e0810, 0x42320d0, 0x46ec470}
    for addr in sorted(targets):
        start, end = image.exact_fde(addr)
        functions[hex(start)] = dict(end=hex(end), sha256=digest(blob(image, start, end-start)),
                                    entered=addr in observed)
    require(REAL <= observed, f"unreached functions: {REAL-observed}")
    calls = []
    for entry, (target, _, site) in PATHS.items():
        require(image.fde(site)[0] == entry and site in observed, "batch call")
        ins = blob(image, site, 5)
        require(ins[0] == 0xe8 and site+5+struct.unpack("<i", ins[1:])[0] == target, "row call")
        calls.append(dict(caller=hex(entry), site=hex(site), bytes=ins.hex(), row=hex(target)))
    return dict(node115_sha256=TARGET, functions=functions, calls=calls,
                slots={hex(k):hex(v) for k, v in SLOTS.items()},
                address_set_hashes=[digest(b"".join(protected(image, p))) for p in (0x421a3c0, 0x421a520)])


def controls(image, tasks, outputs):
    # Each mutant uses one unmodified fixture. Status mutations stay
    # distinct from 0x1a2 so the caller still takes a rejection path.
    controls = []
    ordinary = 0x2d417c0
    def mutate(entry, pc, low, changed, i):
        ins = x.decode(lambda a, n: blob(image, a, n), pc)
        if ins.op == "mov" and ins.width == 2:
            at = pc+ins.size-2
        elif ins.op in ("add", "sub"):
            at = pc+ins.size-4
        else:
            at = pc+ins.size-1
        require(blob(image, at, 1)[0] == low & 255, f"original byte {pc:#x}")
        after = Replay(image, {at: changed & 255}).run(entry, tasks[i])
        require(after != outputs[i], f"missed mutation at {at:#x}")
        controls.append(dict(batch=hex(entry), instruction=hex(pc), at=hex(at), case=i,
                             old=low & 255, new=changed & 255, before=outputs[i], after=after))

    def status(word):
        return next(i for i, row in enumerate(outputs) if int(row.split()[0]) == word)

    for entry, addrs in zip(PATHS, [(0x28948a0, 0x289490f, 0x2894964, 0x2894ad6),
                                    (0x517a86e, 0x517a8dd, 0x517a935, 0x517aa9a),
                                    (0x517b95e, 0x517b9cd, 0x517ba25, 0x517bb8a)], strict=True):
        for pc, tag in zip(addrs[:3], (0x19c, 0x69, 0x6a), strict=True):
            mutate(entry, pc, tag, tag ^ 1, status(tag))
        mutate(entry, addrs[3], 1, 0, 0)
    for pc, tag in [(0x27538d0, 0x62), (0x27538da, 0x75), (0x2753a5c, 0x177),
                    (0x2894bf5, 0x84), (0x2894c1d, 0x85), (0x276d11f, 0x6d),
                    (0x276d1b2, 0x6c), (0x2894f21, 0x78), (0x44883d7, 0x63),
                    (0x2d41d5c, 0x6e), (0x2d422aa, 0x74), (0x2d4240d, 0x72),
                    (0x2d424c4, 0x71), (0x2d424ce, 0x73), (0x2d424d8, 0x6f), (0x2d424e2, 0x70)]:
        mutate(ordinary, pc, tag, tag ^ 1, status(tag))
    for pc, threshold, new, tier, lots in [(0x3d199f9, 24, 25, 25, 3_000_000_000),
                                            (0x3d199fd, 19, 20, 20, 500_000_000),
                                            (0x3d19a01, 10, 11, 10, 200_000_000)]:
        i = tasks.index(Case(rows=(order(lots=lots, tif=1),), leverage=tier))
        mutate(ordinary, pc, threshold, new, i)
    mutate(ordinary, 0x2c6f2d3, -5000, -5001, tasks.index(Case(nanos=4)))
    mutate(ordinary, 0x2c6f2dc, 5000, 4998, tasks.index(Case(nanos=4, base=2*LIMIT-5000, counter=2*LIMIT-2)))
    return controls


def compare(raw):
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
    for i, (a, b) in enumerate(zip(actual.decode().splitlines(), raw, strict=True)):
        require(a == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    image = load()
    result, tasks, outputs, observed = streams(image)
    result.update(bindings(image, observed))
    result["rust"] = compare(outputs)
    result["mutations"] = controls(image, tasks, outputs)
    print(TARGET, len(tasks)*len(PATHS), "matches,", len(result["mutations"]), "mutations detected")
    body = json.dumps(result, sort_keys=True, indent=2)+"\n"
    path = HERE/"records.json"
    if parser.parse_args().save:
        path.write_text(body)
    else:
        require(path.read_text() == body, "evidence drift")


if __name__ == "__main__":
    main()
