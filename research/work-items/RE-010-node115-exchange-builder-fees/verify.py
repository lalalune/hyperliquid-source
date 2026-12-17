"""RE-010. Order builder shares, account references and fee caps in node #115."""
from dataclasses import dataclass, replace
from collections import Counter
from pathlib import Path
import argparse
import importlib.util
import json
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/"RE-010-node115-exchange-perp-orders"/"verify.py"
spec = importlib.util.spec_from_file_location("order_cases", SOURCE)
p = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = p
spec.loader.exec_module(p)
x, require, digest, blob = p.x, p.require, p.digest, p.blob
ROOT, WORK, OUT = p.ROOT, p.WORK, p.WORK/"builder-fees"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == p.TARGET, "node #115")
ADDRESS = x.HEAP_BASE
ARG, ROWS, USER, RESULT = p.ARG, p.ROWS, p.USER, p.RESULT
HOUSE, MARKETS, ORACLE, TABLE, DEXES = [ADDRESS+k for k in (0x6000, 0x7000, 0x7100, 0x7200, 0x7600)]
ALIAS, ACCOUNT, APPROVAL, SHARES, LEAF = [ADDRESS+k for k in (0xb000, 0x7b00, 0x7c00, 0x7e00, 0x7f00)]
BUILDER = bytes([0x91])*20
CHILD, OWNER = bytes([0x23])*20, bytes([0x57])*20
# Batch -> (share checker, presence test, owner record lookup, approval table lookup).
PATHS = {
    0x2d417c0: (0x2d44b30, 0x2c6eb00, 0x2b6e2b0, 0x243c890),
    0x59308b0: (0x5935530, 0x55ff7c0, 0x4ef43a0, 0x4dc0460),
    0x59316a0: (0x59352a0, 0x55ff610, 0x4ef43a0, 0x4dc0460),
}
HELPERS = {0x24c65e0, 0x57f54e0, 0x26dc590, 0x1c64f90, 0x51d3200, 0x4c39500,
           0x2447f90, 0x51dc470, 0x4717440, 0x45927a0, 0x3ee6740, 0x3ee69c0, 0x3ed25b0,
           0x5951270, 0x2df6730} | {a for path in PATHS.values() for a in path}


def key(n):
    return BUILDER[:-1]+bytes([n])


@dataclass(frozen=True)
class Fixture:
    fee: int = 100
    approval: int = 100
    shares: tuple = ()
    perps: tuple = ((), ())
    spot: tuple = ()
    alias: int = 0
    layout: int = 0
    grouping: int = 0
    invalid_price: bool = False

    def line(self):
        return " ".join(map(str, (self.fee, self.approval, self.alias, self.layout,
                                  self.grouping, int(self.invalid_price),
                                  *(b"".join(data).hex() or "-" for data in (*self.perps, self.spot)),
                                  *(f"{k.hex()}:{v}" for k, v in self.shares))))


class Builder(p.Replay):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        c, m = self.cpu, self.mem
        c.real = p.REAL | HELPERS
        allocate, release = c.slots[0x6355830], c.slots[0x635de30]

        def alloc(cpu):
            if cpu.regs[x.RDI] == 0xe8:
                require(not self.leaf, "second allocation")
                self.leaf = True
                cpu.regs[x.RAX] = LEAF
            else:
                allocate(cpu)

        def free(cpu):
            addr, n = (cpu.regs[i] for i in (x.RDI, x.RSI))
            if addr in (LEAF, SHARES):
                require(n == (0xe8 if addr == LEAF else 32*len(self.fixture.shares)), "size")
                self.released.append(addr)
            else:
                release(cpu)

        def move(cpu):
            dst, src, size = (cpu.regs[i] for i in (x.RDI, x.RSI, x.RDX))
            require(size <= 0xe8, "copy size")
            m.copy(dst, src, size)
            cpu.regs[x.RAX] = dst

        c.slots.update({0x6355830: alloc, 0x635de30: free, 0x64df508: move, 0x64df568: move})
        m.statics.update({s:s for s in (0x64df508, 0x64df568)})
        self.hashes = {}

    def hashed(self, key):
        if key not in self.hashes:
            self.mem.put_bytes(USER, key)
            self.hashes[key] = self.cpu.run(0x4717440, {x.RDI: 3, x.RSI: 5, x.RDX: USER})
        return self.hashes[key]

    def indexed(self, at, data, entries, stride, key_offset):
        m = self.mem
        controls = data+0x800
        tags = bytearray([255])*16
        for i, k in enumerate(entries):
            h = self.hashed(k)
            slot = h & 15
            while tags[slot] != 255:
                slot = (slot+1) & 15
            tags[slot] = h >> 57
            m.write(controls-8*(slot+1), 8, i)
            m.put_bytes(data+i*stride+key_offset, k)
        m.put_bytes(controls, tags+tags)
        m.put_bytes(at, struct.pack("<9Q", len(entries), data, len(entries), controls, 15,
                                    14-len(entries), len(entries), 3, 5))

    def state(self, entry, f):
        m = self.mem
        m.reset(0x11000)
        m.put_bytes(ADDRESS, bytes(0x5200))
        m.put_bytes(HOUSE, bytes(0x6000))
        owner = ADDRESS+p.PATHS[entry][1]
        m.put_bytes(ADDRESS+0x60, struct.pack("<III", p.NOW, 0, 5))
        m.put_bytes(owner+0x4294, struct.pack("<III", p.NOW, 0, 5))
        m.write(owner+0x4220, 8, x.to_bits(.25))
        m.put_bytes(owner+0x7c0, struct.pack("<3Q", 2, HOUSE, 2))
        m.put_bytes(owner+0x3ac0, struct.pack("<3Q", 2, DEXES, 2))
        m.put_bytes(HOUSE, struct.pack("<3Q", 1, MARKETS, 1))
        m.write(HOUSE+0x378, 8, p.LIMIT)
        m.put_bytes(HOUSE+0x148, struct.pack("<3Q", 1, ORACLE, 1))
        m.write(ORACLE+32, 8, 10000)
        m.write(MARKETS+0x18, 4, 50)
        m.write(MARKETS+0x1d, 1, 2)
        m.put_bytes(HOUSE+0x30, struct.pack("<4Q", p.LIMIT, TABLE, 0, 1))
        m.write(TABLE+0x2f6, 2, 1)
        m.write(TABLE+0x2c8, 4, 50)
        for i, entries in enumerate(f.perps):
            self.indexed(HOUSE+0x510*i+0x60, ADDRESS+0x8000+0x1000*i, entries, 0x98, 0x80)
        self.indexed(ADDRESS+0x3f0, ADDRESS+0xa000, f.spot, 0x70, 0x58)
        # Owner lookup 0 absent, 1 hit, 2 miss, 3 hit but only child
        # has approval, 4 hit in a larger map, 5 miss in a larger map.
        if f.alias:
            entries = ((CHILD if f.alias not in (2, 5) else key(8)),)
            if f.alias >= 4:
                entries += (key(9), key(10))
            self.indexed(owner+0x3ca0, ALIAS, entries, 48, 8)
            m.put_bytes(ALIAS+28, OWNER)
        if f.approval != -2:
            m.put_bytes(owner+0x888, struct.pack("<3Q", 1, ACCOUNT, 1))
            m.put_bytes(ACCOUNT+0xe8, OWNER if f.alias in (1, 4) else CHILD)
            pairs = [] if f.approval == -3 else [(key(3), 255), (key(250), 255)]
            if f.approval >= 0:
                pairs.insert(1, (BUILDER, f.approval))
            if f.layout == 1:
                m.put_bytes(ACCOUNT+0x80, struct.pack("<4Q", p.LIMIT, APPROVAL, 0, len(pairs)))
                m.write(APPROVAL+0x13e, 2, len(pairs))
                for i, (k, v) in enumerate(pairs):
                    m.write(APPROVAL+8+8*i, 8, v)
                    m.put_bytes(APPROVAL+0x60+20*i, k)
            else:
                start = 3 if f.layout == 2 else 0
                m.put_bytes(ACCOUNT+0x80, struct.pack("<4Q", 4, APPROVAL, start, len(pairs)))
                for i, (k, v) in enumerate(pairs):
                    pos = APPROVAL+32*((i+start) % 4)
                    m.put_bytes(pos, k)
                    m.write(pos+24, 8, v)
        m.put_bytes(USER, CHILD)
        m.put_bytes(ROWS, self.case.rows[0])
        n = len(f.shares)
        m.put_bytes(SHARES, b"".join(struct.pack("<Q20s4x", v, k) for k, v in f.shares))
        m.put_bytes(ARG, struct.pack("<7Q20s4xII", 1, ROWS, 1, n, SHARES if n else 8, n,
                                     f.fee, BUILDER, f.grouping, 0))

    def batch(self, entry, f):
        self.leaf, self.fixture, self.released = False, f, []
        self.case = p.Case(rows=(p.order(dp=int(f.invalid_price)),))
        self.state(entry, f)
        cpu, m = self.cpu, self.mem
        cpu.seen.clear()
        returned = cpu.run(entry, {x.RDI: RESULT, x.RSI: ARG, x.RDX: USER, x.RCX: ADDRESS})
        require(returned == RESULT, "batch return")
        status = m.read(RESULT, 2)
        if status == 0x1a2:
            require(m.bytes_at(RESULT+32, 52) == m.bytes_at(ARG+24, 52), "builder output")
            require(m.read(RESULT+24, 8) == 1 and m.read(RESULT+16, 8) == p.STORAGE, "output rows")
        require(self.released.count(LEAF) == int(self.leaf), "address tree cleanup")
        require(self.released.count(SHARES) == int(status != 0x1a2 and bool(f.shares)), "share lifetime")
        require(self.released.count(ROWS) == 1, "row lifetime")
        require(self.released.count(p.STORAGE) == int(status != 0x1a2 and not f.invalid_price),
                "prepared row lifetime")
        reached = tuple(a in cpu.seen for a in PATHS[entry])
        return status, reached


def cases():
    for layout in (0, 1, 2):
        for alias in range(6):
            for fee in (0, 1, 99, 100, 101, (1 << 64)-1):
                for approval in (-3, -2, -1, 0, 1, 99, 100, (1 << 64)-1):
                    yield Fixture(fee, approval, alias=alias, layout=layout)
    # Same first nineteen bytes for all recipients and the primary.
    a, b, c, d, e, extra = [key(i) for i in range(1, 7)]
    snapshot = Fixture(perps=((a, b), (c,)), spot=(d, e))
    for count in range(7):
        recipients = [a, b, c, d, e, extra][:count]
        for share in (0, 1, 20_000, 20_001, 100_000, 100_001, (1 << 64)-1):
            yield replace(snapshot, shares=tuple((who, share) for who in recipients))
    for i in range(20):
        other = bytearray(BUILDER)
        other[i] ^= 1
        for k in (bytes(other), BUILDER):
            for idx in range(3):
                sets = [(), (), ()]
                sets[idx] = (k,)
                yield Fixture(shares=((k, 1),), perps=tuple(sets[:2]), spot=sets[2])
    for first in (a, extra, BUILDER):
        for second in (a, d, extra, BUILDER):
            for next_share in (0, 1, 99_999, 100_000, (1 << 64)-1):
                for approval in (100, -2):
                    yield replace(snapshot, shares=((first, 1), (second, next_share)), approval=approval)
    for mode in range(4):
        for invalid in (False, True):
            for fee in (0, 1, 101):
                for shares in ((), ((extra, 1),), ((BUILDER, 0),), ((a, 1),)*6):
                    yield replace(snapshot, fee=fee, shares=shares, grouping=mode, invalid_price=invalid)
    rng = random.Random(0x115139)
    for _ in range(300):
        addresses = [rng.randbytes(20) for _ in range(7)]
        users = [tuple(k for k in addresses if rng.randrange(3) == 0) for _ in range(3)]
        shares = tuple((rng.choice(addresses), rng.randrange(1, 36_001)) for _ in range(rng.randrange(7)))
        yield Fixture(fee=rng.choice((0, 50, 100, 101)), shares=shares, approval=rng.choice((-2, 1, 100)),
                      perps=tuple(users[:2]), spot=users[2], alias=rng.randrange(6), layout=rng.randrange(3))


def target(image, tasks):
    OUT.mkdir(exist_ok=True, parents=True)
    rows = "".join(f.line()+"\n" for f in tasks)
    (OUT/"inputs").write_text(rows)
    result = dict(sha256=TARGET, batches=len(tasks), inputs=digest(rows.encode()), paths={})
    previous, observed = None, set()
    for entry in PATHS:
        cpu, statuses, branches = Builder(image), [], Counter()
        for i, f in enumerate(tasks):
            try:
                tag, trace = cpu.batch(entry, f)
            except Exception:
                print(hex(entry), i, f.line())
                print("recent decodes", *[hex(pc) for pc in list(cpu.cpu.cache)[-6:]])
                raise
            statuses.append(tag)
            branches["".join(str(int(v)) for v in trace)] += 1
        observed.update(cpu.cpu.cache)
        data = "".join(f"{n}\n" for n in statuses).encode()
        (OUT/f"{entry:x}.target").write_bytes(data)
        counts = Counter(hex(n) for n in statuses)
        result["paths"][hex(entry)] = dict(statuses=counts, lookups=branches,
            order=[hex(a) for a in PATHS[entry]], bytes_sha256=digest(data))
        print(hex(entry), len(tasks), "batches", dict(counts), flush=True)
        if previous is not None:
            require(previous == statuses, "disagreement across layouts")
        previous = statuses
    require(HELPERS <= observed, f"missed {HELPERS-observed}")
    functions = {}
    for addr in sorted(observed & (p.REAL | HELPERS | PATHS.keys())):
        start, end = image.exact_fde(addr)
        functions[hex(addr)] = dict(end=hex(end), sha256=digest(blob(image, start, end-start)))
    result["functions"] = functions
    return result, previous


def controls(image, tasks, statuses):
    # Tighten each cap; require equality to stop. Flip duplicate and
    # membership results. Change strict approval comparison to inclusive.
    addresses = {
        0x2d417c0: (0x2d41f23, 0x2d44b4c, 0x2d44bfa, 0x2d44d8b, 0x2d44e69, 0x2d4248a),
        0x59308b0: (0x593100a, 0x593554d, 0x59355ca, 0x593569a, 0x5935618, 0x59310af),
        0x59316a0: (0x5931dfa, 0x59352bd, 0x593533a, 0x593540a, 0x5935388, 0x5931e9f),
    }
    accepted = tasks.index(Fixture())
    five = next(i for i, f in enumerate(tasks) if len(f.shares) == 5 and
                statuses[i] == 0x1a2 and sum(v for _, v in f.shares) == 100_000)
    tests = [(1, 100, 99, accepted, 0x13a), (1, 5, 4, five, 0x13d), (4, 100_000, 99_999, five, 0x13e),
             (2, 0x13f, 0x140, statuses.index(0x13f), 0x140),
             (2, 0x140, 0x13f, statuses.index(0x140), 0x13f),
             (0, 0x87, 0x83, accepted, 0x139)]
    records = []
    for entry, sites in addresses.items():
        for pc, (width, original, change, i, expected) in zip(sites, tests, strict=True):
            ins = x.decode(lambda a, n: blob(image, a, n), pc)
            at = ins.next-width if width else pc+1
            require(int.from_bytes(blob(image, at, width or 1), "little") == original, "mutation source")
            require(original ^ change < 256, "single byte")
            status, _ = Builder(image, {at: change & 255}).batch(entry, tasks[i])
            require(status != statuses[i] and status == expected, f"mutation at {at:#x} gave {status:#x}")
            records.append(dict(entry=hex(entry), at=hex(at), case=i, original=original & 255,
                                changed=change & 255, before=hex(statuses[i]), after=hex(status)))
    return records


def bindings(image):
    require(all(image.relative()[s] == a for s, a in p.SLOTS.items()), "indirect call targets")
    calls = []
    for entry, sites in zip(PATHS, [(0x2d41f54, 0x2d44d5e, 0x2d41f7c, 0x2d41fb9),
                                    (0x5931052, 0x5935603, 0x5931078, 0x593109e),
                                    (0x5931e42, 0x5935373, 0x5931e68, 0x5931e8e)], strict=True):
        for i, (pc, dest) in enumerate(zip(sites, PATHS[entry], strict=True)):
            start = image.fde(pc)[0]
            require(start == (PATHS[entry][0] if i == 1 else entry), "caller")
            ins = blob(image, pc, 5)
            require(ins[0] == 0xe8 and pc+5+struct.unpack("<i", ins[1:])[0] == dest, "call target")
            calls.append([hex(start), hex(pc), ins.hex(), hex(dest)])
    imports = {}
    for slot, kind, addend, symbol in image.relocations():
        if slot not in (0x64df508, 0x64df568, 0x64dfb50):
            continue
        require(kind == 6 and addend == 0, "GLOB_DAT")
        at = image.named[".dynsym"]["offset"] + symbol*24
        offset = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, at)[0]
        imports[hex(slot)] = image.blob[offset:offset+12].split(b"\0")[0].decode()
    require(imports == {"0x64df508":"memcpy", "0x64df568":"memmove", "0x64dfb50":"memcmp"}, "imports")
    return dict(calls=calls, imports=imports)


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
        require(int(a) == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = p.load()
    tasks = list(cases())
    result, statuses = target(image, tasks)
    result.update(bindings(image))
    result["rust"] = compare(statuses)
    result["mutations"] = controls(image, tasks, statuses)
    print(TARGET, len(tasks)*len(PATHS), "matches,", len(result["mutations"]), "mutations detected")
    body = json.dumps(result, sort_keys=True, indent=2)+"\n"
    path = HERE/"records.json"
    if args.save:
        path.write_text(body)
    else:
        require(path.read_text() == body, "record drift")


if __name__ == "__main__":
    main()
