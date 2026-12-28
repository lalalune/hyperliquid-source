"""RE-010. Margin tier acknowledgement in the three #115 order consumers."""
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
SOURCE = HERE.parent/"RE-010-node115-exchange-perp-orders"/"verify.py"
spec = importlib.util.spec_from_file_location("perp_cases", SOURCE)
p = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = p
spec.loader.exec_module(p)
x, ROOT, WORK, OUT = p.x, p.ROOT, p.WORK, p.WORK/"tier-acceptance"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == p.TARGET, "node #115")
STATE, ARG, USER, ROWS, RESULT = p.STATE, p.ARG, p.USER, p.ROWS, p.RESULT
CH, META, ORACLE, USERS, CTRL, POS, SIZES, NAMES, ALLOC = [
    STATE+k for k in (0x6000, 0x8000, 0x9000, 0xa000, 0xb000, 0xc000, 0xd000, 0xe000, 0x10000)]
NICK = [b"XYZ", b"DEF", b"alt:Q", b"alt:R"]
PATHS = {
    0x2c28f20: (0x2d417c0, 0x2c28ff0, 0x2c2916b, 0x60a768),
    0x5561980: (0x59308b0, 0x5561a51, 0x5561bcf, 0x926b78),
    0x55650b0: (0x59316a0, 0x5565181, 0x55652ff, 0x926b98),
}
SLOTS = {0x64e7b08: 0x447df40, 0x64e5ae8: 0x421a520, 0x64e8bb0: 0x3beb700,
         0x64e6d20: 0x3beb980, 0x64e95d8: 0x448b800, 0x64e4ea8: 0x4524e40,
         0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64e6dc0: 0x3c43150,
         0x64eabe0: 0x455e9d0, 0x64e6568: 0x43bc2f0}
REAL = {0x4717440, 0x45927a0, 0x3ee6740, 0x4717ed0, 0x3ec8320, 0x3708fc0, 0x3506430,
        0x44831a0, 0x4717860, 0x47172c0, 0x3ed2d10, 0x3cd25c0, 0x455cb20, 0x3ccaf90, 0x45547e0, 0x3f15db0,
        0x42019b0, 0x4204890, 0x4206f70, 0x420adb0, 0x4546900, 0x45729b0, 0x43bd550}
REAL |= set(SLOTS.values()) - {0x6355830, 0x635de30, 0x4524e40}
ASSETS = [0, 1, 10000, 10001]
DEFAULT = b"\x23"*20
LO, HI = -(1 << 63), (1 << 63) - 1


@dataclass(frozen=True)
class Fixture:
    user: bytes = DEFAULT
    # Each tuple carries mode, divisor, raw balance, signed size and table.
    # Mode -1 denotes a missing position.
    positions: tuple = ((0, 5, 0, 10, 3), (0, 10, 0, -5, 7), (1, 5, 120, -1, 3), (1, 2, 0, 4, 2))
    tables: tuple = (7, 7, 7, 7)
    marks: tuple = (100, 100, 100, 100)
    cash: tuple = (0, 0)
    rows: tuple = ((0, 0),)
    grouping: int = 0
    absent: int = 0
    start: int = 0
    touched: int = 0

    index_count: int = 0
    aggregate: int = 1500

    def line(self):
        return " ".join(map(str, (self.user.hex(), *self.tables, *self.marks, *self.cash,
            *(v for row in self.positions for v in row), self.grouping, self.absent, self.start,
            self.touched, self.index_count, self.aggregate, *(v for item in self.rows for v in item))))


class Handoff(Exception):
    pass


def put(m, addr, *words):
    for i, v in enumerate(words):
        m.write(addr+8*i, 8, v)


def signed(m, addr):
    return int.from_bytes(m.bytes_at(addr, 8), "little", signed=True)


class Replay:
    def __init__(self, image, patches=None):
        self.cpu = c = x.Machine(image, patches)
        c.real = REAL
        self.mem = m = c.memory
        self.hashes, self.keys = {}, {}
        m.statics.update(SLOTS)
        m.statics.update({addr:addr for addr in (0x64dfb50, 0x64df508, 0x64df568)})
        m.statics[0x64f01d8] = 0

        def reserve(cpu):
            size = cpu.regs[x.RDI]
            require(0 < size < 4096, f"allocation {size}")
            ptr = ALLOC+self.allocated*0x1000
            self.allocated += 1
            cpu.regs[x.RAX] = ptr

        def release(cpu):
            self.released.append((cpu.regs[x.RDI], cpu.regs[x.RSI]))

        def move(cpu):
            dst, src, n = [cpu.regs[i] for i in (x.RDI, x.RSI, x.RDX)]
            m.copy(dst, src, n)
            cpu.regs[x.RAX] = dst

        def compare(cpu):
            require(cpu.regs[x.RDX] == 20, "address compare")
            a, b = (m.bytes_at(cpu.regs[i], 20) for i in (x.RDI, x.RSI))
            cpu.regs[x.RAX] = ((a > b) - (a < b)) & x.MASK[8]

        def prepare(cpu):
            dest = cpu.regs[x.RDI]
            require(cpu.regs[x.RCX] == STATE and m.bytes_at(cpu.regs[x.RDX],20) == self.f.user, "prepare args")
            m.write(dest, 2, 0x1a2)
            put(m, dest+8, 4, p.STORAGE, len(self.f.rows), p.LIMIT)
            m.write(dest+88, 4, self.f.grouping)
            m.write(dest+92, 4, 0)
            cpu.regs[x.RAX] = dest

        def drop(cpu):
            require(m.read(cpu.regs[x.RDI], 2) == 0x156, "placeholder")

        def report(cpu):
            self.diagnostics += 1

        c.calls = {0x44e0810: drop, **{path[0]:prepare for path in PATHS.values()}}
        c.slots = {0x64dfb50: compare, 0x64df508: move, 0x64df568: move, 0x6355830: reserve,
                   0x635de30:release, 0x4524e40:report}
        step = c.step

        def observe(row):
            if row.va in self.handoff:
                raise Handoff
            if row.va == 0x447df40:
                asset = c.regs[x.RDX]
                require(c.regs[x.RSI] == CH+0x510*(asset//10000), "DEX")
                require(m.bytes_at(c.regs[x.RCX],20) == self.f.user, "user")
                self.visits.append(asset)
            if row.va == 0x447e2b7:
                self.available.append((c.regs[x.RAX] ^ p.LIMIT)-p.LIMIT)
            return step(row)

        self.handoff = set()
        c.step = observe

    def run(self, entry, f):
        self.f = f
        self.allocated, self.diagnostics = 0, 0
        self.visits, self.available, self.released, self.inactive = [], [], [], []
        m, c = self.mem, self.cpu
        m.reset(0x20000)
        m.put_bytes(STATE, bytes(0x10000))
        m.put_bytes(USER, f.user)
        put(m, ARG, len(f.rows), ROWS, len(f.rows), p.LIMIT)
        for i, (key, reduce) in enumerate(f.rows):
            m.write(ROWS+i*56+32, 4, key if key < 10000 else key+100000)
            ptr = p.STORAGE+i*72
            put(m, ptr, 1, 2, 2, 0x200, 100, key)
            m.write(ptr+49, 1, reduce)
        seeds = (123, 987)
        if f.user not in self.hashes:
            self.hashes[f.user] = c.run(0x4717440, {x.RDI:seeds[0], x.RSI:seeds[1], x.RDX:USER})
        h = self.hashes[f.user]
        prep, _, _, table = PATHS[entry]
        self.handoff = {table+i for i in struct.unpack("<4i", blob(c.image, table, 16))}
        put(m, STATE+p.PATHS[prep][1]+0x7c0, 2, CH, 2)
        for dex in (0, 1):
            ch = CH+dex*0x510
            meta, marks, account, ctrl, pos, sizes = [a+0x400*dex for a in (META, ORACLE, USERS, CTRL, POS, SIZES)]
            put(m, ch, 2, meta, 2)
            put(m, ch+0x50, dex)
            tiers = STATE+0xf000+dex*0x500
            put(m, ch+0x30, p.LIMIT, tiers, 0, 1)
            m.write(tiers+0x2f6, 2, 1)
            m.write(tiers+0x2c8, 4, 50)
            put(m, tiers+0x18, 1, tiers+0x350, 0, 1)
            m.write(tiers+0x370, 1, 12)
            put(m, ch+0x148, 2, marks, 2)
            put(m, ch+0xf0, 4, sizes, 0, 2)
            present = 1-((f.absent >> dex) & 1)
            put(m, ch+0x60, 4, account, present, ctrl, 15, 14-present, present, *seeds)
            tags = bytearray([255]*16)
            if present:
                tags[h & 15] = h >> 57
                m.write(ctrl-8*(1+(h & 15)), 8, 0)
                m.put_bytes(account+0x80, f.user)
            m.put_bytes(ctrl, tags*2)
            index, entries, buckets = account+0x100, account+0x180, account+0x300
            if f.index_count:
                put(m, ch+0xa8, 1, index, 1)
                m.put_bytes(index+0x58, f.user)
                put(m, index, 2, entries, f.index_count, buckets, 15, 14-f.index_count,
                    f.index_count, *seeds, f.aggregate)
                tags = bytearray([255]*16)
                for j in range(f.index_count):
                    key = ASSETS[2*dex+j]
                    if key not in self.keys:
                        self.keys[key] = c.run(0x47172c0, {x.RDI:seeds[0], x.RSI:seeds[1], x.RDX:key})
                    hash_key = self.keys[key]
                    slot = hash_key & 15
                    while tags[slot] != 255:
                        slot = (slot+1) & 15
                    tags[slot] = hash_key >> 57
                    m.write(buckets-8*(1+slot),8,j)
                    put(m, entries+72*j, 42, 4000, 2500, 40, 50, -3 if j else 8, 30, 0, key)
                m.put_bytes(buckets,tags*2)
            if f.touched & (1<<dex) or f.touched & 4:
                leaf = ctrl+0x100
                put(m, ch+0x128, leaf, 0, 1)
                m.put_bytes(leaf+8, bytes(20) if f.touched & 4 else f.user)
                m.write(leaf+0xe6, 2, 1)
            count, live = 0, 0
            for j in range(2):
                i = dex*2+j
                key = ASSETS[i]
                m.put_bytes(NAMES+32*i, NICK[i])
                put(m, meta+32*j, len(NICK[i]), NAMES+32*i, len(NICK[i]), f.tables[i])
                m.write(meta+32*j+28, 1, j)
                m.write(marks+j*96+32, 8, f.marks[i])
                mode, div, raw, size, tier = f.positions[i]
                put(m, sizes+j*16, key, abs(size) if mode >= 0 and present else 0)
                if present and mode >= 0:
                    put(m, pos+72*((count+f.start)%4), key, (div<<32)|mode, raw, size, 1, 2, 3, 4, tier)
                    count += 1
                    live += int(size != 0)
            if present:
                put(m, account, 4, pos, f.start, count, live)
                put(m, account+0x48, f.cash[dex])
        c.seen.clear()
        try:
            result = c.run(entry, {x.RDI:RESULT, x.RSI:STATE, x.RDX:USER, x.RCX:ARG})
            require(result == RESULT and m.read(RESULT+16,8)==1, "one error")
            ptr = m.read(RESULT+8,8)
            status = m.read(ptr,2)
            n = m.read(ptr+24,8)
            name = m.bytes_at(m.read(ptr+16,8),n)
            require(n <= 8 and m.read(ptr+8,8)==n, "market string")
            require((p.STORAGE,288) in self.released, "drop prepared vector")
        except Handoff:
            status, name = 0x1a2, b""
        parts = [status, name.hex() or "-"]
        for dex in (0,1):
            ch = CH+dex*0x510
            account = USERS+dex*0x400
            n = m.read(ch+0x70,8)
            require(n in (0,1), "account count")
            touched = m.read(ch+0x138,8)
            if touched:
                leaf = m.read(ch+0x128,8)
                actual = [m.bytes_at(leaf+8+20*j,20) for j in range(touched)]
                require(touched == m.read(leaf+0xe6,2) and actual == sorted(set(actual)), "leaf")
                if f.touched & 4:
                    require(actual[0]==bytes(20),"preserve other user")
                    touched -= 1
                require(not touched or (touched==1 and actual[-1]==f.user), "touched")
            parts.extend((n,touched))
            if f.index_count:
                parts.append(m.read(account+0x148,8))
                for j in range(f.index_count):
                    parts.append(m.read(account+0x1b0+72*j,4))
            if n:
                require(m.bytes_at(account+0x80,20)==f.user, "account address")
                length = m.read(account+24,8)
                require(length<=2,"account length")
                parts.extend((signed(m,account+0x48),length))
                nonzero = 0
                for i in range(length):
                    a = m.read(account+8,8)+72*((i+m.read(account+16,8))%m.read(account,8))
                    key, mode, raw = m.read(a,8), m.read(a+8,4), signed(m,a+16)
                    local = key % 10000
                    require(key == 10000*dex+local and local < 2, "position key")
                    initial = f.positions[2*dex+local][0]
                    created = initial < 0 or f.absent & (1<<dex)
                    if created and mode==0 and local==0:
                        # 0x420af0f skips the isolated raw word in an initially cross row.
                        self.inactive.append((key,raw))
                        raw = 0
                    require([signed(m,a+o) for o in (32,40,48,56)] ==
                            ([0]*4 if created else [1,2,3,4]), "preserved position words")
                    parts.extend((key,mode,m.read(a+12,4),raw,signed(m,a+24),m.read(a+64,4)))
                    nonzero += int(signed(m,a+24)!=0)
                    size = m.read(SIZES+dex*0x400+16*(key%10000)+8,8)
                    require(size == abs(signed(m,a+24)), "absolute size")
                require(nonzero == m.read(account+32,8), "live count")
        return " ".join(map(str,parts))


def cases(image):
    def position(f, index, row):
        rows = list(f.positions)
        rows[index] = row
        return replace(f, positions=tuple(rows))

    special = p.protected(image, 0x421a520)
    base = Fixture()
    yield base
    yield replace(base, rows=((0,1),))
    yield replace(base, rows=((0,0),(0,0)), start=3)
    for i in range(-2, 3):
        yield replace(base, cash=(i-250, 10000))
        yield replace(base, rows=((0,0),(10000,0),(1,0)), marks=(100,100,100-i,100))
        yield replace(base, rows=((10000,0),(0,0)), marks=(100,100,100-i,100))
    for i, asset in enumerate(ASSETS):
        for flags in range(4):
            f = Fixture(rows=((asset, flags%2),), grouping=flags, start=flags, touched=flags)
            yield f
            yield replace(f, absent=3)
            yield position(f, i, (-1,0,0,0,0))
            for user in special:
                g = replace(f, user=user, tables=(50,)*4)
                yield g
                yield replace(g, absent=3)
                yield position(g, i, (-1,0,0,0,0))
        for mode in range(2):
            for divisor in (1,19,20,21,50):
                for table in (7,50):
                    f = position(Fixture(rows=((asset,0),)), i, (mode,divisor,120,-1,table))
                    yield f
                    yield replace(f, user=special[0], rows=((asset,1),))
    for count in (1,2):
        for agg in (0,1500,(1<<64)-1):
            for flag in (0,1,3):
                yield Fixture(user=special[3], tables=(50,)*4, rows=((1,0),(0,1),(10000,1),(10001,0)),
                              absent=flag, touched=4, index_count=count, aggregate=agg)
    for cash in (LO, HI):
        for size in (-1,0,1):
            for raw in (LO, HI):
                f = replace(base, cash=(cash,cash))
                yield position(f,0,(0,5,raw,size,99))
                yield position(f,0,(1,5,raw,size,99))
                yield position(replace(f,user=special[0]),0,(1,5,raw,size,99))

    rng = random.Random(0x447df40)
    for _ in range(480):
        user = rng.choice([DEFAULT, *special]) if rng.randrange(3) == 0 else rng.randbytes(20)
        n = rng.randint(1,4)
        rows = tuple((rng.choice(ASSETS), int(rng.randrange(4)==0)) for _ in range(n))
        positions = tuple((rng.choice([-1,0,0,1]), rng.randint(1,30), rng.randint(-500,500),
                           rng.randint(-10,10), rng.choice([3,7,50])) for _ in ASSETS)
        tables = tuple(rng.choice([3,7,50,51]) for _ in ASSETS) if user not in special else (50,)*4
        yield Fixture(user, positions, tables, tuple(rng.randint(1,200) for _ in ASSETS),
                      (rng.randint(-1000,1000), rng.randint(-1000,1000)), rows, rng.randrange(4),
                      rng.choice([0,0,0,1,2,3]), rng.randrange(4), rng.randrange(5), rng.randrange(3))


def target(image, tasks):
    OUT.mkdir(exist_ok=True, parents=True)
    raw = "".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"inputs").write_bytes(raw)
    result = dict(sha256=TARGET, batches=len(tasks), inputs=digest(raw), paths={})
    previous, observed = None, set()
    protected = p.protected(image,0x421a520)
    for entry in PATHS:
        r, replies = Replay(image), []
        traces = []
        for i, f in enumerate(tasks):
            try:
                replies.append(r.run(entry, f))
                traces.append((r.visits, r.available, r.diagnostics, r.inactive))
            except Exception:
                print(hex(entry), i, f.line(), flush=True)
                print("recent decodes", *[hex(pc) for pc in list(r.cpu.cache)[-8:]], flush=True)
                raise
        for (visited, _, _, _), f, reply in zip(traces,tasks,replies,strict=True):
            expected = [a for a, reduce in f.rows if not reduce or f.user in protected]
            if reply.startswith("418 "):
                require(visited == expected, "all applicable rows")
            else:
                require(visited and visited == expected[:len(visited)], "visit prefix")
                require(reply.split()[1] == NICK[ASSETS.index(visited[-1])].hex(), "rejected asset")
        observed.update(r.cpu.cache)
        trace = json.dumps(traces).encode()
        (OUT/f"{entry:x}.trace").write_bytes(trace)
        data = "".join(reply+"\n" for reply in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(data)
        counts = Counter(hex(int(reply.split()[0])) for reply in replies)
        result["paths"][hex(entry)] = dict(statuses=counts, sha256=digest(data), trace=digest(trace),
            inactive=sum(len(t[3]) for t in traces), steps=r.cpu.steps)
        print(hex(entry), len(tasks), dict(counts), flush=True)
        if previous is not None:
            for i, (a, c) in enumerate(zip(previous, replies, strict=True)):
                require(a == c, f"case {i}: layouts differ {a} vs {c}")
        previous = replies
    require(REAL <= observed, f"unreached helpers {list(map(hex, REAL-observed))}")
    functions = {}
    for addr in sorted(observed & (REAL | PATHS.keys())):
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
    require(all(image.relative()[s] == addr for s, addr in SLOTS.items()), "slot mismatch")
    sites = [
        (0x447df40, 0x447e054, 0x64e5ae8), (0x447df40, 0x447e2b1, 0x64e8bb0),
        (0x447df40, 0x447e41a, 0x42019b0), (0x447df40, 0x447e550, 0x4204890),
        (0x3beb700, 0x3beb7cf, 0x64e6d20), (0x3beb700, 0x3beb901, 0x64e95d8),
        (0x42019b0, 0x4201a26, 0x420adb0), (0x42019b0, 0x4201cd1, 0x44831a0),
    ]
    jumps = {}
    for entry, (prepare, call, gate, table) in PATHS.items():
        sites.extend([(entry, call, prepare), (entry, gate, 0x64e7b08)])
        targets = [table+i for i in struct.unpack("<4i",blob(image,table,16))]
        require(targets[0]==targets[3] and len(set(targets))==3 and
                all(image.fde(addr)[0]==entry for addr in targets), "group branches")
        jumps[hex(table)] = list(map(hex,targets))
    edges = []
    for parent, pc, dest in sites:
        require(image.fde(pc)[0] == parent, "caller")
        n = 6 if dest in SLOTS else 5
        raw = blob(image, pc, n)
        require(raw[:-4] == (b"\xff\x15" if n == 6 else b"\xe8") and
                pc+n+struct.unpack("<i", raw[-4:])[0] == dest, "edge")
        edges.append([hex(parent), hex(pc), raw.hex(), hex(SLOTS.get(dest, dest))])
    return dict(calls=edges, jumps=jumps, slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image, tasks, replies):
    def find(condition):
        return next(i for i, f in enumerate(tasks) if condition(f))
    special = p.protected(image,0x421a520)[0]
    zero = tasks.index(Fixture(cash=(-250,10000)))
    negative = tasks.index(Fixture(cash=(-251,10000)))
    protected = find(lambda f: f.user==special and f.rows==((0,1),) and f.positions[0]==(1,20,120,-1,7))
    aggregate = find(lambda f: f.index_count==2 and f.aggregate==1500 and f.absent==0)
    tests = [
        (0x447e2bb, zero, 0x88, 0x8e),
        (0x447e574, negative, 0x52, 0x51),
        (0x4204ad6, 0, 0x38, 0x3c),
        (0x447e289, 0, 0x84, 0x85),
        (0x447e083, protected, 20, 19),
        (0x4201c67, protected, 50, 49),
        (0x4201c36, protected, 0x77, 0x73),
        (0x4201c49, protected, 0x01, 0x29),
        (0x4483413, aggregate, 0x01, 0x29),
        (0x4483407, aggregate, 0x29, 0x01),
    ]
    records = []
    for entry, skip in zip(PATHS,[0x2c2913a,0x5561b9c,0x55652cc],strict=True):
        for pc,i,old,new in [(skip,1,0x75,0x74), *tests]:
            require(blob(image,pc,1)[0]==old, f"mutation source {pc:#x}")
            changed = Replay(image,{pc:new}).run(entry,tasks[i])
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
        path.write_text(body, encoding="utf-8")
    else:
        require(body == path.read_text(encoding="utf-8"), "replay drift")


if __name__ == "__main__":
    main()
