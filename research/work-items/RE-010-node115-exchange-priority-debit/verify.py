"""RE-010. Final priority debit and alias accounting in #115."""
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
SOURCE = HERE.parent/"RE-010-node115-exchange-perp-orders"/"verify.py"
spec = importlib.util.spec_from_file_location("perp_cases", SOURCE)
p = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = p
spec.loader.exec_module(p)
x, ROOT, WORK, OUT = p.x, p.ROOT, p.WORK, p.WORK/"priority-debit"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == p.TARGET, "node #115")
STATE, ARG, USER, ROWS, RESULT = p.STATE, p.ARG, p.USER, p.ROWS, p.RESULT
PATHS = {0x2c289b0:(0,0x2b6e540),0x5560d60:(0,0x4ef4560),0x5561370:(0xb70,0x4ef4560)}
SLOTS = {0x64e7168:0x3c49360,0x64e71b8:0x434f790,0x64dfaf8:0x63efec0,0x64e4ea8:0x4524e40}
REAL = {0x45547e0,0x3c49360,0x434f790,0x63efec0,0x4717440,0x45927a0,0x3ed25b0,
        0x3cd7640,0x3f166d0,0x4556850,0x4545d00,0x4570d70,0x24d9b90,0x580cf10,0x2dbaf90,0x24247b0,0x24c5280,0x24bb490,
        0x2b6e540,0x2b41610,0x26f7d40,0x26f67f0,0x4dc0cd0,0x4da6840,0x57f47c0,
        0x57e9f40,0x4ef4560,0x4ecead0,0x4ef4860,0x4ef5100}
TOKENS,PRICES,STAKE,FEES,ALIASES,STATS = [STATE+k for k in (
    0x6000,0x7000,0x8000,0x9000,0xa000,0xb000)]
MAX = (1<<64)-1
LO, HI = -(1<<63),(1<<63)-1
CHILD,OWNER = bytes(range(20)),bytes(range(19))+b"\xff"


@dataclass(frozen=True)
class Fixture:
    spot: int = 0
    alias: int = 0
    amount: int = 123
    balance: int = 1000
    pending: int = 0
    collected: int = 9
    paid: int = 3
    quote: int = 4
    net: int = 5
    perp: int = -7
    owner_net: int = 2
    hype: int = 1
    price: int = 202
    scale: int = 2
    layout: int = 0
    stats: int = 3

    def line(self):
        return " ".join(map(str,vars(self).values()))


def put(m,addr,*words):
    for i,v in enumerate(words):
        m.write(addr+8*i,8,v)


def signed(m,addr):
    return int.from_bytes(m.bytes_at(addr,8),"little",signed=True)


class Replay:
    def __init__(self,image,patches=None):
        self.cpu = c = x.Machine(image,patches)
        self.mem = m = c.memory
        m.statics.update(SLOTS)
        c.real = REAL
        self.hashes = {}

        def drop(cpu):
            require(m.read(cpu.regs[x.RDI],2)==0x10a,"scalar drop")

        def diagnostic(cpu):
            self.diagnostics += 1

        c.calls = {0x2c94f00:drop,0x5630000:drop}
        def cmp(cpu):
            require(cpu.regs[x.RDX]==20,"address")
            a,b = [m.bytes_at(cpu.regs[r],20) for r in (x.RDI,x.RSI)]
            cpu.regs[x.RAX] = ((a>b)-(a<b))&MAX

        m.statics[0x64dfb50] = 0x64dfb50
        c.slots = {0x4524e40:diagnostic,0x64dfb50:cmp}

    def indexed(self,at,base,stride,offset,entries,hash_fn):
        c,m = self.cpu,self.mem
        ctrl = base+0x800
        tags = bytearray([255])*16
        for i,key in enumerate(entries):
            if (hash_fn,key) not in self.hashes:
                m.put_bytes(ARG,key)
                self.hashes[hash_fn,key] = c.run(hash_fn,{x.RDI:3,x.RSI:5,x.RDX:ARG})
            h = self.hashes[hash_fn,key]
            slot = h&15
            while tags[slot]!=255:
                slot = (slot+1)&15
            tags[slot] = h>>57
            put(m,ctrl-8*(slot+1),i)
            put(m,base+i*stride+offset-8,h)
            m.put_bytes(base+i*stride+offset,key)
        m.put_bytes(ctrl,tags+tags)
        n = len(entries)
        put(m,at,4,base,n,ctrl,15,14-n,n,3,5)

    def run(self,entry,f):
        c,m = self.cpu,self.mem
        m.reset(0xc000)
        m.put_bytes(STATE,bytes(0xc000))
        m.put_bytes(USER,CHILD)
        self.diagnostics = 0
        shift,hash_fn = PATHS[entry]
        core = STATE+shift
        put(m,STATE+0x80,int(f.hype>=0),f.hype)
        put(m,STATE+0xa8,2,TOKENS,2)
        for i in range(2):
            m.write(TOKENS+i*0x158+0x48,1,2)
            m.write(TOKENS+i*0x158+0x49,1,2+f.scale)
        start = 3 if f.layout else 0
        token = max(0,f.hype)
        put(m,STATE+0x318,4,PRICES,start,int(f.price>=0))
        put(m,PRICES+16*start,token,f.price)
        aliases = [[],[CHILD],[CHILD,bytes(20)],[OWNER],[CHILD]][f.alias]
        owner = OWNER if f.alias in (1,2) else CHILD
        self.indexed(core+0x3ca0,ALIASES,48,8,aliases,0x4717440)
        m.put_bytes(ALIASES+28,owner)
        put(m,core+0xfb0,4,STAKE,start,int(f.balance>=0))
        if f.balance>=0:
            m.put_bytes(STAKE+48*start,owner)
            put(m,STAKE+48*start+24,f.balance,31,32)
        put(m,core+0xff0,4,STAKE+0x300,0,1)
        m.put_bytes(STAKE+0x300,owner)
        put(m,STAKE+0x318,f.pending)
        put(m,STATE+0x5b0,4,FEES,start,int(f.collected>=0))
        if f.collected>=0:
            put(m,FEES+16*start,token,f.collected)
        stats = [u for i,u in enumerate([CHILD,OWNER]) if f.stats&(1<<i)]
        self.indexed(core+0x3898,STATS,64,40,stats,hash_fn)
        for i,key in enumerate(stats):
            put(m,STATS+i*64,*((f.paid,f.quote,f.net,f.perp) if key==CHILD else (12,13,f.owner_net,14)))
        c.run(entry,{x.RDI:STATE,x.RSI:USER,x.RDX:f.amount,x.RCX:f.spot})
        parts = []
        for base,at,stride,offset in [(STAKE,core+0xfb0,48,24),(FEES,STATE+0x5b0,16,8)]:
            n = m.read(at+24,8)
            require(n<=1 and m.read(at+8,8)==base,"ring")
            pos = base+stride*m.read(at+16,8)
            if n and base==STAKE:
                require(m.bytes_at(pos,20)==owner,"stake owner")
            if n and base==FEES:
                require(m.read(pos,8)==token,"fee token")
            parts.append(m.read(pos+offset,8) if n else -1)
        require(m.read(STAKE+0x318,8)==f.pending,"pending")
        n = m.read(core+0x38a8,8)
        require(n<=2,"stats count")
        data = {}
        for i in range(n):
            pos = STATS+64*i
            data[m.bytes_at(pos+40,20)] = [m.read(pos,8),m.read(pos+8,8),signed(m,pos+16),signed(m,pos+24)]
        require(len(data)==n and data.keys()<={CHILD,OWNER},"stats keys")
        for user in (CHILD,OWNER):
            parts.extend(data.get(user,["-"]))
        return " ".join(map(str,parts))


def cases():
    yield Fixture()
    yield Fixture(alias=1)
    yield Fixture(alias=1,spot=1)
    yield Fixture(alias=2,amount=1001,pending=900)
    yield Fixture(alias=2,amount=1,balance=0)
    yield Fixture(alias=2,amount=99,balance=1000,scale=0,price=1)
    for alias in range(5):
        for spot in (0,1):
            for stats in range(4):
                for balance in (-1,0,122,123,124):
                    yield Fixture(spot=spot,alias=alias,balance=balance,stats=stats,
                                  collected=-1 if balance<=0 else 3,layout=stats%2,pending=90)
            for hype in (-1,0,1):
                for price in (-1,0,1,100,MAX):
                    yield Fixture(spot=spot,alias=alias,hype=hype,price=price)
            for amount in (0,1,MAX//100-16,MAX//100,MAX//100+1,MAX):
                yield Fixture(spot=spot,alias=alias,balance=MAX,price=1,scale=0,amount=amount)
            for current in (0,MAX-1,MAX):
                yield Fixture(spot=spot,alias=alias,amount=101,balance=MAX,price=1,scale=0,
                              collected=current,paid=current,quote=current,net=HI-1,owner_net=LO+1,perp=HI-1)
    rng = random.Random(0x2c289b0)
    for _ in range(960):
        scale = rng.randrange(18)
        balance = rng.getrandbits(rng.randrange(1,65))
        yield Fixture(spot=rng.randrange(2),alias=rng.randrange(5),amount=rng.getrandbits(rng.randrange(1,65)),
                      balance=balance,pending=rng.randint(0,balance),collected=rng.getrandbits(64),
                      paid=rng.getrandbits(64),quote=rng.getrandbits(64),net=rng.randint(LO,HI),
                      perp=rng.randint(LO,HI),owner_net=rng.randint(LO,HI),hype=rng.randrange(2),
                      price=rng.getrandbits(rng.randrange(1,65)),scale=scale,layout=rng.randrange(2),
                      stats=rng.randrange(4))


def target(image, tasks):
    OUT.mkdir(exist_ok=True, parents=True)
    raw = "".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"inputs").write_bytes(raw)
    result = dict(sha256=TARGET, batches=len(tasks), inputs=digest(raw), paths={})
    previous, observed = None, set()
    for entry in PATHS:
        r, replies = Replay(image), []
        traces = []
        for i, f in enumerate(tasks):
            try:
                replies.append(r.run(entry, f))
                traces.append(r.diagnostics)
            except Exception:
                print(hex(entry), i, f.line(), flush=True)
                print("recent decodes", *[hex(pc) for pc in list(r.cpu.cache)[-8:]], flush=True)
                raise
        observed.update(r.cpu.cache)
        trace = json.dumps(traces).encode()
        (OUT/f"{entry:x}.trace").write_bytes(trace)
        data = "".join(reply+"\n" for reply in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(data)
        counts = Counter(traces)
        result["paths"][hex(entry)] = dict(diagnostics=sorted(counts.items()),sha256=digest(data),
                                              trace=digest(trace),steps=r.cpu.steps)
        print(hex(entry),len(tasks),dict(counts),flush=True)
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
    sites = []
    guards = []
    for entry, parent, spot, perp, price, stake, scale in [
        (0x2c289b0,0x2c28f20,0x2c2963b,0x2c29752,0x2c28af2,0x2c28bf4,0x2c28c2f),
        (0x5560d60,0x5561980,0x55620bb,0x55621d5,0x5560ea2,0x5560fac,0x5560fe6),
        (0x5561370,0x55650b0,0x55657eb,0x5565905,0x55614b2,0x55615bc,0x55615f6),
    ]:
        sites.extend([(parent,spot,entry),(parent,perp,entry),(entry,price,0x64e7168),
                      (entry,stake,0x3cd7640),(entry,stake+8,0x3f166d0),(entry,scale,0x64e71b8)])
        for pc, market, distance in [(spot,'b901000000',37),(perp,'31c9',30)]:
            start = pc-distance+int(parent!=0x2c28f20)
            check = blob(image,start,pc-start)
            require(check.hex().startswith("83bc247003000000") and check.hex().endswith(market),
                    f"market guard {pc:#x} {check.hex()}")
            guards.append([hex(start),check.hex()])
    edges = []
    for parent, pc, dest in sites:
        require(image.fde(pc)[0] == parent, "caller")
        n = 6 if dest in SLOTS else 5
        raw = blob(image, pc, n)
        require(raw[:-4] == (b"\xff\x15" if n == 6 else b"\xe8") and
                pc+n+struct.unpack("<i", raw[-4:])[0] == dest, "edge")
        edges.append([hex(parent), hex(pc), raw.hex(), hex(SLOTS.get(dest, dest))])
    return dict(calls=edges, guards=guards, slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image, tasks, replies):
    records = []
    for entry, gate, cap, rounding, factor, bound, market, equal, negate in [
        (0x2c289b0,0x2c289d7,0x2c28c0f,0x2c28c24,0x2c28c3f,0x2c28c60,0x2c28d13,0x2c28d52,0x2c28db6),
        (0x5560d60,0x5560d87,0x5560fc7,0x5560fdb,0x5560ff6,0x5561017,0x55610fc,0x556113d,0x55611d0),
        (0x5561370,0x5561397,0x55615d7,0x55615eb,0x5561606,0x5561627,0x556170c,0x556174d,0x55617e0),
    ]:
        reg = 0xdc if entry==0x2c289b0 else 0xdf
        for pc,i,old,new in [
            (gate,0,1,2),(cap,3,0x42,0x43),(cap+4,3,0x43,0x42),
            (rounding,5,1,0),(factor,1,100,99),(bound,0,0x47,0x46),
            (market,2,0x75,0x74),(equal,1,0x74 if entry==0x2c289b0 else 0x84,
                                   0x75 if entry==0x2c289b0 else 0x85),
            (negate,1,reg,reg-8),
        ]:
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
    tasks = list(cases())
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
