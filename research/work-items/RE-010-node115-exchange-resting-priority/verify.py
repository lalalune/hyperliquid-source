"""RE-010. Resting priority charge lookup after placement in #115."""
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
x, ROOT, WORK, OUT = p.x, p.ROOT, p.WORK, p.WORK/"resting-priority"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == p.TARGET, "node #115")
STATE, ARG, USER, ROWS, RESULT = p.STATE, p.ARG, p.USER, p.ROWS, p.RESULT
# The last layout moves the book collections and the perp clearinghouses.
PATHS = {
    0x2c2e060:(0x2bc0050,0x276e000,0),
    0x556c920:(0x57ccb40,0x5b03ae0,0),
    0x556c460:(0x57ccf00,0x5b03a10,0xb70),
    0x2c2de60:(0x2bbfd50,None,0),
    0x556c5e0:(0x57cc7e0,None,0),
    0x556c780:(0x57cd2c0,None,0xb70),
}
PERPS = list(PATHS)[:3]
SLOTS = {0x64e7810:0x3c49220,0x64e7168:0x3c49360,0x64e7858:0x63f08e0,
         0x64dfaf8:0x63efec0}
REAL = {0x45547e0,0x4217e60,0x434f660,0x4ef4010,0x26f5c10,0x3c4b280}
REAL |= {a for path in PATHS.values() for a in path[:2] if a} | set(SLOTS.values())
CH,DEX,BOOK,INDEX,CTRL,SLAB,TOKENS,PAIRS,PRICES = [STATE+k for k in (
    0x6000,0x7000,0x8000,0x9000,0x9400,0xa000,0xb000,0xc000,0xd000)]
MAX = (1<<64)-1
ADDRESS = bytes(range(20))
OID = 81


@dataclass(frozen=True)
class Fixture:
    market: int = 1
    px: int = 123
    size: int = 13
    bid: int = 20_000_000
    quote: int = 1
    hype: int = 2
    price: int = 350
    hype_px: int = 100
    scale: int = 3
    hype_scale: int = 2
    # Valid, empty, wrong ID, invalid slot, vacant, wrong account.
    state: int = 0
    count: int = 1
    layout: int = 0

    def line(self):
        return " ".join(map(str,vars(self).values()))


def put(m,addr,*words):
    for i,v in enumerate(words):
        m.write(addr+8*i,8,v)


class Replay:
    def __init__(self,image,patches=None):
        self.cpu = c = x.Machine(image,patches)
        self.mem = m = c.memory
        m.statics.update(SLOTS)
        c.real = REAL

        def drop(cpu):
            code = m.read(cpu.regs[x.RDI],2)
            require(code in (0x156,0x154,0x10a,0xb6,0x6d,0x155),f"unexpected drop {code:#x}")
            self.drops.append(code)

        c.calls = {addr:drop for addr in (0x42320d0,0x44e0810,0x2c94f00,0x57e1600,0x5630000)}
        step = c.step

        def observe(row):
            if row.va==self.inner:
                state,bid,key,px,size,ex = [c.regs[r] for r in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9)]
                require((bid,key,px,size,ex)==(self.f.bid,self.key,self.f.px,self.f.size,STATE),"charge inputs")
                self.reply = state
            if self.reply is not None and row.va==self.join:
                self.code = m.read(self.reply,2)
            return step(row)

        c.step = observe

    def setup(self,entry,f):
        self.f = f
        self.inner,selector,shift = PATHS[entry]
        self.join = [0x2c2e190,0x556c9fd,0x556c53d,0x2c2dfaa,0x556c6c9,0x556c869][list(PATHS).index(entry)]
        self.code = None
        self.key = f.market*(10000 if selector else 1)
        self.reply,self.drops = None,[]
        m = self.mem
        m.reset(0xe000)
        m.put_bytes(STATE,bytes(0xe000))
        m.put_bytes(USER,ADDRESS)
        put(m,STATE+0x80,int(f.hype>=0),f.hype)
        put(m,STATE+0x90,2,PAIRS,2,3,TOKENS,3)
        for i,delta in enumerate([0,f.scale,f.hype_scale]):
            m.write(TOKENS+i*0x158+0x48,1,8 if i==0 else 2)
            m.write(TOKENS+i*0x158+0x49,1,8 if i==0 else 2+delta)
        rows = [(k,v) for k,v in enumerate((1,f.price,f.hype_px)) if v>=0]
        if f.layout==1:
            put(m,STATE+0x318,p.LIMIT,PRICES,0,len(rows))
            m.write(PRICES+0xba,2,len(rows))
            for i,(k,v) in enumerate(rows):
                put(m,PRICES+8+i*8,k)
                put(m,PRICES+0x60+i*8,v)
        else:
            start = 3 if f.layout==2 else 0
            put(m,STATE+0x318,4,PRICES,start,len(rows))
            for i,pair in enumerate(rows):
                put(m,PRICES+16*((i+start)%4),*pair)
        put(m,STATE+shift+0x7c0,2,CH,2)
        put(m,STATE+shift+0x3ac0,2,DEX,2,2,BOOK,2)
        for i in range(2):
            quote = f.quote if i==f.market else 2
            put(m,CH+0x510*i+0x50,i,quote)
            put(m,PAIRS+i*32,2,quote)
            put(m,DEX+i*0x200,1,BOOK+0x120*i,1)
        book = BOOK+f.market*0x120
        count = 0 if f.state==1 else f.count
        put(m,book,4,INDEX,count,CTRL,15,14-count,count)
        put(m,book+0x80,4,SLAB,count,count)
        tags = bytearray([255]*16)
        for i in range(count):
            last = i==count-1
            oid = (OID+int(f.state==2)) if last else OID+2+i
            prod = oid*0xf1357aea2e62a9c5 & MAX
            h = ((prod<<20) | (prod>>44)) & MAX
            pos = h&15
            while tags[pos]!=255:
                pos = (pos+1)&15
            tags[pos] = h>>57
            put(m,CTRL-8*(pos+1),i)
            put(m,INDEX+24*i,h,oid,count if f.state==3 and last else i)
            slot = SLAB+0x110*i
            put(m,slot,2 if f.state==4 and last else 0)
            put(m,slot+0xb0,f.px if last else 1)
            put(m,slot+0xe0,f.size if last else 2)
            m.put_bytes(slot+0xf8,ADDRESS[:19]+b"\xff" if f.state==5 and last else ADDRESS)
        m.put_bytes(CTRL,tags*2)

    def run(self,entry,f):
        self.setup(entry,f)
        value = self.cpu.run(entry,{x.RDI:STATE,x.RSI:f.bid,x.RDX:self.key,
                                   x.RCX:USER,x.R8:OID,x.R9:ARG})
        if self.reply is None:
            return f"- {value}"
        # The outer function reads status before invoking the scalar destructor.
        # The stack may be reused. The observer below captures the code at the join.
        require(self.code is not None, "return join")
        return f"{hex(self.code)} {value}"


def cases(perp):
    yield Fixture()
    for market in range(2):
        for count in (1,2,4):
            for state in range(6):
                yield Fixture(market=market,count=count,state=state,bid=100_000_000)
        for layout in range(3):
            for bid in (0,1,99_999_999,100_000_000,100_000_001,101_000_000,101_000_001,0xffffffff):
                yield Fixture(market=market,layout=layout,bid=bid)
            for hype in (-1,0,1,2):
                for price in (-1,1,350,MAX):
                    yield Fixture(market=market,price=price,hype_px=price,hype=hype,layout=layout)
        for px,sz in [(1,1),(1,9999),(1000,8888),(10**15,10**15),(10**14,100000),
                      (123,10**15),(100,10**15),(10**15,1),(10**15,2),
                      (2,MAX//10000//2),(2,MAX//10000//2+1),(9999,10**12)]:
            for quote in (0,1,2):
                yield Fixture(market=market,px=px,size=sz,quote=quote)
        for scale in range(20):
            yield Fixture(market=market,hype_px=1,scale=scale,hype_scale=19-scale)
            yield Fixture(market=market,hype_px=10**6,price=-1,hype_scale=scale,scale=scale)
    rng = random.Random(0x2c2e060+perp)
    for _ in range(880):
        yield Fixture(market=rng.randrange(2),px=rng.randint(1,10**rng.randrange(1,14)),
            size=rng.randint(1,10**rng.randrange(1,10)),bid=rng.randint(1,101000000),
            quote=rng.randrange(3),hype=rng.choice([0,1,2,2,2]),price=rng.choice([-1,rng.randint(1,10**9)]),
            hype_px=rng.choice([-1,rng.randint(1,10**8)]),scale=rng.randrange(20),hype_scale=rng.randrange(20),
            count=rng.choice([1,2,4]),layout=rng.randrange(3))


def target(image,perp):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks = list(cases(perp))
    raw = "".join(f.line()+"\n" for f in tasks).encode()
    (OUT/("perp" if perp else "spot")).write_bytes(raw)
    result = dict(batches=len(tasks),inputs=digest(raw),paths={})
    previous = None
    for entry in (PERPS if perp else list(PATHS)[3:]):
        r, replies = Replay(image), []
        counts = Counter()
        for i,f in enumerate(tasks):
            try:
                replies.append(r.run(entry,f))
            except Exception:
                print(hex(entry),i,f.line(),flush=True)
                print("recent decodes",*[hex(pc) for pc in list(r.cpu.cache)[-8:]],flush=True)
                raise
            counts[replies[-1].split()[0]] += 1
        data = "".join(reply+"\n" for reply in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(data)
        result["paths"][hex(entry)] = dict(counts=counts,sha256=digest(data),steps=r.cpu.steps)
        print(hex(entry),len(tasks),dict(counts),flush=True)
        if previous is not None:
            for i,(a,b) in enumerate(zip(previous,replies,strict=True)):
                require(a==b, f"case {i}: layouts differ {a} vs {b}")
        previous = replies
    return result, tasks, previous


def compare(perp,expected):
    lib = WORK/"build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent],
                   cwd=ROOT, check=True)
    binary = OUT/"compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "--extern",
                    f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                    HERE/"compare.rs", "-o", binary], check=True)
    market = "perp" if perp else "spot"
    actual = subprocess.check_output([binary,market],input=(OUT/market).read_bytes())
    (OUT/(market+".rust")).write_bytes(actual)
    for i, (a, b) in enumerate(zip(actual.decode().splitlines(), expected, strict=True)):
        require(a == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)


def bindings(image):
    require(all(image.relative()[s]==addr for s,addr in SLOTS.items()), "slot mismatch")
    calls = []
    paths = [
        (0x2703230,0x27036d0,0x2c2e18b,0x2bc0270,0x2bc02e0),
        (0x5862ea0,0x5863386,0x556c9f8,0x57ccd4e,0x57cce13),
        (0x5864200,0x58646e6,0x556c538,0x57cd10e,0x57cd1d3),
        (0x2703da0,0x270426a,0x2c2dfa5,0x2bbff39,0x2bbffa9),
        (0x58655d0,0x5865ac8,0x556c6c4,0x57cc9b4,0x57cca81),
        (0x5864c60,0x5865158,0x556c864,0x57cd494,0x57cd561),
    ]
    for entry,(parent,a,b,c,d) in zip(PATHS,paths,strict=True):
        inner = PATHS[entry][0]
        for caller,pc,dest in [(parent,a,entry),(entry,b,inner),(inner,c,0x64e7810),(inner,d,0x64e7858)]:
            require(image.fde(pc)[0]==caller,"caller")
            n = 6 if dest in SLOTS else 5
            raw = blob(image,pc,n)
            require(raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8") and
                    pc+n+struct.unpack("<i",raw[-4:])[0]==dest,"edge")
            calls.append([hex(caller),hex(pc),raw.hex(),hex(SLOTS.get(dest,dest))])
    functions = {}
    for addr in sorted(REAL|PATHS.keys()):
        start,end = image.exact_fde(addr)
        functions[hex(addr)] = dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    constants = {0x458cd0:100000000.0,0x4590b8:1.01}
    for addr,val in constants.items():
        require(struct.unpack("<d",blob(image,addr,8))[0]==val,"scalar")
    return dict(sha256=TARGET,functions=functions,calls=calls,slots={hex(k):hex(v) for k,v in SLOTS.items()},
                constants={hex(k):v for k,v in constants.items()})


def controls(image,perp,tasks,replies):
    # Exact addresses of the bytes affected in the lookup and conversion.
    sites = {
        0x2c2e060:(0x2c2e131,0x2c2e168,0x2bc007b,0x2bc0220,0x2bc02b6,0x2bc0255,0x2bc023a),
        0x556c920:(0x556c99e,0x556c9d5,0x57ccb6b,0x57ccd00,0x57ccde9,0x57ccd35,0x57ccd1a),
        0x556c460:(0x556c4de,0x556c515,0x57ccf2b,0x57cd0c0,0x57cd1a9,0x57cd0f5,0x57cd0da),
        0x2c2de60:(0x2c2df4f,0x2c2df84,0x2bbfd7b,0x2bbfee0,0x2bbff7f),
        0x556c5e0:(0x556c66a,0x556c6a1,0x57cc808,0x57cc95c,0x57cca54),
        0x556c780:(0x556c80a,0x556c841,0x57cd2e8,0x57cd43c,0x57cd534),
    }
    def find(test):
        return next(i for i,f in enumerate(tasks) if test(f))
    tests = [
        (find(lambda f:f.state==4),2,3),(0,255,254),(0,1,2),
        (find(lambda f:f.size==10**15 and f.px==10**15),0x54,0x55),
        (find(lambda f:f.bid==101000000),0x82,0x86),
    ]
    if perp:
        tests.extend([(0,100,99),(find(lambda f:f.px==2 and f.size==MAX//10000//2+1),0xcc,0xcd)])
    records = []
    for entry in (PERPS if perp else list(PATHS)[3:]):
        for pc,(i,old,new) in zip(sites[entry],tests,strict=True):
            require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
            changed = Replay(image,{pc:new}).run(entry,tasks[i])
            require(changed!=replies[i],f"missed mutation {pc:#x}")
            records.append(dict(entry=hex(entry),at=hex(pc),index=i,original=old,
                                replacement=new,before=replies[i],after=changed))
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    image = p.load()
    result = bindings(image)
    for perp in (True,False):
        section,tasks,replies = target(image,perp)
        section["rust"] = compare(perp,replies)
        section["mutations"] = controls(image,perp,tasks,replies)
        market = "perp" if perp else "spot"
        result[market] = section
        print(TARGET,market,len(tasks)*3,"matches,",len(section["mutations"]),"mutations")
    path = HERE/"records.json"
    body = json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
