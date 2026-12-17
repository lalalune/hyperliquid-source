"""RE-010. Ordinary perpetual and spot placement result collection in #115."""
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
x, ROOT, WORK, OUT = p.x, p.ROOT, p.WORK, p.WORK/"placement-results"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == p.TARGET, "node #115")
STATE, ARG, USER, ROWS, RESULT = p.STATE, p.ARG, p.USER, p.ROWS, p.RESULT
BUILDER, BID, TOTAL, CH, ASSETS, TOKENS, TRADES, OUTPUT = [
    STATE+i for i in (0x6000,0x6100,0x6200,0x7000,0x8000,0x9000,0xa000,0xc000)]
SLOTS = {0x64df480:0x6355830,0x64df4a0:0x635de30,0x64e4ea8:0x4524e40}
# Each wrapper runs the collector and reply helper. Supply controlled inputs
# at the order execution call and the separate priority adjustment callback.
PATHS = {
    0x231b210:(0x2703230,0x2d3abc0,0x2c6a640,0x2c2e060,0x2775db0),
    0x5b321f0:(0x5862ea0,0x5a22c10,0x55f7090,0x556c920,0x5946950),
    0x5b32350:(0x5864200,0x5a22c10,0x55f7e00,0x556c460,0x5946950),
    0x231bad0:(0x2703da0,0x2d3aeb0,0x2c6b3b0,0x2c2de60,0x27774f0),
    0x5b2f4f0:(0x58655d0,0x5a22910,0x55f9290,0x556c5e0,0x59487f0),
    0x5b30160:(0x5864c60,0x5a22910,0x55f8b70,0x556c780,0x59487f0),
}
PERPS = list(PATHS)[:3]
REAL = {a for seq in PATHS.values() for a in seq[:2]}
ADDRESS = bytes(range(20))
MAX = (1<<64)-1
OK = 0x1a2


@dataclass(frozen=True)
class Item:
    key: int = 0
    status: int = OK
    oid: int = 101
    cloid: bytes = b""
    tif: int = 0
    enabled: int = 0
    extra: int = 0
    # key, size, notional, side selector, tag, amount, other tag, amount
    fills: tuple = ()

    def line(self):
        return (self.key, self.status, self.oid, self.cloid.hex() or "-", self.tif, self.enabled,
                self.extra, len(self.fills), *(v for fill in self.fills for v in fill))


@dataclass(frozen=True)
class Fixture:
    items: tuple = (Item(),)
    decimals: int = 2
    quote: int = 8
    bid: int = 0

    def line(self):
        return " ".join(map(str,(self.decimals,self.quote,self.bid,len(self.items),
                                *(v for row in self.items for v in row.line()))))


def put(m,addr,*words):
    for i,v in enumerate(words):
        m.write(addr+8*i,8,v)


class Replay:
    def __init__(self,image,patches=None):
        self.cpu = c = x.Machine(image,patches)
        self.mem = m = c.memory
        c.real = REAL
        m.statics.update(SLOTS)

        def allocate(cpu):
            require(cpu.regs[x.RDI] == 112*len(self.f.items),"result capacity")
            cpu.regs[x.RAX] = OUTPUT

        def release(cpu):
            require(cpu.regs[x.RDI] == ROWS and cpu.regs[x.RSI]==72*len(self.f.items),"vector drop")
            self.released += 1

        def diagnostic(cpu):
            self.diagnostics += 1

        def drop(cpu):
            require(m.read(cpu.regs[x.RDI],2)==0x156,"empty error")

        def finish(cpu):
            self.drops += 1

        def place(cpu):
            ptr, state, arg = (cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX))
            i = self.calls
            self.calls += 1
            item = self.f.items[i]
            require(state==STATE and m.bytes_at(arg,72)==m.bytes_at(ROWS+i*72,72),"placement row")
            require(m.read(m.read(arg+0x98,8),8)==i,"index")
            require(m.read(m.read(arg+0xa0,8),8)==m.read(BID,8),"priority")
            require(m.bytes_at(m.read(arg+0xa8,8),20)==ADDRESS,"user")
            m.put_bytes(ptr,bytes([0x30+i])*112)
            m.write(ptr,2,item.status)
            cpu.regs[x.RAX] = ptr
            if item.status!=OK:
                return
            put(m,ptr+8,len(item.fills),TRADES,len(item.fills))
            put(m,ptr+0x40,item.oid)
            m.put_bytes(ptr+0x48,bytes([int(bool(item.cloid))])+item.cloid.ljust(16,b"\0"))
            m.write(ptr+0x59,1,item.enabled)
            for j,(key,qty,cost,which,t0,a0,t1,a1) in enumerate(item.fills):
                row = TRADES+j*self.stride
                put(m,row+self.stride-48,key,qty,cost)
                m.write(row+self.stride-4,1,which)
                off = row+(0x20 if self.perp else 0x28)
                put(m,off,t0,a0)
                put(m,off+(0x120 if self.perp else 0x128),t1,a1)

        def adjust(cpu):
            state,bid,key,user,oid,info = [cpu.regs[r] for r in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9)]
            i = self.calls-1
            item = self.f.items[i]
            require(state==STATE and bid==self.f.bid and key==item.key and oid==item.oid,"adjustment")
            require(m.bytes_at(user,20)==ADDRESS and m.read(info,8)==1 and m.read(info+8,8)==7
                    and m.read(info+16,8)==300,"adjustment fields")
            self.adjustments.append((i,m.read(info+24,1)))
            cpu.regs[x.RAX] = item.extra

        c.calls = {0x44e0810:drop}
        for _,_,execute,charge,cleanup in PATHS.values():
            c.calls.update({execute:place,charge:adjust,cleanup:finish})
        c.slots = {0x6355830:allocate,0x635de30:release,0x4524e40:diagnostic}

    def run(self,entry,f):
        self.f = f
        self.perp = entry in PERPS
        self.stride = 0x278 if self.perp else 0x288
        self.calls = self.released = self.drops = self.diagnostics = 0
        self.adjustments = []
        m = self.mem
        m.reset(0xd000)
        m.put_bytes(STATE,bytes(0xd000))
        m.put_bytes(USER,ADDRESS)
        n = len(f.items)
        put(m,ARG,ROWS,ROWS,n,ROWS+72*n,0,STATE,USER,BUILDER,BID,TOTAL)
        put(m,BUILDER,p.LIMIT)
        put(m,BID,(f.bid<<32)|int(f.bid>0))
        for i,item in enumerate(f.items):
            a = ROWS+72*i
            put(m,a,1,7,item.tif,0x200,300,item.key)
            m.write(a+48,1,i%2)
            if item.cloid:
                m.put_bytes(a+50,b"\x01"+item.cloid)
        if self.perp:
            put(m,STATE+(0x1330 if entry==0x5b32350 else 0x7c0),2,CH,2)
            for d in range(2):
                ch = CH+0x510*d
                put(m,ch,2,ASSETS+64*d,2)
                put(m,ch+0x50,d)
                for local in (0,1):
                    m.write(ASSETS+64*d+32*local+29,1,f.decimals if not local else 6-f.decimals)
        else:
            put(m,STATE+0x90,2,ASSETS,2,3,TOKENS,3)
            put(m,ASSETS,0,2,0,0,1,2,0,0)
            m.write(TOKENS+0x48,1,f.decimals)
            m.write(TOKENS+0x158+0x48,1,f.quote-f.decimals)
            m.write(TOKENS+0x2b0+0x49,1,f.quote)
        result = self.cpu.run(entry,{x.RDI:RESULT,x.RSI:ARG})
        require(result==RESULT and m.read(RESULT,8)==n and m.read(RESULT+16,8)==n,"result length")
        require((self.calls,self.released,self.drops)==(n,int(n!=0),sum(r.status==OK for r in f.items)),"lifetime")
        parts = [m.read(TOTAL,8),len(self.adjustments),*(v for pair in self.adjustments for v in pair)]
        for i,item in enumerate(f.items):
            ptr = m.read(RESULT+8,8)+112*i
            status = m.read(ptr,2)
            parts.append(status)
            if status!=OK:
                parts.append(m.bytes_at(ptr+2,110).hex())
                continue
            a = ptr+8
            kind = m.read(a,1)
            parts.extend((kind,m.bytes_at(a+1,17).hex(),m.read(a+24,8)))
            if kind==0:
                parts.extend((m.read(a+32,8),m.read(a+40,8)))
        return " ".join(map(str,parts))


def cases(perp):
    keys = (0,1,10000,10001) if perp else (0,1)
    yield Fixture(items=())
    yield Fixture()
    yield Fixture(items=(Item(fills=((0,3,40,1,1,5,1,8),),enabled=1,extra=17),),bid=20)
    yield Fixture(items=(Item(fills=((0,5,5,0,1,7,1,22),)),))
    yield Fixture(items=(Item(fills=((0,1,4,0,0,0,0,0),(1,1,4,0,0,0,0,0))),))
    yield Fixture(items=(Item(fills=((0,1,4,0,0,0,0,0),(0,2,7,0,0,0,0,0))),))
    yield Fixture(items=(Item(oid=MAX,cloid=bytes(range(16))),Item(status=0x52),Item(status=0x63),
                         Item(oid=99,fills=((0,3,6,1,1,1,1,MAX),),enabled=1,extra=1)),bid=10)
    pairs = [(0,0),(0,1),(1,0),(1,1),(5,4),(5,5),(5,6),(2**32,2**32+1),
             (2**53+1,MAX),(1,MAX),(MAX,MAX),(MAX-1,MAX)]
    for key in keys:
        for qty,cost in pairs:
            for side in (0,1):
                fill = (key,qty,cost,side,1,5,0,8)
                yield Fixture(items=(Item(key,oid=MAX,cloid=b"x"*16,fills=(fill,)),))
                yield Fixture(items=(Item(key,oid=MAX-1,fills=(fill,fill)),))
    for d in (range(7) if perp else range(256)):
        yield Fixture(items=tuple(Item(k,oid=i,enabled=1,extra=80,tif=i%3,
                            fills=((k,2**55,MAX,1,0,0,1,MAX),)) for i,k in enumerate(keys)),
                      decimals=d,quote=255,bid=3)
    rng = random.Random(0x2703230+perp)
    for _ in range(540):
        items = []
        for _ in range(rng.randint(1,5)):
            key = rng.choice(keys)
            fills = []
            for _ in range(rng.randrange(6)):
                x = rng.randint(1,10**6)
                y = x*rng.randint(1,10**10)
                fills.append((key if rng.randrange(15) else key^1,x,y,rng.randrange(2),
                              rng.randrange(2),rng.getrandbits(64),rng.randrange(2),rng.getrandbits(64)))
            items.append(Item(key,rng.choice([OK,OK,OK,OK,0x63,0x103]),rng.getrandbits(64),
                         rng.choice([b"",rng.randbytes(16)]),rng.randrange(3),rng.randrange(2),
                         rng.getrandbits(64),tuple(fills)))
        yield Fixture(tuple(items),rng.randrange(7),rng.randint(6,18),rng.choice([0,1,100000000]))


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
            counts.update(items=len(f.items),errors=len(f.items)-r.drops,adjustments=len(r.adjustments),
                          diagnostics=r.diagnostics)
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
    require(all(image.relative()[s]==addr for s,addr in SLOTS.items()),"slot mismatch")
    sites = [
        (0x2c29727,0x231b2f5,0x270354a,0x2703749,0x27036d0,0x2703756),
        (0x55621ab,0x5b322d2,0x58631ee,0x5863404,0x5863386,0x5863411),
        (0x55658db,0x5b32432,0x586454e,0x5864764,0x58646e6,0x5864771),
        (0x2c29611,0x231bbb5,0x27040d3,0x270429e,0x270426a,0x27042ab),
        (0x5562092,0x5b2f5d2,0x586592c,0x5865afa,0x5865ac8,0x5865b07),
        (0x55657c2,0x5b30242,0x5864fbc,0x586518a,0x5865158,0x5865197),
    ]
    edges = []
    for i,(entry,pcs) in enumerate(zip(PATHS,sites,strict=True)):
        loop,reply,execute,charge,release = PATHS[entry]
        caller = (0x2c28f20,0x5561980,0x55650b0)[i%3]
        for addr,parent,dest in zip(pcs,(caller,entry,loop,loop,loop,loop),
                                    (entry,loop,execute,reply,charge,release),strict=True):
            require(image.fde(addr)[0]==parent,"caller")
            raw = blob(image,addr,5)
            require(raw[0]==0xe8 and addr+5+struct.unpack("<i",raw[1:])[0]==dest,"edge")
            edges.append([hex(parent),hex(addr),raw.hex(),hex(dest)])
    functions = {}
    for addr in sorted(REAL|PATHS.keys()):
        start,end = image.exact_fde(addr)
        functions[hex(addr)] = dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    scales = {}
    for addr in [0x5ed748,0x60d448,0x91b7c0]:
        data = blob(image,addr,2048)
        scale = 1.0
        for val, in struct.iter_unpack("<d",data):
            require(scale==val,"scale")
            scale *= 10
        scales[hex(addr)] = digest(data)
    return dict(sha256=TARGET,functions=functions,calls=edges,scales=scales,
                slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image,perp,tasks,replies):
    loops = {
        0x2703230:(0x270332a,0x27035af,0x27035e2,0x2703645,0x2703653),
        0x5862ea0:(0x5862f7b,0x586325f,0x5863292,0x58632f5,0x586330b),
        0x5864200:(0x58642db,0x58645bf,0x58645f2,0x5864655,0x586466b),
        0x2703da0:(0x2703e93,0x270413f,0x2704172,0x27041d5,0x27041e8),
        0x58655d0:(0x58656b9,0x58659a0,0x58659d2,0x5865a35,0x5865a43),
        0x5864c60:(0x5864d49,0x5865030,0x5865062,0x58650c5,0x58650d3),
    }
    summaries = {
        0x2d3abc0:(0x2d3ac07,0x2d3ac96,0x2d3abf1,0x2d3ad8f),
        0x5a22c10:(0x5a22c57,0x5a22ce6,0x5a22c41,0x5a22ddf),
        0x2d3aeb0:(0x2d3aefb,0x2d3b046,0x2d3aee1,0x2d3b13f),
        0x5a22910:(0x5a2295b,0x5a22aa6,0x5a22941,0x5a22b9f),
    }
    records = []
    faults = []
    for entry in (PERPS if perp else list(PATHS)[3:]):
        loop,reply = PATHS[entry][:2]
        alo,right,left,bid,flag = loops[loop]
        equal,mixed,cost,fallback = summaries[reply]
        old_cost = 0x58 if perp else 0x68
        for pc,i,old,new in [
            (alo+1,2,2,1),(right+5,2,1,2),(left+5,3,1,2),(bid+2,2,1,2),(flag+4,2,1,2),
            (equal+1,3,0x87,0x83),(mixed+1,4,0x85,0x84),(cost+3,2,old_cost,old_cost-8),
            (fallback+1,1,1,2),
        ]:
            require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
            changed = Replay(image,{pc:new}).run(entry,tasks[i])
            require(changed!=replies[i],f"missed mutation {pc:#x}")
            records.append(dict(entry=hex(entry),at=hex(pc),index=i,original=old,
                                replacement=new,before=replies[i],after=changed))
        r = Replay(image)
        key = 10000 if perp else 2
        invalid = Fixture(items=(Item(fills=((key,2,8,0,0,0,0,0),)),))
        hook = {0x2d3abc0:0x2d3ae94,0x5a22c10:0x5a22edd,
                0x2d3aeb0:0x2d3b18b,0x5a22910:0x5a22beb}[reply]
        slot = 0x64df830 if perp else 0x64df620
        raw = blob(image,hook,6)
        require(raw[:2]==b"\xff\x15" and hook+6+struct.unpack("<i",raw[2:])[0]==slot,"fault edge")
        try:
            r.run(entry,invalid)
        except x.Halt as err:
            require(str(err)==f"unmodelled indirect call at {hook:#x}","wrong fault")
            faults.append(dict(entry=hex(entry),pc=hex(hook),slot=hex(slot),
                               callee=hex(image.relative()[slot]),inputs=invalid.line()))
        else:
            raise ValueError("bounds control")
    return records, faults


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    image = p.load()
    result = bindings(image)
    for perp in (True,False):
        section,tasks,replies = target(image,perp)
        section["rust"] = compare(perp,replies)
        section["mutations"],section["faults"] = controls(image,perp,tasks,replies)
        market = "perp" if perp else "spot"
        result[market] = section
        print(TARGET,market,len(tasks)*3,"matches,",len(section["mutations"]),"mutations,",
              len(section["faults"]),"metadata faults")
    path = HERE/"records.json"
    body = json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
