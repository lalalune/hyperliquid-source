"""RE-010. Outcome check on the shared paired operation exit on #115."""
import argparse
from collections import Counter
from dataclasses import dataclass,replace
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-paired-scan"/"verify.py"
spec=importlib.util.spec_from_file_location("co",SOURCE)
co=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=co
spec.loader.exec_module(co)
p,x,ROOT,WORK,OUT=co.p,co.x,co.ROOT,co.WORK,co.WORK/"spot-paired-check"
require,digest,blob,put=co.require,co.digest,co.blob,co.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==co.TARGET,"node #115")
STATE,MAX,LIMIT=co.STATE,co.MAX,co.LIMIT
MAIN=0x3c090e0
UNIT=co.UNIT
bu=co.av
ORDER,REPLY,FILLS=bu.ROWS,bu.RESULT,STATE+0x11000
SLOTS={0x64e7ad8:MAIN,0x64e4ee8:0x3c06980,0x64e4ea8:0x4524e40}


@dataclass(frozen=True)
class Fixture:
    asset:int=0
    lots:int=7
    accepted:int=1
    reverse:int=0
    layout:int=0
    rotate:int=0
    prices:tuple=(30_000_000,40_000_000,55_000_000,60_000_000)
    fills:tuple=(0,2,1,3)

    def line(self):
        return " ".join(map(str,[self.asset,self.lots,self.accepted,self.reverse,self.layout,self.rotate,
                                 *self.prices,*self.fills]))


class Replay(co.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real|={0x469f430}
        self.memory.statics.update(SLOTS)

    def step(self,row):
        if row.va==0x469f430:
            self.calls_seen.append(("b",self.regs[x.RDX]))
        if row.va==0x3c06980:
            self.calls_seen.append(("i",self.regs[x.RDX],self.regs[x.RCX]))
        return x.Machine.step(self,row)

    def probe(self,f):
        m=self.memory
        self.calls_seen=[]
        m.reset(0x20000)
        m.put_bytes(STATE,bytes(0x18000))
        self.user=bu.br.ADDRESS
        co.Replay.setup(self,co.Fixture(first=(),second=()))
        put(m,STATE+0x90,2,bu.PAIRS,2,4,bu.META,4)
        put(m,bu.PAIRS,1,0,0,0,3,0,0,0)
        put(m,STATE+0x3ad8,2,bu.BOOKS,2)
        put(m,STATE+0x168,1,bu.ROW,int(f.layout!=3))
        put(m,bu.ROW+0x98,41)
        put(m,bu.ROW+0x18,1 if not f.reverse else 3)
        put(m,bu.ROW+0x38,(1 if not f.reverse else 3) if f.layout==10 else (3 if not f.reverse else 1))
        if f.layout==1:
            put(m,STATE+0xe8,0)
        if f.layout in (2,4):
            put(m,bu.MAP+16+24*(f.asset^(f.layout==4)),42)
        if f.layout in (5,6):
            k=f.asset^(f.layout==6)
            put(m,STATE+0xd8,1,bu.MAP,1)
            put(m,bu.MAP+8,1+2*k,41)
        if f.layout in (7,8):
            put(m,bu.META+0x158*(1 if f.layout==7 else 3)+0x60,2)
        if f.layout==9:
            put(m,bu.VECTOR,1,0)
        for i,price in enumerate(f.prices):
            book=bu.BOOKS+0x120*(i//2)
            at=co.LEVELS+0x300*i
            put(m,book+0xa8+32*(i%2),2,at,f.rotate,int(bool(price)))
            put(m,at+0x88*f.rotate,price if i%2 else (-price&MAX))
        put(m,ORDER,int(f.lots!=0),f.lots,1,512,7000000,f.asset,1)
        n=len(f.fills)//2
        put(m,REPLY,0x1a2 if f.accepted else 0xc8,n,FILLS,n)
        for i in range(n):
            put(m,FILLS+0x288*i+0x250,12345,*f.fills[2*i:2*i+2],31000)
        code=x.Machine.run(self,MAIN,{x.RDI:STATE+0xd8,x.RSI:ORDER,x.RDX:REPLY,x.RCX:STATE+0x3ad8,x.R8:STATE+0x90})&255
        return f"{code} {self.reports}"


def cases():
    for k in range(11):
        yield Fixture(layout=k)
    yield Fixture(lots=0)
    yield Fixture(lots=0,accepted=0)
    yield Fixture(fills=(0,MAX,1,1,0,3))
    yield Fixture(prices=(UNIT,UNIT+1,1,2),fills=(1,0,0,1))
    yield Fixture(prices=(UNIT+1,UNIT,1,2),fills=(1,0,0,1))
    yield Fixture(prices=(0,UNIT,1,2),fills=(1,0,0,1))
    yield Fixture(prices=(1,2,0,UNIT+1),fills=())
    yield Fixture(prices=(1,2,UNIT,UNIT+1),accepted=0)
    yield Fixture(prices=(1,2,UNIT+1,UNIT),fills=(1,0,0,3))
    yield Fixture(prices=(1,2,UNIT+1,UNIT),fills=(0,0,1,2))
    yield Fixture(prices=(UNIT+1,0,UNIT,0),fills=(2,1))
    yield Fixture(prices=(1,2,0,0),layout=5)
    yield Fixture(prices=(1,2,UNIT,UNIT),reverse=1,fills=())
    yield Fixture(prices=(1,2,0,UNIT),asset=1,rotate=1,fills=())
    yield Fixture(prices=(1,2,0,UNIT),asset=1,rotate=1,fills=(1,1))
    rng=random.Random(MAIN)
    pick=rng.choice
    for _ in range(1420):
        yield Fixture(asset=rng.randrange(2),lots=pick([0,1,2,MAX,9,9]),accepted=pick([0,1,1,1]),
            reverse=rng.randrange(2),layout=pick(list(range(11))+[0]*9),rotate=rng.randrange(2),
            prices=tuple(pick([0,0,1,UNIT-1,UNIT,UNIT+1,rng.randrange(1,UNIT)]) for _ in range(4)),
            fills=tuple(v for _ in range(rng.randrange(6)) for v in (pick([0,1,2]),pick([0,1,MAX,rng.randrange(20)]))))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    replay=Replay(image)
    expected=[]
    calls=[]
    for i,f in enumerate(tasks):
        try:
            expected.append(replay.probe(f))
        except Exception:
            print(i,f,[hex(k) for k in list(replay.cache)[-6:]])
            raise
        calls.append(replay.calls_seen)
    trace=json.dumps(calls,separators=(",",":")).encode()
    (OUT/"calls.target").write_bytes(trace)
    raw="".join(row+"\n" for row in expected).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted((replay.real & replay.cache.keys())|{MAIN}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    counts=Counter(row.split()[0] for row in expected)
    print(hex(MAIN),len(tasks),"reply checks",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),trace=digest(trace),decisions=counts,outputs=digest(raw)),{"spot":expected}


def compare(expected):
    lib = WORK/"build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent],
                   cwd=ROOT, check=True)
    binary = OUT/"compare"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "--extern",
                    f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                    HERE/"compare.rs", "-o", binary], check=True)
    return {name: run(binary,name,rows) for name,rows in expected.items()}


def run(binary,name,expected):
    actual = subprocess.check_output([binary,name],input=(OUT/f"{name}.inputs").read_bytes())
    (OUT/f"{name}.rust").write_bytes(actual)
    for i, (a, b) in enumerate(zip(actual.decode().splitlines(), expected, strict=True)):
        require(a == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)




