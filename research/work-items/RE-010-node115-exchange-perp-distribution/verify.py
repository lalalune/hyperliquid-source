"""RE-010. Recipient balances and fee value on node #115."""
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

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-fill-positions"/"verify.py"
spec=importlib.util.spec_from_file_location("positions",SOURCE)
ax=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ax
spec.loader.exec_module(ax)
p,x,ROOT,WORK,OUT=ax.p,ax.x,ax.ROOT,ax.WORK,ax.WORK/"perp-distribution"
require,digest,blob,put=ax.require,ax.digest,ax.blob,ax.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ax.TARGET,"node #115")
STATE,MAX,LIMIT= ax.STATE,ax.MAX,ax.LIMIT
MAIN=0x4479590
REAL={MAIN,0x4477930,0x4717440,0x45927a0}
SLOTS={0x64e4ea8:0x4524e40}
HOUSE,TRACKER,SCHEMA,ROUTES,ACCOUNTS=[STATE+n for n in (0x1000,0x1800,0x2000,0x2400,0x2800)]
KEYS=(10,11,12,13,14,15,254)


@dataclass(frozen=True)
class Fixture:
    first:int=1500
    second:int=2071
    named:int=0
    price:float=1.5
    count:int=3
    start:int=0
    a:float=0.125
    b:float=0.25
    c:float=0.5
    alias:int=0
    cash:int=-123
    initial:int=10000

    def line(self):
        return " ".join(str(x.to_bits(v) if isinstance(v,float) else v) for v in vars(self).values())


class Overflow(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.slots={0x4524e40:lambda c:None}
        self.calls={0x3ee6740:self.found,0x4717ed0:self.account,0x3708fc0:self.insert}

    def found(self,c):
        c.regs[x.RAX]=1

    def account(self,c):
        c.regs[x.RAX]=self.current

    def insert(self,c):
        require(c.memory.read(c.regs[x.RSI],8)==HOUSE+0x128,"touched map")
        self.touched.add(self.current)

    def step(self,row):
        if row.va==0x4477930:
            addr=self.memory.bytes_at(self.regs[x.RSI],20)
            require(addr==bytes([addr[0]])*20 and self.regs[x.RDI]==HOUSE,"recipient")
            self.current=ACCOUNTS+KEYS.index(addr[0])*0x100
            self.payments.extend([addr[0],self.regs[x.RDX]])
        if row.va==0x4479a11:
            raise Overflow
        return super().step(row)

    def probe(self,f):
        m=self.memory
        m.reset(0x5000)
        m.put_bytes(STATE,bytes(0x4000))
        put(m,HOUSE+0x378,0 if f.named else LIMIT)
        put(m,HOUSE+0x4a0,SCHEMA)
        put(m,HOUSE+0x4e0,x.to_bits(f.price))
        m.put_bytes(SCHEMA+0x70,bytes([10])*20)
        m.put_bytes(SCHEMA+0x99,bytes([int(f.named==2)])+bytes([11])*20)
        put(m,TRACKER+0x48,4,ROUTES,f.start,f.count)
        for i,rate in enumerate((f.a,f.b,f.c)):
            at=ROUTES+32*((i+f.start)%4)
            m.put_bytes(at,bytes([12 if f.alias==2 else 12+i])*20)
            put(m,at+24,x.to_bits(rate))
        m.put_bytes(TRACKER+0x98,bytes([12 if f.alias else 15])*20)
        put(m,TRACKER+0x178,f.initial)
        for i in range(len(KEYS)):
            put(m,ACCOUNTS+0x100*i+0x48,f.cash)
        self.payments=[]
        self.touched=set()
        try:
            self.run(MAIN,{x.RDI:HOUSE,x.RSI:f.first&MAX,x.RDX:f.second&MAX,x.RCX:TRACKER})
        except Overflow:
            return "overflow"
        out=[m.read(TRACKER+0x178,8)]
        for i in range(len(KEYS)):
            at=ACCOUNTS+0x100*i
            out.extend((m.read(at+0x48,8),int(at in self.touched)))
        return " ".join(map(str,out+self.payments))


def cases():
    yield Fixture()
    yield Fixture(named=1)
    yield Fixture(named=2)
    yield Fixture(first=-110,named=2)
    yield Fixture(second=-200,named=1)
    yield Fixture(first=0,second=0)
    yield Fixture(first=0,second=0,named=2)
    yield Fixture(start=3,alias=2)
    yield Fixture(start=2,alias=1,first=-15000,second=10000)
    yield Fixture(first=LIMIT-1,second=1,price=100.)
    yield Fixture(first=-LIMIT,second=0,price=1.)
    yield Fixture(first=0,second=-LIMIT,price=0.5)
    yield Fixture(a=float("nan"),b=float("-inf"),price=float("inf"))
    yield Fixture(count=0)
    yield Fixture(a=2.,b=3.,c=0.5,cash=-LIMIT+4)
    yield Fixture(first=500,second=1,price=1.,initial=LIMIT-2,cash=LIMIT-2)
    yield Fixture(first=2**52,second=123,price=1000.)
    yield Fixture(first=-2**52,second=-123,price=1000.)
    yield Fixture(first=2**60,second=2**60,price=1.,a=8.,b=7.,c=1.)
    rng=random.Random(MAIN)
    pick=rng.choice
    for _ in range(2700):
        amount=lambda:pick([-LIMIT,-LIMIT+1,-7,-1,0,1,500,LIMIT-2,LIMIT-1,rng.randint(-10**9,10**9)])
        rate=lambda:pick([0.,1.,0.25,-0.5,0.333,0.001,2.,100.,1e300,float("inf"),float("nan"),rng.random()])
        yield Fixture(first=amount(),second=amount(),named=pick([0,0,0,1,2]),price=rate(),count=pick(range(4)),
                      start=pick(range(4)),a=rate(),b=rate(),c=rate(),alias=pick([0,1,2]),cash=amount(),initial=amount())
def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    expected=[cpu.probe(f) for f in tasks]
    raw="".join(row+"\n" for row in expected).encode()
    (OUT/"perp.target").write_bytes(raw)
    functions={}
    for addr in sorted(REAL&set(cpu.cache)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),"distribution cases,",expected.count("overflow"),"signed range stops",flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                cases=len(tasks),stops=expected.count("overflow"),outputs=digest(raw)),{"perp":expected}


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






PROTOCOL=STATE+0x5100


class Combined(ax.Replay):
    def __init__(self,image):
        super().__init__(image)
        self.real=self.real|REAL
        self.slots.pop(MAIN)

    def account(self,c):
        if self.user==bytes([254])*20:
            c.regs[x.RAX]=PROTOCOL
        else:
            super().account(c)

    def step(self,row):
        m=self.memory
        if row.va==ax.MAIN:
            put(m,ax.CH+0x4a8,10000)
            put(m,ax.CH+0x4e0,x.to_bits(0.75 if self.f.scale else 1.25))
            put(m,STATE+0x7d8+0x178,3901)
        if row.va==MAIN:
            self.amounts=[self.regs[x.RSI],self.regs[x.RDX]]
            self.payments=[]
            tracker=STATE+0x7d8
            maker,taker=self.rows
            put(m,tracker+0x48,3,ROUTES,2,2)
            for at,who,rate in [(ROUTES+64,maker,0.125),(ROUTES,taker,0.25)]:
                m.put_bytes(at,who)
                put(m,at+24,x.to_bits(rate))
            m.put_bytes(tracker+0x98,maker)
            put(m,ax.CH+0x4a0,SCHEMA)
            m.put_bytes(SCHEMA+0x70,maker)
            m.put_bytes(SCHEMA+0x99,bytes([self.f.mode])+taker)
        if row.va==0x4477930:
            self.user=m.bytes_at(self.regs[x.RSI],20)
            self.payments.extend([self.user[0],self.regs[x.RDX]])
        return super().step(row)


def combined(image):
    cpu=Combined(image)
    tasks=[]
    replies=[]
    for scale in (0,1,2):
        for side in range(2):
            for mode in range(2):
                for isolated in range(4):
                    for builder in range(4):
                        for maker_fee in (-1000000,100000):
                            f=ax.Fixture(asset=10000 if scale else 0,scale=scale,side=side,mode=mode,
                                         isolated=isolated,builder=builder,maker_fee=maker_fee)
                            row=cpu.settle(f).split()
                            require(row!=["-"],"expected settlement")
                            m=cpu.memory
                            more=[m.read(STATE+0x7d8+0x178,8),m.read(PROTOCOL+0x48,8),
                                  int(bytes([254])*20 in cpu.touched)]
                            for addr in cpu.rows.values():
                                more.append(m.read(addr+0x48,8))
                            replies.append(" ".join(row[:9]+list(map(str,more+cpu.payments))))
                            tasks.append([scale,side,mode,isolated,builder,maker_fee,row[0]])
    raw="".join(line+"\n" for line in replies).encode()
    inputs="".join(" ".join(map(str,row))+"\n" for row in tasks).encode()
    (OUT/"combined.inputs").write_bytes(inputs)
    (OUT/"combined.target").write_bytes(raw)
    print(hex(ax.MAIN),len(tasks),"combined settlements",flush=True)
    return dict(inputs=digest(inputs),outputs=digest(raw),cases=len(tasks),steps=cpu.steps),replies


def bindings(image):
    result=ax.bindings(image)
    for pc in (0x4479617,0x4479846,0x44798d3):
        raw=blob(image,pc,5)
        require(image.fde(pc)[0]==MAIN and raw[0]==0xe8 and
                pc+5+struct.unpack("<i",raw[1:])[0]==0x4477930,"recipient payment")
        result["edges"].append([hex(MAIN),hex(pc),raw.hex(),"0x4477930"])
    for pc,raw in [(0x2bc18d0,"498d5670"),(0x2bc19fc,"4180be9900000001"),(0x2bc1a06,"498d969a000000")]:
        require(image.fde(pc)[0]==0x2bc17c0 and blob(image,pc,len(raw)//2).hex()==raw,"schema field")
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x44795b3,0,0x01,0x29),(0x44795de,1,0x74,0x75),
        (0x44795fb,2,0x45,0x44),(0x4479625,1,0xe7,0xef),
        (0x4479647,0,0x75,0x74),(0x4479739,0,0xc7,0xc4),
        (0x44797de,0,0x59,0x58),(0x4479836,0,0x29,0x01),
        (0x44798e8,0,0x59,0x58),(0x4479952,16,0xae,0xad),
        (0x447995d,16,0x76,0x77),(0x447996e,17,0x4f,0x4c),
        (0x4479986,0,0x01,0x29),(0x4477b3d,0,0x01,0x29),
    ]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {pc:#x} {i} {changed}")
        records.append(dict(at=hex(pc),index=i,original=old,replacement=new,before=outputs[i],after=changed))
    return records
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    image=p.load()
    checked=bindings(image)
    result,expected=target(image)
    result["combined"],expected["combined"]=combined(image)
    result.update(checked)
    result["rust"]=compare(expected)
    result["mutations"]=controls(image,expected)
    print(TARGET,len(expected["perp"]),"fee distributions,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
