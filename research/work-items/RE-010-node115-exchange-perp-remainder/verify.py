"""RE-010. Perpetual remainder after an ordinary sweep on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-append"/"verify.py"
spec=importlib.util.spec_from_file_location("link",SOURCE)
bd=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=bd
spec.loader.exec_module(bd)
p,x,ROOT,WORK,OUT=bd.p,bd.x,bd.ROOT,bd.WORK,bd.WORK/"perp-remainder"
require,digest,blob,put=bd.require,bd.digest,bd.blob,bd.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==bd.TARGET,"node #115")
STATE,MAX,LIMIT=bd.STATE,bd.MAX,bd.LIMIT
MAIN,START=bd.MAIN,0x23ede29
BOOK,LEVEL,SLAB,STATUS,RECORD,RING,PRIORITY,OPEN,USER,CLOCK=(
    bd.BOOK,bd.LEVEL,bd.SLAB,bd.STATUS,bd.RECORD,bd.RING,bd.PRIORITY,bd.OPEN,bd.USER,bd.CLOCK)
ARG,RESULT,CH=(STATE+i for i in (0x1f000,0x1f400,0x1f800))
ADDRESS=bd.ADDRESS
SLOTS={0x64e5a70:0x4488e00,0x64e5ad8:0x44875a0}
OK=LIMIT+27


@dataclass(frozen=True)
class Fixture:
    side:int=1
    lots:int=40
    requested:int=50
    remaining:int=20
    traded:int=20
    fills:int=1
    rest:int=1
    count:int=0
    allowed:int=1
    risk:int=0
    reduce:int=0
    oid:int=100
    price:int=50000

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Done(Exception):
    pass


class Replay(bd.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.memory.statics.update(SLOTS)
        self.memory.statics[0x64df4a0]=0x64df4a0
        self.slots.update({0x4488e00:self.band,0x44875a0:self.reserve,0x64df4a0:lambda c:None})
        self.calls.update({0x243cc80:lambda c:None,0x2a82220:self.count,0x276d060:self.house,
                           0x243a3b0:lambda c:None,0x2a8b2e0:self.house,0x23db9b0:self.describe})

    def count(self,c):
        self.gates+=1
        put(c.memory,c.regs[x.RDI],OK if self.task.count<1000 else LIMIT+24,0,0,0)

    def house(self,c):
        c.regs[x.RAX]=CH

    def band(self,c):
        self.gates+=2
        require(c.regs[x.R8]==self.task.price and c.regs[x.RCX]==self.task.side,"resting price")
        c.regs[x.RAX]=self.task.allowed

    def reserve(self,c):
        self.gates+=4
        a=c.regs[x.RCX]
        m=c.memory
        self.risk=[m.read(a+i,8) for i in (0,8,16)]
        self.risk.extend([m.read(a+44,1),m.read(a+45,1)])
        require(m.bytes_at(a+24,20)==ADDRESS,"risk owner")
        put(m,c.regs[x.RDI],LIMIT+self.task.risk if self.task.risk else OK,0,0,0)

    def describe(self,c):
        m=c.memory
        self.dead=m.read(c.regs[x.RDX]+0xe0,8)
        m.put_bytes(c.regs[x.RDI],bytes(0xb0))

    def step(self,row):
        m,r=self.memory,self.regs
        if row.va==START:
            f=self.task
            s=r[x.RSP]-0x1100
            self.base=s
            r[x.RSP]=s
            m.put_bytes(s,bytes(0x1000))
            put(m,s+0x18,BOOK)
            put(m,s+0x28,STATE)
            put(m,s+0x80,f.oid)
            put(m,s+0xa0,f.requested)
            put(m,s+0xb0,RESULT)
            put(m,s+0xc0,f.lots)
            put(m,s+0xd0,OK)
            put(m,s+0xe8,BOOK+0x118)
            put(m,s+0x108,CLOCK)
            m.put_bytes(s+0x2e0,ADDRESS)
            put(m,s+0x6d0,1)
            put(m,s+0x708,4,USER,f.fills)
            put(m,s+0x758,f.remaining,f.traded)
            put(m,s+0x780,f.rest)
            put(m,s+0xc50,1)
            put(m,s+0xc60,LIMIT)
            put(m,s+0xf80,STATUS)
            put(m,ARG+0x48,1)
            put(m,ARG+0x58,LIMIT)
            put(m,ARG+0x90,f.price,60000)
            m.write(ARG+0xa0,1,f.reduce)
            m.write(ARG+0xb2,1,f.side)
            put(m,ARG+0xc0,f.oid)
            m.put_bytes(ARG+0xc8,ADDRESS)
        if row.va in (0x23f01df,0x23ee76b):
            raise Done
        return x.Machine.step(self,row)

    def probe(self,f):
        self.task=f
        self.f=bd.Fixture(side=f.side,asset=0,price=f.price,bids=(0,))
        self.ids={}
        self.clients={}
        self.reduced=set()
        self.slots_seen=set()
        self.logs=0
        self.risk=[0]*5
        self.dead=0
        self.gates=0
        m=self.memory
        m.reset(0x21000)
        m.put_bytes(STATE,bytes(0x21000))
        put(m,BOOK+0x80,12,SLAB,0,0,0)
        put(m,STATUS,12,RECORD,0)
        put(m,LEVEL+0x30,12,RING,0,0,12,PRIORITY,0,0)
        put(m,OPEN+0x20,f.count)
        put(m,CLOCK,0xf6401a+(60<<32),0)
        put(m,STATE+0xa58,x.to_bits(120.))
        try:
            self.run(START,{x.RBX:ARG,x.R15:BOOK,x.RBP:STATE})
        except Done:
            pass
        else:
            raise ValueError("missing result")
        row=[*self.risk]
        if m.read(RESULT,8)==LIMIT:
            row.append(m.read(RESULT+8,8))
        else:
            row.extend([0,m.read(RESULT+0x38,8),m.read(RESULT+0x10,8),m.read(RESULT+0x51,1),
                        m.read(OPEN+0x20,8),m.read(BOOK+0x118,8),m.read(SLAB+0xe8,8),
                        self.dead,m.read(RECORD,8),m.read(RECORD+0x110,1) if m.read(RECORD,8)==3 else 0])
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(rest=0)
    yield Fixture(fills=0,traded=0,remaining=40,rest=0)
    yield Fixture(fills=0,traded=0,remaining=40)
    for f in [Fixture(),Fixture(fills=0,traded=0,remaining=40)]:
        yield replace(f,count=1000)
        yield replace(f,allowed=0)
        yield replace(f,risk=3)
        yield replace(f,risk=4)
    yield Fixture(rest=0,traded=40,remaining=0)
    yield Fixture(rest=0,traded=10,remaining=0)
    yield Fixture(side=0,reduce=1)
    rng=random.Random(START)
    choose=rng.choice
    for _ in range(1500):
        lots=rng.randint(5,10000)
        traded=choose([0,0,lots,rng.randint(1,lots-1)])
        remaining=lots-traded
        if traded and choose([False,False,True]):
            remaining=0
        yield Fixture(side=choose([0,1]),lots=lots,requested=lots+rng.randrange(50),
                      remaining=remaining,traded=traded,fills=rng.randint(1,min(4,traded)) if traded else 0,
                      rest=choose([0,1,1,1]) if remaining else 0,count=choose([0,100,999,1000,MAX]),
                      allowed=choose([0,1,1,1]),risk=choose([0,0,0,3,4]),reduce=choose([0,1]),
                      oid=choose([1,0,MAX,100,2000]),price=choose([10000,50000,90000]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    counts=Counter()
    gates=Counter()
    for i,f in enumerate(tasks):
        try:
            row=cpu.probe(f)
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
        replies.append(row)
        parts=list(map(int,row.split()))
        counts[hex(parts[5]) if parts[5] else ("resting" if parts[8] else "closed")]+=1
        gates[str(cpu.gates)]+=1
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"perp.target").write_bytes(raw)
    functions={}
    for addr in sorted({MAIN}|(bd.REAL&cpu.seen)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),dict(counts),dict(gates),flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                gates=dict(gates),counts=dict(counts),cases=len(tasks),outputs=digest(raw)),{"perp":replies}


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




def bindings(image):
    result=bd.bindings(image)
    rel=image.relative()
    require(all(rel[k]==v for k,v in SLOTS.items()),"remainder slots")
    for pc,dest in [(0x23ede73,0x2a82220),(0x23edf42,0x276d060),(0x23edf88,0x64e5a70),
                    (0x23ee00b,0x64e5ad8),(0x23eed9b,0x2a8b2e0),(0x23eedb6,0x23db9b0)]:
        n=6 if dest in rel else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==MAIN and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"remainder edge {pc:#x}")
        result["edges"].append([hex(MAIN),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23ede32,0,0x84,0x85),(0x23ede89,0,0x85,0x84),(0x23edf91,0,0x84,0x85),
        (0x23edfdd,0,0xa0,0x80),(0x23ee030,0,0x85,0x84),
        (0x23ee2cd,2,0x85,0x84),(0x23ee2df,2,8,9),
        (0x23ee30c,4,0x84,0x85),(0x23ee3bf,5,0x84,0x85),(0x23ee6a0,6,0x74,0x75),
        (0x23eec8a,1,0x2b,3),(0x23eef2e,1,1,0),(0x23eef91,1,0,1),
        (0x23f0129,1,0x48,0x40),(0x23f01de,0,0x51,0x50),
    ]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {pc:#x} {i}")
        records.append(dict(at=hex(pc),index=i,original=old,replacement=new,before=outputs[i],after=changed))
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    image=p.load()
    checked=bindings(image)
    result,expected=target(image)
    result.update(checked)
    result["rust"]=compare(expected)
    result["mutations"]=controls(image,expected)
    print(TARGET,len(expected["perp"]),"remainder decisions,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
