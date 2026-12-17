"""RE-010. Spot post-sweep remainder on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-append"/"verify.py"
spec=importlib.util.spec_from_file_location("spot_append",SOURCE)
bx=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=bx
spec.loader.exec_module(bx)
p,x,ROOT,WORK,OUT=bx.p,bx.x,bx.ROOT,bx.WORK,bx.WORK/"spot-remainder"
require,digest,blob,put=bx.require,bx.digest,bx.blob,bx.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==bx.TARGET,"node #115")
STATE,MAX,LIMIT,MAIN,START=bx.STATE,bx.MAX,bx.LIMIT,bx.MAIN,0x23f2ec3
BOOK,LEVEL,SLAB,STATUS,RECORD,RING,PRIORITY,OPEN,USER,CLOCK=(
    bx.BOOK,bx.LEVEL,bx.SLAB,bx.STATUS,bx.RECORD,bx.RING,bx.PRIORITY,bx.OPEN,bx.USER,bx.CLOCK)
ARG,RESULT,PAIR,META,HALT,BALANCE,ROW,INDEX=[STATE+i for i in (0x1f000,0x1f400,0x1f600,
    0x1f800,0x1fc00,0x1fd00,0x1fe00,0x1ff00)]
CH,ADDRESS,OK=STATE+0x80,bx.ADDRESS,LIMIT+27
SLOTS={0x64e5ae0:0x3c0fe80,0x64e5b10:0x3c0de20,0x64e7168:0x3c49360,
       0x64e4ef8:0x3c479c0,0x64e5af8:0x3bf4b00}


@dataclass(frozen=True)
class Fixture:
    side:int=0
    lots:int=40
    remaining:int=20
    traded:int=20
    fills:int=1
    rest:int=1
    count:int=0
    price:int=50000
    tracked:int=0
    decimals:int=3
    total:int=1000021
    held:int=21
    oid:int=100

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Done(Exception):
    pass


def result(value):
    return lambda c:c.regs.__setitem__(x.RAX,value)


class Replay(bx.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|set(SLOTS.values())|{0x4556d70}
        self.memory.statics.update(SLOTS)
        self.memory.statics[0x64df4a0]=0x64df4a0
        self.slots[0x64df4a0]=lambda c:None
        self.calls.update({0x243cc80:lambda c:None,0x2a82220:self.count,0x243a3b0:lambda c:None,
            0x23dbe90:self.describe,0x4717440:result(1),0x3ee69c0:result(INDEX+8),
            0x3ccabb0:self.balance,0x3f16820:result(BALANCE)})

    def count(self,c):
        self.gates+=1
        require(c.memory.read(c.regs[x.RDX],1)==1,"ordinary descriptor")
        put(c.memory,c.regs[x.RDI],OK if self.task.count<1000 else LIMIT+24,0,0,0)

    def balance(self,c):
        require(c.regs[x.RSI]==ROW and c.regs[x.RDX]==self.task.side,"token")

    def describe(self,c):
        m=c.memory
        at=c.regs[x.RDX]
        self.closed=[m.read(at+off,8) for off in (0xe0,0xe8,0xf0)]
        require(m.bytes_at(at+0xf8,20)==ADDRESS and c.regs[x.RSI]==BOOK,"owner")
        m.put_bytes(c.regs[x.RDI],bytes(0xa8))

    def step(self,row):
        m,r,f=self.memory,self.regs,self.task
        if row.va==START:
            r[x.RSP]=s=r[x.RSP]-0x1600
            m.put_bytes(s,bytes(0x1540))
            put(m,s+0x20,ARG,BOOK,0,STATE)
            put(m,s+0x48,CH)
            put(m,s+0x60,f.lots)
            put(m,s+0x70,f.oid)
            put(m,s+0xb8,CLOCK)
            put(m,s+0xd0,RESULT)
            put(m,s+0x220,BOOK+0x118)
            put(m,s+0x238,CH+0x10)
            m.put_bytes(s+0x5d0,ADDRESS)
            put(m,s+0x620,8,USER,f.fills)
            put(m,s+0x670,f.remaining,f.traded)
            put(m,s+0x698,f.rest)
            put(m,s+0xbf8+0x48,1)
            put(m,s+0xbf8+0x58,LIMIT)
            put(m,s+0xbf8+0x90,f.price,60000)
            m.write(s+0xbf8+0xb2,1,f.side)
            put(m,s+0x1530,STATUS)
            put(m,ARG+0x48,1)
            put(m,ARG+0x58,LIMIT)
            put(m,ARG+0x90,f.price,60000)
            m.write(ARG+0xb2,1,f.side)
            put(m,ARG+0xc0,f.oid)
            m.put_bytes(ARG+0xc8,ADDRESS)
            m.write(ARG+0xdc,1,2)
        if row.va==0x3c0fe80:
            self.gates+=2
            require(r[x.R8]==f.price and r[x.RCX]==f.side,"gate price")
        if row.va==0x3c0de20:
            self.gates+=4
            a=r[x.RCX]
            require(m.bytes_at(a+24,20)==ADDRESS and m.read(a+44,1)==f.side,"reserve user")
            self.risk=[m.read(a+i,8) for i in (0,8,16)]
        if row.va in (0x23f4db6,0x23f3819):
            raise Done
        return bx.bd.Replay.step(self,row)

    def probe(self,f):
        self.task=f
        self.f=bx.Fixture(side=f.side,asset=0,price=f.price,bids=(0,),ids=(f.oid,))
        self.ids={}
        self.clients={}
        self.reduced=set()
        self.slots_seen=set()
        self.logs=0
        self.gates=0
        self.risk=[0]*3
        self.closed=[0]*3
        m=self.memory
        m.reset(0x21000)
        m.put_bytes(STATE,bytes(0x21000))
        put(m,BOOK+0x80,12,SLAB,0,0,0)
        put(m,STATUS,12,RECORD,0)
        put(m,LEVEL+0x30,12,RING,0,0,12,PRIORITY,0,0)
        put(m,OPEN+0x20,f.count)
        put(m,CLOCK,0xf6401a+(60<<32),0)
        put(m,STATE+0xa58,x.to_bits(120.))
        put(m,CH+0x10,1,PAIR,1,2,META,2)
        put(m,PAIR,1,0)
        m.put_bytes(META+0x48,bytes((8,8)))
        m.put_bytes(META+0x158+0x48,bytes((0,f.decimals)))
        put(m,CH+0x2f8,2,HALT,0,1+f.tracked)
        put(m,HALT,0,0,1,0)
        put(m,CH+0x370,1,ROW,1)
        put(m,BALANCE,f.total,f.held)
        try:
            self.run(START,{x.RBX:ARG,x.R13:BOOK,x.R12:STATE,x.RBP:STATUS})
        except Done:
            pass
        else:
            raise ValueError("missing result")
        row=[*self.risk,m.read(BALANCE+8,8),m.read(OPEN+0x20,8),self.logs]
        if m.read(RESULT,8)==LIMIT:
            row.append(m.read(RESULT+8,8))
        else:
            row.extend([0,m.read(RESULT+0x38,8),m.read(RESULT+0x10,8),m.read(RESULT+0x51,1),
                m.read(BOOK+0x118,8),m.read(SLAB+0xe0,8),m.read(SLAB+0xe8,8),*self.closed,
                m.read(RECORD,8),m.read(RECORD+0x110,1) if m.read(RECORD,8)==3 else 0])
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(rest=0)
    yield Fixture(fills=0,traded=0,remaining=40,rest=0)
    yield Fixture(fills=0,traded=0,remaining=40,total=2000021)
    for f in (Fixture(),Fixture(fills=0,traded=0,remaining=40,total=2000021)):
        yield replace(f,count=1000)
        yield replace(f,tracked=1,price=120000001,total=MAX)
        yield replace(f,total=f.total-1)
    yield Fixture(rest=0,traded=40,remaining=0)
    yield Fixture(rest=0,traded=10,remaining=0)
    yield Fixture(side=1)
    yield Fixture(side=1,decimals=18)
    yield Fixture(rest=0,traded=50,remaining=0)
    yield Fixture(remaining=15,traded=25)


    rng=random.Random(START)
    choose=rng.choice
    for i in range(1420):
        side=i%2
        lots=rng.randint(2,100000)
        traded=choose([0,0,lots,rng.randint(1,lots-1)])
        remaining=lots-traded
        if traded and choose([False,False,True]):
            remaining=0
        decimals=choose([0,1,3,6,8,10,12,15,18])
        price=choose([50000,79999999,80000000,100000000,120000000,120000001,10**15])
        unit=10**decimals if side else price
        need=remaining*unit
        held=choose([0,1,100000,MAX,MAX-1])
        total=choose([held,MAX,min(MAX,need+held),min(MAX,max(0,need+held-1)),rng.randrange(MAX)])
        yield Fixture(side=side,lots=lots,remaining=remaining,traded=traded,
                      fills=rng.randint(1,min(4,traded)) if traded else 0,
                      rest=choose([0,1,1,1]) if remaining else 0,count=choose([0,100,999,1000,MAX]),
                      tracked=choose([0,1]),price=price,decimals=decimals,total=total,held=held,
                      oid=choose([1,0,MAX,100,2000]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    counts=Counter()
    for i,f in enumerate(tasks):
        try:
            replies.append(cpu.probe(f))
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
        counts.update([str(cpu.gates)])
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted({MAIN}|(cpu.real&cpu.cache.keys())):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),dict(counts),flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                counts=dict(counts),cases=len(tasks),outputs=digest(raw)),{"spot":replies}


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
    result=bx.bindings(image)
    rel=image.relative()
    require(all(rel.get(k)==v for k,v in SLOTS.items()),"slots")
    sites=[(MAIN,0x23f2f0d,0x2a82220),(MAIN,0x23f300f,0x64e5ae0),
           (MAIN,0x23f3e2b,0x23dbe90),(MAIN,0x23f3d32,0x64e4ea8),
           (0x3c0de20,0x3c0de53,0x64e4ef8),(0x3c0de20,0x3c0de73,0x64e5af8)]
    for parent,pc,dest in sites:
        n=6 if dest in rel else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    result["slots"]={hex(k):hex(v) for k,v in SLOTS.items()}
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x23f2ecc,0,0x84,0x85),(0x23f2f2c,4,0x85,0x84),(0x23f3018,5,0x84,0x85),
        (0x23f3021,15,0x70,0x78),(0x23f3061,0,0x60,0x70),(0x23f30ae,6,0x85,0x84),
        (0x23f3345,1,0x85,0x84),(0x23f3357,2,8,9),(0x23f337e,4,0x84,0x85),
        (0x23f3431,5,0x84,0x85),(0x23f3762,6,0x74,0x75),(0x23f3d19,1,0x2b,3),
        (0x23f3d1c,11,0x78,0x70),(0x23f3daa,1,0x60,0x70),(0x23f3fa3,1,1,2),
        (0x23f3ff4,1,0,1),(0x23f4db5,0,0x51,0x52),(0x3bf4be4,0,8,0),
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
    result.update(checked)
    result["rust"]=compare(expected)
    result["mutations"]=controls(image,expected)
    print(TARGET,len(expected["spot"]),"spot remainder decisions,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
