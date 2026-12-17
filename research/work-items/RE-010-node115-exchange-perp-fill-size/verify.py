"""RE-010. Resting size, taker progress and maker outcomes on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-fill-margin"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-fill-size"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,av.LIMIT
MAIN=0x23ebea0
CHANGE=0x25da3e0
START=0x23ed1d7
EMPTY=0x23ed10f
TABLE=0x5ec79c
REAL={CHANGE}
SLOTS={0x64df508:0x64df508,0x64e4ea8:0x4524e40}
BOOK,LEVEL,MAKER,DIFF,RECORD,STATUS,CANCEL,LIST,IDS,FILLED=(
    STATE+i*0x400 for i in range(1,11))
USER=bytes(range(20))
DESTS=(0x23ed6e7,0x23ed771,0x23ed7ea,0x23ed8e9)


@dataclass(frozen=True)
class Fixture:
    old:int=100
    fill:int=40
    book:int=500
    level:int=300
    remaining:int=60
    traded:int=10
    asset:int=10001
    price:int=405
    oid:int=123
    side:int=1
    maker:int=3
    present:int=1

    def line(self):
        return " ".join(map(str,vars(self).values()))


class End(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.slots={0x64df508:self.copy,0x4524e40:self.log}
        self.calls={0x2db9060:self.lookup,0x2421970:self.entry}

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require((dst,n) in ((RECORD,0x2b8),(FILLED,0x278)),"copy")
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def log(self,c):
        self.logs.append(c.regs[x.RSI])

    def lookup(self,c):
        require(c.memory.bytes_at(c.regs[x.RDX],20)==USER,"maker key")

    def entry(self,c):
        c.regs[x.RAX]=LIST

    def step(self,row):
        if row.va==0x23ed27a:
            self.regs[x.R12]=MAKER
            self.regs[x.R15]=BOOK
            return 0x23ed5d3
        if row.va==0x23ed8e9:
            raise End
        if row.va in (START,EMPTY):
            self.base=self.regs[x.RSP]-0x1100
            self.regs[x.RSP]=s=self.base
            f,m=self.f,self.memory
            put(m,s+0x18,BOOK)
            put(m,s+0xe8,BOOK+0x118)
            put(m,s+0x170,2,STATUS,0,1,FILLED,0,1,CANCEL,0)
            put(m,s+0x1d8,f.remaining,f.traded)
            m.write(s+0x334,4,f.maker)
            put(m,s+0x878,LEVEL)
            m.put_bytes(s+0xcd0,bytes(0x278))
            put(m,s+0xf10,f.price,f.asset,f.fill)
            put(m,s+0xf80,DIFF)
        return super().step(row)

    def probe(self,f):
        self.f=f
        self.logs=[]
        m=self.memory
        m.reset(0x4000)
        m.put_bytes(STATE,bytes(0x3000))
        put(m,LIST,1,IDS,0)
        put(m,DIFF,1,RECORD,0)
        put(m,MAKER+0xb0,f.price)
        m.write(MAKER+0xd2,1,f.side)
        put(m,MAKER+0xe0,f.old)
        put(m,MAKER+0xf0,f.oid)
        m.put_bytes(MAKER+0xf8,USER)
        put(m,BOOK+0x108,99)
        put(m,BOOK+0x118,f.book)
        put(m,LEVEL+0x70,f.level)
        try:
            self.run(START if f.present else EMPTY,{x.R12:MAKER,x.RDI:f.maker,x.R15:BOOK})
        except End:
            pass
        s=self.base
        row=[m.read(MAKER+0xe0,8),m.read(BOOK+0x118,8),m.read(LEVEL+0x70,8),m.read(s+0x1d8,8),
             m.read(s+0x1e0,8),m.read(BOOK+0x108,8),m.read(s+0x198,8)]
        if m.read(s+0x198,8):
            require(m.bytes_at(FILLED,0x278)==m.bytes_at(s+0xcd0,0x278),"fill record")
        row.append(m.bytes_at(RECORD,77).hex() if m.read(DIFF+16,8) else "-")
        for at,size,count,off in [(STATUS,32,0x180,28),(CANCEL,40,0x1b0,32)]:
            n=m.read(s+count,8)
            row.append(n)
            for i in range(n):
                addr=at+i*size
                require(m.bytes_at(addr+8,20)==USER,"outcome user")
                row.extend([m.read(addr,8),m.read(addr+off,1)])
        row.append(m.read(IDS,8) if m.read(LIST+16,8) else "-")
        row.append(len(self.logs))
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(fill=100,remaining=100)
    yield Fixture(maker=0)
    yield Fixture(maker=1)
    yield Fixture(maker=2,present=0)
    yield Fixture(maker=3,present=0)
    yield Fixture(maker=0,fill=100)
    yield Fixture(maker=1,fill=100)
    yield Fixture(fill=0)
    yield Fixture(book=50,level=50)
    yield Fixture(book=10,level=20,fill=120,traded=MAX)
    yield Fixture(traded=MAX-1)
    for maker in range(4):
        for present in (0,1):
            for old in (0,1,100,MAX):
                for fill in (0,1,99,100,MAX-1,MAX):
                    for book,level in [(0,0),(95,40),(10,500),(MAX,MAX)]:
                        yield Fixture(old=old,fill=fill,maker=maker,present=present,level=level,book=book)
    rng=random.Random(START)
    pick=rng.choice
    for _ in range(1630):
        size=lambda:pick([0,1,50,100,MAX,MAX-1,rng.getrandbits(64)])
        yield Fixture(old=size(),fill=size(),book=size(),level=size(),remaining=size(),traded=size(),
                      asset=pick([0,1,10000,10001,20211]),price=rng.getrandbits(63),oid=rng.getrandbits(64),
                      side=pick([0,1]),maker=pick(range(4)),present=pick([0,1,1,1,1]))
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
    print(hex(MAIN),len(tasks),"decisions,",sum(f.present for f in tasks),"with fill",flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                cases=len(tasks),fills=sum(f.present for f in tasks),outputs=digest(raw)),{"perp":expected}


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
    result=av.bindings(image)
    raw=blob(image,TABLE,16)
    require(tuple(TABLE+v for v in struct.unpack("<iiii",raw))==DESTS,"maker table")
    result["table"]=[hex(TABLE),raw.hex(),*[hex(v) for v in DESTS]]
    for pc in (0x23ed233,0x23ef6d6,0x23ef9af):
        raw=blob(image,pc,5)
        require(image.fde(pc)[0]==MAIN and raw[0]==0xe8 and
                pc+5+struct.unpack("<i",raw[1:])[0]==CHANGE,"size call")
        result["edges"].append([hex(MAIN),hex(pc),raw.hex(),hex(CHANGE)])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23ed1ed,0,0x29,0x01),(0x23ed241,0,0x29,0x01),(0x23ed26a,0,0x01,0x29),
        (0x23ed5dd,0,0x85,0x84),(0x23ed65d,1,0,1),
        (0x23ed760,2,2,3),(0x23ed7e7,3,10,9),(0x23ed860,4,9,10),
        (0x23ed67e,0,8,0),(0x25da3fc,0,0x84,0x85),
        (0x25da444,0,2,3),(0x25da460,0,0x38,0x30),
        (0x25da4af,0,0x29,0x01),(0x25da4dd,0,0x01,0x29),
        (0x25da4ee,0,0x29,0x01),(0x25da50f,0,0x01,0x29),
        (0x25da516,0,0x70,0x78),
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
    print(TARGET,len(expected["perp"]),"maker outcomes,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
