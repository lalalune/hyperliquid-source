"""RE-010. Spot maker check and taker clipping in the three #115 layouts."""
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

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-book-entry"/"verify.py"
spec=importlib.util.spec_from_file_location("book_entry",SOURCE)
bv=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=bv
spec.loader.exec_module(bv)
p,x,ROOT,WORK,OUT=bv.p,bv.x,bv.ROOT,bv.WORK,bv.WORK/"spot-match-size"
require,digest,blob,put=bv.require,bv.digest,bv.blob,bv.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==bv.TARGET,"node #115")
STATE,MAX,LIMIT=bv.STATE,bv.MAX,bv.LIMIT
MAIN=0x23f0a80
VARIANTS={MAIN:(0x23f1759,0x23f1b79,0x23f1f1a),
    0x5905cf0:(0x5906a87,0x5906e9c,0x5907240),0x590da50:(0x590e7e7,0x590ebfc,0x590efa0)}
SLOTS={0x64e5af0:0x3c0dc30,0x64e5ae8:0x421a520,0x64e4ef0:0x434f580}
REAL={*SLOTS.values(),0x4716cc0,0x45584b0,0x46de680}
BOOK,LEVEL,SLAB,ACCOUNT,PAIRS,META,COINS=[STATE+i for i in (0x6000,0x6200,0x6400,0x7000,0x7200,0x7800,0x8200)]
USERS=(bytes([1])*20,bytes([2])*20,bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a"),
       bytes.fromhex("31ca8395cf837de08b24da3f660e77761dfb974b"),bytes([1])*19+b"\x02")


@dataclass(frozen=True)
class Fixture:
    side:int=0
    price:int=50000
    asset:int=0
    remaining:int=10
    maker:int=6
    total:int=500000
    hold:int=0
    reduce:int=0
    who:int=0
    other:int=1
    decimals:int=3
    missing:int=0
    tree:int=0
    mode:int=0
    maker_builder:int=0
    taker_builder:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))


class End(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.memory.statics.update(SLOTS)
        self.memory.statics.update({0x64fd9a8:0,0x64f01d8:0,0x64fd958:0,0x64fd960:8,0x64fd968:0,0x64fd970:0})
        self.calls={0x3c11de0:self.quote}
        self.real=REAL

    def quote(self,c):
        m=c.memory
        arg=c.regs[x.RDX]
        require(c.regs[x.RSI]==STATE+0x80,"spot clearinghouse")
        require(m.read(arg+24,8)==STATE+(0x1348 if self.entry==0x590da50 else 0x7d8),"fee tracker")
        owner=m.bytes_at(arg+32,20)
        self.quotes.extend([USERS.index(owner),m.read(arg+8,8),m.read(arg+16,8),int(bool(m.read(arg,8))),
            m.read(arg+52,1),m.read(arg+53,1),m.read(arg+54,1)])
        put(m,c.regs[x.RDI]+40,LIMIT)

    def step(self,row):
        pc,r,m=row.va,self.regs,self.memory
        if pc==self.start:
            s=r[x.RSP]-0x1600
            r[x.RSP]=s
            f=self.f
            timed=self.entry!=MAIN
            r[x.R13]=BOOK
            r[x.R14]=f.price
            r[x.R12 if timed else x.R15]=LEVEL
            r[x.RBX]=s+(0x570 if timed else 0x700)
            m.put_bytes(r[x.RBX],USERS[f.who])
            m.write(r[x.RBX]+20,1,f.side)
            for a,b,value in [(0x38,0x18,STATE),(0xa0,0x88,STATE+0x3f0),(0xa8,0x48,f.asset),
                (0x48,0x90,STATE+0x80),(0x1a8,0x178,f.remaining),(0x6b0,0x520,0 if f.taker_builder else LIMIT),
                (0x228,0x1d0,STATE+0x7d8+(0xb70 if self.entry==0x590da50 else 0))]:
                put(m,s+(b if timed else a),value)
        if pc in (self.trade,self.done):
            at=r[x.RSP]+(0x538 if self.entry==MAIN else 0x4c8)
            fill=r[x.RBX if self.entry==MAIN else x.R14] if pc==self.trade else 0
            self.reply=[m.read(at+40,1),m.read(at,8),m.read(at+32,8),fill,*self.quotes]
            raise End
        return super().step(row)

    def probe(self,f,entry=MAIN):
        self.entry=entry
        self.start,self.trade,self.done=VARIANTS[entry]
        m=self.memory
        self.f=f
        self.quotes=[]
        m.reset(0x10000)
        m.put_bytes(STATE,bytes(0x9000))
        put(m,STATE+0x90,8,PAIRS,8,2,META,2)
        put(m,PAIRS+32*f.asset,1,0)
        m.put_bytes(META+0x158+0x48,bytes((1,1+f.decimals)))
        m.write(STATE+(0x170a if entry==0x590da50 else 0xb9a),1,f.mode)
        put(m,STATE+0x3f0,1,ACCOUNT,int(f.missing!=1))
        m.put_bytes(ACCOUNT+0x58,USERS[f.who])
        token=(1-f.side) if f.missing==2 else f.side
        if f.tree:
            put(m,ACCOUNT,LIMIT,COINS,0,1)
            m.write(COINS+0x16a,2,1)
            put(m,COINS+8,token)
            put(m,COINS+0x60,f.total,f.hold,0)
        else:
            put(m,ACCOUNT,2,COINS,1,1)
            put(m,COINS+32,token,f.total,f.hold,0)
        put(m,BOOK+0x80,1,SLAB,1,1,1)
        put(m,LEVEL,1,0)
        put(m,SLAB+0x78,0 if f.maker_builder else LIMIT)
        m.write(SLAB+0xc0,1,f.reduce)
        put(m,SLAB+0xe0,f.maker,f.maker,888)
        m.put_bytes(SLAB+0xf8,USERS[f.other])
        try:
            self.run(self.start,{})
        except End:
            return " ".join(map(str,self.reply))
        raise ValueError("no stop")


def cases():
    yield Fixture()
    yield Fixture(total=299999)
    yield Fixture(total=50000,hold=1)
    yield Fixture(side=1,total=6000)
    yield Fixture(remaining=0)
    yield Fixture(maker=0)
    yield Fixture(who=0,other=0)
    yield Fixture(who=2,other=3)
    yield Fixture(who=2,other=0)
    yield Fixture(who=0,other=3)
    yield Fixture(reduce=1)
    yield Fixture(side=1,tree=1,hold=400003,asset=6)
    yield Fixture(side=1,total=0,hold=9)
    yield Fixture(taker_builder=1,maker_builder=1,mode=1)
    yield Fixture(missing=1)
    yield Fixture(missing=2)
    yield Fixture(remaining=2,tree=1,total=499999)
    yield Fixture(side=1,remaining=20,maker=30,total=15555,hold=1234)
    for side in range(2):
        for tree in range(2):
            for decimals in (0,3,6,12,18):
                for free in (0,1,5,6,7,10):
                    for adjust in (-1,0,1):
                        unit=10**decimals if side else 50000
                        yield Fixture(side=side,tree=tree,decimals=decimals,total=unit*free+11+adjust,hold=11)
    rng=random.Random(0x23f1b3e)
    qty=[0,1,6,10,2**32,2**63,MAX]
    for i in range(2200):
        num=lambda: rng.choice([*qty,rng.randrange(1<<64)])
        yield Fixture(rng.randrange(2),rng.choice([1,2,50000,1<<32,10**15]),rng.randrange(8),
            num(),num(),num(),num() if i%2 else 0,int(i%11==0),rng.randrange(5),rng.randrange(5),
            rng.randrange(19),rng.choice([0,0,0,0,0,1,2]),rng.randrange(2),rng.randrange(256),
            rng.randrange(2),rng.randrange(2))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    replay=Replay(image)
    expected=[]
    variants={}
    for i,f in enumerate(tasks):
        try:
            expected.append(replay.probe(f))
        except Exception:
            print(i,f,[hex(k) for k in list(replay.cache)[-6:]])
            raise
    raw="".join(row+"\n" for row in expected).encode()
    for entry in VARIANTS:
        rows=expected if entry==MAIN else [replay.probe(f,entry) for f in tasks]
        projected="".join(row+"\n" for row in rows).encode()
        (OUT/f"spot-{entry:x}.target").write_bytes(projected)
        variants[hex(entry)]=digest(projected)
        for i,row in enumerate(rows):
            require(row==expected[i],f"{entry:#x} {i}: {row} vs {expected[i]}")
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted((replay.real & replay.cache.keys())|set(VARIANTS)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    counts=Counter(row.split()[0] for row in expected)
    print(hex(MAIN),len(tasks),"decisions",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),variants=variants,decisions=counts,outputs=digest(raw)),{"spot":expected}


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
    rel=image.relative()
    require(all(rel.get(k)==v for k,v in SLOTS.items()),"slots")
    edges=[]
    sites=[(0x3c0dc30,0x3c0dc6d,0x4716cc0),(0x3c0dc30,0x3c0dd1b,0x45584b0),
           (0x3c0dc30,0x3c0dd7b,0x64e4ef0)]
    for entry in VARIANTS:
        for a,b,dest in [(0x23f1861,0x5906b8c,0x64e5ae8),(0x23f186e,0x5906b99,0x64e5ae8),
            (0x23f18bb,0x5906be9,0x4716cc0),(0x23f192b,0x5906c53,0x46de680),
            (0x23f1a0c,0x5906d30,0x3c11de0),(0x23f1af2,0x5906e15,0x3c11de0),
            (0x23f1b3e,0x5906e61,0x64e5af0)]:
            sites.append((entry,a if entry==MAIN else entry+b-0x5905cf0,dest))
    jumps=[hex(0x5ec7c0+d) for d in struct.unpack("<4i",blob(image,0x5ec7c0,16))]
    require(jumps==["0x23f25ea","0x23f2674","0x23f26ed","0x23f27ec"],"maker status table")
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"spot edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(maker_table=jumps,edges=edges,slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    for entry in VARIANTS:
        edits=[(0x3c0dc5e,0,1,0),(0x3c0dd67,0,0x43,0x42),(0x3c0dd6c,3,0x74,0x75)]
        for a,b,i,old,new in [
            (0x23f17fe,0x5906b2a,0,0x84,0x85),(0x23f183b,0x5906b62,6,0x74,0x75),
            (0x23f1869,0x5906b94,7,0x74,0x75),(0x23f1876,0x5906ba1,8,0x74,0x75),
            (0x23f188d,0x5906bb9,10,0x84,0x85),(0x23f1956,0x5906c7e,0,0x84,0x85),
            (0x23f1960,0x5906c88,0,0x42,0x43),(0x23f1980,0x5906ca3,13,0x45,0x44),
            (0x23f19ab,0x5906cd0,0,1,0),(0x23f19ec,0x5906d0d,0,0,1),
            (0x23f1a70,0x5906d94,13,0x44,0x45),(0x23f1ad1,0x5906df1,0,0,1),
            (0x23f1b4d,0x5906e70,1,0x73,0x72),(0x23f1b5c,0x5906e7f,1,0x12,0x13)]:
            edits.append((a if entry==MAIN else entry+b-0x5905cf0,i,old,new))
        for address,i,old,new in edits:
            require(blob(image,address,1)[0]==old,f"mutation source {address:#x}: {blob(image,address,1).hex()}")
            changed=Replay(image,{address:new}).probe(tasks[i],entry)
            require(changed!=outputs[i],f"undetected {address:#x} {i} {changed}")
            records.append(dict(entry=hex(entry),at=hex(address),index=i,original=old,replacement=new,before=outputs[i],after=changed))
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
    print(TARGET,len(expected["spot"]),"spot match sizing cases per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
