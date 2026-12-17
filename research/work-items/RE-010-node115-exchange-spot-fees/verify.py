"""RE-010. Spot fee quotes on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-match-fees"/"verify.py"
spec=importlib.util.spec_from_file_location("charges",SOURCE)
au=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=au
spec.loader.exec_module(au)
p,x,ROOT,WORK,OUT=au.p,au.x,au.ROOT,au.WORK,au.WORK/"spot-fees"
require,digest,blob,put=au.require,au.digest,au.blob,au.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==au.TARGET,"node #115")
STATE,MAX,LIMIT=au.STATE,au.MAX,au.LIMIT
CH,TRACKER,CONFIG,ACTIVE,REF,TIERS,VOLUME,SHARES,ALLOC,DEVELOPER=(
    au.CH,au.TRACKER,au.CONFIG,au.ACTIVE,au.REF,au.TIERS,au.VOLUME,au.SHARES,au.ALLOC,au.DEVELOPER)
MAIN=0x3c11de0
SLOTS={**au.SLOTS,0x64e5b00:0x3c0c8b0,0x64e4ec8:0x3c07600}
REAL=(au.REAL-{0x3c15ba0})|{0x3c16680,0x3d4e450,0x3c07600,0x4556d70}
ARG,RESULT,PAIRS,HALT,FIXED,MAP,ROW=[STATE+i for i in (0x800,0x900,0xa00,0xc00,0xd00,0xe00,0xf00)]
BUILDER=au.BUILDER


@dataclass(frozen=True)
class Fixture(au.Fixture):
    amount:int=10000000
    factor:float=1.
    developer:float=1.
    share:float=0.375
    tree:int=0
    tracked:int=0

    def line(self):
        return " ".join(str(x.to_bits(v) if isinstance(v,float) else v) for v in vars(self).values())


class Replay(au.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)

    def step(self,row):
        if row.va==0x3c16680:
            arg=self.regs[x.RDX]
            self.kind=self.memory.read(arg+25,1)
            require(self.regs[x.RSI]==TRACKER,"tracker")
        return x.Machine.step(self,row)

    def probe(self,f):
        self.f=f
        self.logs=[]
        m=self.memory
        m.reset(0x5000)
        m.put_bytes(STATE,bytes(0x4000))
        self.user=bytes([f.user])*20
        def pack(addr,fmt,*args):
            m.put_bytes(addr,struct.pack("<"+fmt,*args))
        put(m,CH+0x10,8,PAIRS,8)
        put(m,PAIRS+f.asset*32,1,0)
        pack(CH+0x1c8,"d",f.multiplier)
        if f.tree:
            put(m,CH+0x2f8,LIMIT,HALT,0,1)
            m.write(HALT+0x62,2,1)
            put(m,HALT+8,int(f.tracked!=0))
            m.write(HALT+0x60,1,int(f.tracked==2))
        else:
            put(m,CH+0x2f8,1,HALT,0,1)
            put(m,HALT,int(f.tracked!=0),int(f.tracked==2))
        if f.scale in (1,4):
            put(m,CH+0x210,FIXED,0,1)
            m.write(FIXED+0x62,2,1)
            put(m,FIXED+8,1)
        if f.scale in (2,3,4,5):
            put(m,CH+0x58,1,MAP,1)
            put(m,MAP,0,1,41)
            put(m,CH+0xe8,1,ROW,int(f.scale!=3))
            put(m,ROW+0x98,42 if f.scale==5 else 41)
            pack(ROW+0x70,"d",f.share)
        put(m,TRACKER+0x38,TIERS,3)
        pack(TIERS,"dddddd",0.5,0.125,1.,0.25,2.,0.375)
        pack(TRACKER+0x78,"dd",f.cross,f.add)
        pack(TRACKER+0x88,"dd",f.discount,0.2)
        put(m,ACTIVE,int(f.custom!=0))
        pack(ACTIVE+0x18,"dd",f.cross if f.custom else 0.,f.add if f.custom else 0.)
        pack(ACTIVE+0x28,"d",f.level if f.custom else 0.)
        pack(ACTIVE+0x60,"dd",f.old_cross,f.old_add)
        pack(ACTIVE+0x70,"Qd",int(f.custom==2),f.factor if f.custom else 1.)
        put(m,ACTIVE+0xa0,2,VOLUME,0,1+int(f.volume==MAX))
        put(m,VOLUME+8,f.volume)
        put(m,VOLUME+0x40,1)
        pack(ACTIVE+0xc4,"B20s",f.ref,bytes([7])*20)
        for other in (REF,DEVELOPER):
            put(m,other,1)
            pack(other+0x28,"d",1. if other==REF else f.developer)
        put(m,BUILDER,f.shares,SHARES,f.shares,f.builder)
        m.put_bytes(BUILDER+32,bytes([8])*20)
        m.put_bytes(SHARES,bytes(i%256 for i in range(32*f.shares)))
        pack(ARG,"QQQQ20sBBB",BUILDER if f.builder>=0 else 0,f.asset,f.amount,TRACKER,self.user,f.mode,f.taker,f.side)
        self.run(MAIN,{x.RDI:RESULT,x.RSI:CH,x.RDX:ARG})
        row=[self.kind,*(m.read(RESULT+i,8) for i in range(0x60,0x88,8))]
        tag=m.read(RESULT,8)
        require(tag in (0,1),"referrer option")
        if tag:
            require(m.bytes_at(RESULT+16,20)==bytes([7])*20,"referrer")
        row.append(m.read(RESULT+8,8) if tag else "-")
        builder=m.read(RESULT+0x28,8)!=LIMIT
        if builder:
            require(m.bytes_at(RESULT+0x48,20)==bytes([8])*20 and m.read(RESULT+0x38,8)==f.shares,"builder")
            if f.shares:
                require(m.bytes_at(m.read(RESULT+0x30,8),32*f.shares)==m.bytes_at(SHARES,32*f.shares),"builder copy")
        row.append(m.read(RESULT+0x40,8) if builder else "-")
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(side=1)
    yield Fixture(taker=0)
    yield Fixture(side=1,taker=0)
    yield Fixture(side=1,custom=2,ref=1,builder=10,shares=3)
    yield Fixture(side=0,custom=2,ref=1,builder=10,shares=3)
    yield Fixture(side=1,custom=2,ref=1)
    yield Fixture(side=1,custom=2,ref=1,scale=2)
    yield Fixture(side=0,custom=2,ref=1,scale=2)
    yield Fixture(side=1,custom=1,scale=1)
    yield Fixture(side=0,custom=1,scale=2)
    yield Fixture(side=1,custom=1,scale=3)
    yield Fixture(side=1,custom=2,tracked=1,tree=1)
    yield Fixture(side=0,custom=2,tracked=2)
    yield Fixture(side=1,custom=1,ref=1,builder=0,mode=1)
    yield Fixture(side=1,cross=-0.001,scale=2)
    yield Fixture(side=0,cross=-0.001)
    yield Fixture(side=1,cross=1.,amount=LIMIT-2,builder=MAX)
    yield Fixture(side=1,scale=4,share=2.)
    yield Fixture(side=0,scale=2,share=2.)
    yield Fixture(side=1,custom=2,scale=2,tracked=1)
    yield Fixture(side=0,scale=5)
    yield Fixture(user=254,side=1,builder=1)
    yield Fixture(side=1,cross=1.,old_cross=3.,custom=2,mode=1,amount=LIMIT-2,builder=MAX)
    yield Fixture(side=1,tracked=1,tree=1)
    yield Fixture(side=1,custom=1,ref=1,builder=0,mode=0)
    yield Fixture(side=1,custom=2,ref=1,scale=2,volume=MAX)
    yield Fixture(side=1,custom=1,scale=2,ref=1,share=1.25,amount=10**9)
    for role in range(2):
        for side in range(2):
            for settings in range(3):
                for value in [0,1,((0x9502f8+1)<<8)-1,(0x9502f8+1)<<8,((0x2e90edc+1)<<11)-1,(0x2e90edc+1)<<11,MAX]:
                    for scale in (-1,2):
                        yield Fixture(taker=role,side=side,custom=settings,ref=1,volume=value,scale=scale)
    rng=random.Random(0x3c11de0)
    pick=rng.choice
    rates=[-0.001,-0.,0.000001,0.0002,0.001,0.0025,0.125,0.5,1.]
    for i in range(3100):
        yield Fixture(asset=rng.randrange(8),user=pick([6,6,6,6,6,6,6,254,255]),taker=rng.randrange(2),
            side=rng.randrange(2),cross=pick(rates),add=pick(rates),old_cross=pick(rates),old_add=pick(rates),
            custom=pick([0,1,2,2]),ref=rng.randrange(2),volume=pick([0,1,10**8,10**10,MAX]),
            discount=pick([0.,0.02,0.125,0.375,1.]),level=pick([0.,0.49,0.5,1.,2.]),
            scale=pick([-1,1,2,3,4,5]),multiplier=pick([0.,0.1,0.3,1.,1.25,2.,5.]),
            builder=pick([-1,0,1,7,1000,MAX]),shares=rng.randrange(6),mode=pick([0,0,1,2,3,255]),
            amount=pick([0,1,99999,10**9,10**12,LIMIT-1,rng.randrange(LIMIT)]),
            factor=pick([0.,0.25,0.75,1.]),developer=pick([0.,0.5,1.,2.]),
            share=pick([0.,0.1,0.5,1.,1.5,3.]),tree=rng.randrange(2),tracked=pick([0,0,0,1,2]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    replay=Replay(image)
    expected=[]
    for i,f in enumerate(tasks):
        try:
            expected.append(replay.probe(f))
        except Exception:
            print(i,f,[hex(k) for k in list(replay.cache)[-6:]])
            raise
    raw="".join(row+"\n" for row in expected).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted((replay.real & replay.cache.keys())|{MAIN}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    counts=Counter(row.split()[0] for row in expected)
    print(hex(MAIN),len(tasks),"quotes",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),classes=counts,outputs=digest(raw)),{"spot":expected}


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




MATCH=HERE.parent/"RE-010-node115-exchange-spot-match-size"/"verify.py"
spec=importlib.util.spec_from_file_location("maker",MATCH)
bz=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=bz
spec.loader.exec_module(bz)
require(bz.TARGET==TARGET and bz.STATE==STATE,"sizing fixture")


class Combined(bz.Replay):
    def __init__(self,image):
        super().__init__(image)
        self.real=bz.REAL|REAL|{MAIN}
        self.memory.statics.update(SLOTS)
        self.calls={0x4716f00:self.lookup}

    def lookup(self,c):
        require(c.regs[x.RDI]==self.tracker+0xb0,"lookup tracker")
        c.regs[x.RAX]=0

    def step(self,row):
        m=self.memory
        if row.va==self.start:
            self.tracker=STATE+(0x1348 if self.entry==0x590da50 else 0x7d8)
            m.put_bytes(self.tracker+0x78,struct.pack("<dd",0.00045,0.0001))
            put(m,STATE+0x378,1,HALT,0,1)
            put(m,HALT,self.f.asset%2,0)
            put(m,bz.SLAB+0x78+24,3)
            m.put_bytes(bz.SLAB+0x78+32,bytes([8])*20)
            taker=self.regs[x.RSP]-0x1600+(0x6b0 if self.entry==bz.MAIN else 0x520)
            put(m,taker+8,8,0,7)
            m.put_bytes(taker+32,bytes([8])*20)
        if row.va==MAIN:
            self.at=self.regs[x.RDI]
        if row.va in (0x23f1a11,0x23f1af7,0x5906d35,0x5906e1a,0x590ea95,0x590eb7a):
            self.quotes.extend(m.read(self.at+i,8) for i in (0x60,0x68,0x78,0x80))
            self.quotes.append(m.read(self.at+0x40,8) if m.read(self.at+0x28,8)!=LIMIT else "-")
        return super().step(row)


def combined(image):
    tasks=[]
    for side in range(2):
        for asset in range(2):
            for maker in range(2):
                for taker in range(2):
                    for lots in (0,2,6,10):
                        for mode in (0,1,3):
                            for cap in (0,1,5,6,12):
                                total=3+cap*(50000 if side==0 else 1000)
                                tasks.append(bz.Fixture(asset=asset,side=side,total=total,hold=3,remaining=lots,
                                              mode=mode,maker_builder=maker,taker_builder=taker))
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"combined.inputs").write_bytes(inputs)
    expected=None
    paths={}
    for entry in bz.VARIANTS:
        cpu=Combined(image)
        replies=[]
        for i,f in enumerate(tasks):
            try:
                replies.append(cpu.probe(f,entry))
            except Exception:
                print(i,f,[hex(a) for a in list(cpu.cache)[-9:]])
                raise
        raw="".join(row+"\n" for row in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(raw)
        if expected is None:
            expected=replies
        require(replies==expected,"path difference")
        counts=Counter(hex(int(v.split()[1])) for v in replies)
        print(hex(entry),len(tasks),dict(counts),flush=True)
        paths[hex(entry)]=dict(statuses=dict(counts),sha256=digest(raw),steps=cpu.steps,fixtures=len(tasks))
    return dict(inputs=digest(inputs),paths=paths),expected


def bindings(image):
    rel=image.relative()
    require(all(rel.get(k)==v for k,v in SLOTS.items()),"slots")
    edges=[]
    sites=[(MAIN,0x3c11e2d,0x3d4e450),(MAIN,0x3c11fcb,0x3c16680),
           (0x3d4e450,0x3d4e500,0x4556d70),(0x3d4e450,0x3d4e526,0x64e4ec8),
           (0x3c16680,0x3c1674c,0x4716f00),(0x3c16680,0x3c168af,0x64e6da8),
           (0x3c16680,0x3c169af,0x64e6da8),(0x3c16680,0x3c16ebc,0x64e6da8),
           (0x3c16680,0x3c16d3f,0x64e9638),(0x3c16680,0x3c1708a,0x64e9640),
           (0x3c0c8b0,0x3c0d1e3,MAIN),(0x3c0c8b0,0x3c0d091,0x3d4e450)]
    for entry,first,second,fill in [(0x23f0a80,0x23f1a0c,0x23f1af2,0x23f2089),
        (0x5905cf0,0x5906d30,0x5906e15,0x5907396),(0x590da50,0x590ea90,0x590eb75,0x590f0f6)]:
        sites.extend([(entry,first,MAIN),(entry,second,MAIN),(entry,fill,0x64e5b00)])
    for address,value in [(0x4593d0,5.),(0x4592b0,1.),(0x459510,100000.)]:
        require(struct.unpack("<d",blob(image,address,8))[0]==value,"constant")
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"spot edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges,slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[(0x3d4e50a,13,0x75,0x74),(0x3d4e4d5,12,0x74,0x75),
        (0x3c11e67,7,0x84,0x85),(0x3c11ee8,7,0x84,0x85),(0x3c11f02,7,0x75,0x74),
        (0x3c11f65,7,0x70,0x68),(0x3c167e3,1,0x45,0x44),
        (0x3c1680c,7,0x59,0x58),(0x3c16826,7,0x59,0x58),
        (0x3c1685f,12,0x5e,0x59),(0x3c168d7,7,0x59,0x58),
        (0x3c16904,0,0x45,0x44),(0x3c16928,10,0x59,0x58),
        (0x3c1693d,10,0x59,0x58),(0x3c1696a,376,0x5e,0x59),
        (0x3c169d1,10,0x59,0x58),(0x3c169ef,7,0x58,0x5c),
        (0x3c16a79,4,0x74,0x75),(0x3c16a8c,4,0x5c,0x58),
        (0x3c16b87,4,0x5e,0x59),(0x3c16c32,4,1,9),
        (0x3c16e65,12,0x5e,0x59),(0x3c16efb,5,0x74,0x75),
        (0x3c16f17,7,0x59,0x58),(0x3c16f2c,7,0x59,0x58),
        (0x3c16fc7,4,0x7e,0x7f),(0x3c17022,6,0x85,0x84),
        (0x3c17124,7,0x5e,0x59),(0x3c17199,7,0x29,0x01)]
    for address,i,old,new in edits:
        require(blob(image,address,1)[0]==old,f"mutation source {address:#x}: {blob(image,address,1).hex()}")
        changed=Replay(image,{address:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {address:#x} {i} {changed}")
        records.append(dict(at=hex(address),index=i,original=old,replacement=new,before=outputs[i],after=changed))
    return records


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    args=parser.parse_args()
    image=p.load()
    checked=bindings(image)
    result,expected=target(image)
    result.update(checked)
    result["combined"],expected["combined"]=combined(image)
    result["rust"]=compare(expected)
    result["mutations"]=controls(image,expected)
    print(TARGET,len(expected["spot"]),"spot fee quotes,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
