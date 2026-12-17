"""RE-010. Perpetual maker and taker fee rates on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-match-size"/"verify.py"
spec=importlib.util.spec_from_file_location("match_size",SOURCE)
sz=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=sz
spec.loader.exec_module(sz)
p,x,ROOT,WORK,OUT=sz.p,sz.x,sz.ROOT,sz.WORK,sz.WORK/"perp-match-fees"
require,digest,blob,put=sz.require,sz.digest,sz.blob,sz.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==sz.TARGET,"node #115")
STATE,ARG,USER=sz.STATE,sz.ARG,sz.USER
LIMIT,MAX,HI=sz.LIMIT,sz.MAX,sz.HI
MAIN=0x4487fa0
REAL={0x3c15ba0,0x3c17390,0x3c15810,0x3c154d0,0x4561f70}
SLOTS={0x64e6da8:0x3c17390,0x64e9640:0x3c15810,0x64e4ea8:0x4524e40,
       0x64e9638:0x3c154d0,0x64df480:0x6355830,0x64df4a0:0x635de30}
CH,TRACKER,CONFIG,ACTIVE,REF,BUILDER,TIERS,VOLUME,SHARES,ALLOC,DEVELOPER=[
    STATE+i for i in (0x1800,0x2200,0x2800,0x2a00,0x2c00,0x2e00,0x3000,0x3200,0x3400,0x3600,0x3800)]


@dataclass(frozen=True)
class Fixture:
    asset:int=0
    user:int=6
    taker:int=1
    side:int=0
    cross:float=0.00045
    add:float=0.0001
    old_cross:float=0.0005
    old_add:float=0.0003
    custom:int=0
    ref:int=0
    volume:int=0
    discount:float=0.125
    level:float=0.5
    scale:int=-1
    multiplier:float=1.5
    builder:int=-1
    shares:int=0
    mode:int=0

    def line(self):
        key=self.asset%10000+(0 if self.scale==-1 else 10000)
        return " ".join(str(key if k=="asset" else x.to_bits(v) if isinstance(v,float) else v) for k,v in vars(self).items())


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.memory.statics.update({0x64df508:0x64df508})
        self.calls={0x4716f00:self.lookup}
        self.slots={0x6355830:self.alloc,0x635de30:self.free,0x64df508:self.copy,0x4524e40:self.log}

    def lookup(self,c):
        require(c.regs[x.RDI]==TRACKER+0xb0,"table")
        user=c.memory.bytes_at(c.regs[x.RSI],20)
        require(user in (self.user,bytes([7])*20,bytes([8])*20),"address")
        c.regs[x.RAX]=ACTIVE if user==self.user else REF if user[0]==7 else DEVELOPER

    def log(self,c):
        self.logs.append(c.regs[x.RSI])

    def alloc(self,c):
        require(c.regs[x.RDI]==self.f.shares*32,"size")
        c.regs[x.RAX]=ALLOC

    def free(self,c):
        require(c.regs[x.RDI]==ALLOC and c.regs[x.RSI]==32*self.f.shares,"free")
        self.freed+=1

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require((dst,src,n)==(ALLOC,SHARES,32*self.f.shares),"shares")
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def step(self,row):
        if row.va==0x3c15ba0:
            self.result=self.regs[x.RDI]
        if row.va==0x4488085:
            self.debit=self.memory.read(self.result+0x60,8)
        return super().step(row)

    def probe(self,f):
        self.f=f=replace(f,asset=f.asset%10000+(0 if f.scale==-1 else 10000))
        self.freed=0
        self.logs=[]
        m=self.memory
        m.reset(0x5000)
        m.put_bytes(STATE,bytes(0x4000))
        self.user=bytes([f.user])*20
        def pack(addr,fmt,*args):
            m.put_bytes(addr,struct.pack("<"+fmt,*args))
        put(m,CH+0x378,LIMIT if f.scale==-1 else 0)
        put(m,CH+0x408,0 if f.scale==-2 else LIMIT+1)
        if f.scale>=0:
            put(m,CH+0x3c0,1,CONFIG,1)
            pack(CONFIG,"dB",f.multiplier,f.scale)
            put(m,CONFIG+0x28,f.asset)
        put(m,TRACKER+0x38,TIERS,3)
        pack(TIERS,"dddddd",0.5,0.125,1.,0.25,2.,0.375)
        pack(TRACKER+0x68,"dd",f.cross,f.add)
        pack(TRACKER+0x88,"dd",f.discount,0.2)
        pack(ACTIVE,"Qdd",int(f.custom!=0),f.cross if f.custom else 0.,f.add if f.custom else 0.)
        pack(ACTIVE+0x28,"d",f.level)
        pack(ACTIVE+0x50,"dd",f.old_cross,f.old_add)
        pack(ACTIVE+0x70,"Qd",int(f.custom==2),1.)
        put(m,ACTIVE+0xa0,2,VOLUME,0,1+int(f.volume==MAX))
        put(m,VOLUME+8,f.volume)
        put(m,VOLUME+0x40,1)
        pack(ACTIVE+0xc4,"B20s",f.ref,bytes([7])*20)
        for other in (REF,DEVELOPER):
            put(m,other,1)
            pack(other+0x28,"d",1.)
        put(m,BUILDER,f.shares,SHARES,f.shares,f.builder)
        m.put_bytes(BUILDER+32,bytes([8])*20)
        pack(ARG,"QQQ20sBBB",BUILDER if f.builder>=0 else 0,f.asset,TRACKER,self.user,f.mode,f.taker,f.side)
        self.run(MAIN,{x.RDI:CH,x.RSI:ARG})
        require(self.freed==int(f.builder>=0 and f.shares>0),"share release")
        return f"{self.debit} {self.xmm[0]&MAX}"


def cases():
    yield Fixture()
    yield Fixture(taker=0)
    yield Fixture(ref=1,custom=1)
    yield Fixture(custom=2)
    yield Fixture(custom=2,taker=0,ref=1)
    yield Fixture(builder=7)
    yield Fixture(builder=1,mode=1,shares=3)
    yield Fixture(builder=3,scale=0,ref=1,custom=2)
    yield Fixture(scale=-2)
    yield Fixture(scale=-3)
    yield Fixture(scale=1)
    yield Fixture(scale=2,multiplier=0.5)
    yield Fixture(scale=3)
    yield Fixture(custom=2,cross=-0.0005,old_cross=0.0005,scale=1)
    yield Fixture(user=255,builder=5)
    yield Fixture(user=254)
    yield Fixture(custom=2,ref=1,volume=(0x9502f8+1)<<8)
    yield Fixture(builder=11,cross=1e30,old_cross=0.,custom=2)
    yield Fixture(custom=2,cross=1e30,old_cross=1e31,builder=5)
    yield Fixture(builder=MAX,custom=2,cross=1e30,old_cross=1e31)
    yield Fixture(cross=0.,custom=2,builder=4)
    for scale in (-3,-2,-1,0,1,2,3):
        for custom in (0,1,2):
            for taker in (0,1):
                for fee in (-1,0,1,2,7,10,100):
                    for ref in (0,1):
                        yield Fixture(taker=taker,custom=custom,builder=fee,ref=ref,scale=scale,
                                      side=1-taker,shares=1 if fee>0 else 0,mode=custom%2)
    rng=random.Random(0x4487fa0)
    pick=rng.choice
    for _ in range(1700):
        limit=(0x9502f8+1)<<8
        rate=lambda:pick([0.,-0.0001,0.0002,0.0005,-0.125,1e-10,0.25,1e12,rng.uniform(-.0003,.001)])
        yield Fixture(asset=pick([0,1,10000,10001]),user=pick([6,6,6,6,254,255]),taker=pick([0,1]),
                      side=pick([0,1]),cross=rate(),add=rate(),old_cross=rate(),old_add=rate(),
                      custom=pick([0,1,2]),ref=pick([0,1]),volume=pick([0,limit-1,limit,limit+1,MAX]),
                      discount=pick([0.,0.05,0.1,0.2,1.]),level=pick([0.,0.5,0.75,1.,2.5]),
                      scale=pick([-3,-2,-1,0,1,2,3]),multiplier=pick([0.,0.1,0.5,1.,2.,5.]),
                      builder=pick([-1,0,1,10,100,MAX]),shares=pick([0,1,3,5]),mode=pick([0,1]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    logs=Counter()
    for i,f in enumerate(tasks):
        try:
            replies.append(cpu.probe(f))
            logs.update(hex(pc) for pc in cpu.logs)
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-9:]])
            raise
    raw="".join(row+"\n" for row in replies).encode()
    (OUT/"perp.target").write_bytes(raw)
    counts=Counter("zero" if v.split()[0]=="0" else "positive" for v in replies)
    print(hex(MAIN),len(tasks),dict(counts),dict(logs),flush=True)
    seen=set(cpu.cache)
    require(REAL<=seen,f"unreached helpers {list(map(hex,REAL-seen))}")
    functions={}
    for addr in sorted(REAL|{MAIN}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    stats=dict(statuses=dict(counts),logs=dict(logs),sha256=digest(raw),steps=cpu.steps,fixtures=len(tasks))
    return dict(sha256=TARGET,inputs=digest(inputs),paths={hex(MAIN):stats},functions=functions),{"perp":replies}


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





class Combined(sz.Replay):
    def __init__(self,image):
        super().__init__(image)
        self.real=sz.REAL|REAL
        self.memory.statics.update(SLOTS)
        del self.calls[0x3c15ba0]
        self.calls[0x4716f00]=self.lookup

    def lookup(self,c):
        require(c.regs[x.RDI]==STATE+self.shift+0x7d8+0xb0,"fee tracker")
        c.regs[x.RAX]=0

    def step(self,row):
        if row.va in sz.PATHS:
            at=STATE+self.shift+0x7d8
            self.memory.put_bytes(at+0x68,struct.pack("<dd",self.f.taker_fee/1e9,self.f.maker_fee/1e9))
            put(self.memory,sz.MAKER+0x78+24,3)
            put(self.memory,sz.TAKER+0x10+24,7)
        if row.va==0x3c15ba0:
            self.output=self.regs[x.RDI]
        if row.va==0x4488085:
            self.fees.append((self.memory.read(self.output+0x60,8),))
        return super().step(row)


def combined(image):
    tasks=[]
    for i,f in enumerate(sz.cases()):
        if i>=30 and i%4:
            continue
        key=f.asset%10000+(10000 if f.scale else 0)
        tasks.append(replace(f,asset=key))
    for scale in (0,1,2):
        for builder in range(4):
            for side in (0,1):
                for delta in (-1,0,1,1000):
                    sign=1-2*side
                    tasks.append(sz.Fixture(asset=10000 if scale else 0,position=sign*300,other=-sign*300,
                               side=side,scale=scale,builder=builder,remaining=1000,lots=1000,cap=-1,
                               cash=2000000-sign*15000000+delta,balance=2000000+sign*15000000+delta,
                               maker_fee=5000000,taker_fee=6000000))
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"combined.inputs").write_bytes(inputs)
    expected=None
    paths={}
    for entry in sz.PATHS:
        cpu=Combined(image)
        replies=[]
        for i,f in enumerate(tasks):
            try:
                replies.append(cpu.probe(entry,f).rsplit(" ",1)[0])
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
    require(all(image.relative()[s]==v for s,v in SLOTS.items()),"quote slots")
    result=sz.bindings(image)
    for site,value in ((0x458d50,1e9),(0x459510,1e5),(0x4593d0,5.),(0x4592b0,1.)):
        require(struct.unpack("<d",blob(image,site,8))[0]==value,"scale constant")
    for parent,pc,dest in [
        (MAIN,0x44880b0,0x64df4a0),
        (0x3c15ba0,0x3c15c68,0x4716f00),(0x3c15ba0,0x3c15db3,0x64e6da8),
        (0x3c15ba0,0x3c16013,0x64df480),(0x3c15ba0,0x3c16045,0x64df508),
        (0x3c15ba0,0x3c160c5,0x64e9638),(0x3c15ba0,0x3c16224,0x64e6da8),
        (0x3c15ba0,0x3c16362,0x64e9640),(0x3c154d0,0x3c15671,0x4561f70),
        (0x3c17390,0x3c173a8,0x4716f00),
    ]:
        n=6 if dest in SLOTS or dest==0x64df508 else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,"quote edge")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(SLOTS.get(dest,dest))])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    for pc,i,old,new in [
        (0x4487fd6,0,0x71,0x70),(0x4487ff2,9,0x75,0x74),
        (0x4488020,10,0x75,0x74),(0x4488038,9,0x94,0x95),
        (0x4488055,0,0xca,0),(0x4488091,0,0xc0,0xc8),(0x44880d9,0,0x5e,0x59),
        (0x4488171,12,3,2),(0x3c15ced,0,0,1),(0x3c15d13,0,0x5f,0x5d),
        (0x3c15df3,10,0x58,0x5c),(0x3c15e9c,3,0x5c,0x58),
        (0x3c15f17,3,1,0x29),(0x3c15f50,5,0x5e,0x59),(0x3c15f58,5,0x59,0x5e),
        (0x3c15fb5,5,1,0x31),(0x3c16186,3,0x50,0x58),(0x3c15c98,4,0x58,0x50),
        (0x3c17567,16,0xf8,0xf9),
    ]:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {pc:#x} {i} {changed}")
        records.append(dict(at=hex(pc),index=i,original=old,replacement=new,
                            before=outputs[i],after=changed))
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
    print(TARGET,len(expected["perp"]),"charges and rates,",len(expected["combined"])*len(sz.PATHS),"pair decisions,",
          len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
