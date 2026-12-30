"""RE-010. Perpetual fill fee settlement on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-match-fees"/"verify.py"
spec=importlib.util.spec_from_file_location("charges",SOURCE)
au=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=au
spec.loader.exec_module(au)
p,x,ROOT,WORK,OUT=au.p,au.x,au.ROOT,au.WORK,au.WORK/"perp-fill-fees"
require,digest,blob,put=au.require,au.digest,au.blob,au.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==au.TARGET,"node #115")
STATE,MAX,LIMIT=au.STATE,au.MAX,au.LIMIT
CH,TRACKER,CONFIG,ACTIVE,REF,TIERS,VOLUME,SHARES,ALLOC,DEVELOPER=(
    au.CH,au.TRACKER,au.CONFIG,au.ACTIVE,au.REF,au.TIERS,au.VOLUME,au.SHARES,au.ALLOC,au.DEVELOPER)
MAIN=0x44859a0
REAL={MAIN,0x421a520}|au.REAL
SLOTS={0x64e5ae8:0x421a520,0x64e7918:0x4479590,0x64f01d8:0}
PAIR=STATE+0x800
ACCOUNT=STATE+0x1000
SPECIAL=[bytes.fromhex(s) for s in (
    "010461c14e146ac35fe42271bdc1134ee31c703a","31ca8395cf837de08b24da3f660e77761dfb974b",
    "768484f7e2ebb675c57838366c02ae99ba2a9b08","c64cc00b46101bd40aa1c3121195e85c0b0918d8",
    "07bed5c08306e026797e5ea93c293abc5673c2ad","93e2551d821dda1080a372f0b04b86468320333d",
    "a15099a30bbf2e68942d6f4c43d70d04faeab0a0","dfc24b077bc1425ad1dea75bcb6f8158e10df303")]


@dataclass(frozen=True)
class Fixture(au.Fixture):
    notional:int=10000000
    factor:float=1.
    developer:float=1.
    special:int=-1
    other:int=-1
    second:int=-1
    aggregate:int=40000
    zero:int=15


class Replay(au.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.slots[0x4479590]=self.distribute
        self.calls.update({0x4717440:self.found,0x3ee6740:self.found,0x4717ed0:self.account,
                           0x3708fc0:lambda c:None,0x42020f0:self.charge,0x4472010:self.position})

    def lookup(self,c):
        require(c.regs[x.RDI]==TRACKER+0xb0,"tracker")
        user=c.memory.bytes_at(c.regs[x.RSI],20)
        c.regs[x.RAX]={self.user:ACTIVE,bytes([7])*20:REF,bytes([8])*20:DEVELOPER,bytes([9])*20:0}[user]

    def found(self,c):
        c.regs[x.RAX]=1

    def account(self,c):
        c.regs[x.RAX]=ACCOUNT

    def charge(self,c):
        ptr=c.memory.read(c.regs[x.RSP]+8,8)
        self.charge_at_call=c.memory.read(ptr,8)

    def position(self,c):
        index=len(self.charges)
        charge=c.memory.read(c.regs[x.RSP]+8,8)
        require(c.memory.bytes_at(c.regs[x.R9],20)==self.users[index],"position user")
        require(c.regs[x.R8]==(1 if index==0 else MAX),"position lots")
        require(charge==self.charge_at_call,"account charge")
        self.charges.append(charge)
        self.charge_at_call=0
        put(c.memory,c.regs[x.RDI],0x1a2)

    def distribute(self,c):
        self.amounts=[c.regs[x.RSI],c.regs[x.RDX]]

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def step(self,row):
        if row.va==0x44866df:
            raise OutOfRange
        return x.Machine.step(self,row)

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
        pack(ACTIVE+0x78,"d",f.factor)
        pack(DEVELOPER+0x28,"d",f.developer)
        put(m,CH+0x4a8,f.aggregate&MAX)
        put(m,CH+0x4e8,f.zero)
        put(m,ACCOUNT+0x20,1)
        self.users=[self.user if f.special<0 else SPECIAL[f.special],
                    bytes([9])*20 if f.other<0 else SPECIAL[f.other]]
        for i,b in enumerate((f.builder,f.second)):
            at=PAIR+0x120*i
            put(m,at,1)
            put(m,at+0x30,2)
            m.put_bytes(at+0xf8,self.users[i])
            put(m,at+0xb8,LIMIT)
            if b>=0:
                put(m,at+0xb8,f.shares,SHARES,f.shares,b)
                m.put_bytes(at+0xd8,bytes([8])*20)
        put(m,PAIR+0x240,f.notional,f.asset,1,f.notional)
        m.write(PAIR+0x274,1,1-f.taker)
        self.amounts=[]
        self.charges=[]
        self.charge_at_call=0
        try:
            self.run(MAIN,{x.RDI:CH,x.RSI:f.mode,x.RDX:PAIR,x.RCX:TRACKER})
        except OutOfRange:
            return "overflow"
        require(len(self.charges)==2 and len(self.amounts)==2,"pair")
        row=[m.read(CH+0x4a8,8),m.read(CH+0x4e8,8),*self.amounts,*self.charges]
        for i in range(2):
            at=PAIR+0x30+0x120*i
            tag=m.read(at,8)
            if tag==2:
                row.append("-")
                continue
            require(tag in (0,1),"referral option")
            row.extend(m.read(at+off,8) for off in range(0x60,0x88,8))
            if tag:
                require(m.bytes_at(at+16,20)==bytes([7])*20,"referrer")
            row.append(m.read(at+8,8) if tag else "-")
            builder=m.read(at+0x28,8)!=LIMIT
            if builder:
                require(m.bytes_at(at+0x48,20)==bytes([8])*20 and m.read(at+0x38,8)==f.shares,"builder")
            row.append(m.read(at+0x40,8) if builder else "-")
        return " ".join(map(str,row))


class OutOfRange(Exception):
    pass


def cases():
    yield Fixture()
    yield Fixture(custom=2,builder=10,ref=1,shares=1)
    yield Fixture(custom=2,ref=1)
    yield Fixture(custom=1,ref=1,builder=0,level=1.)
    yield Fixture(custom=1,builder=0,taker=0)
    yield Fixture(cross=0.,add=0.)
    yield Fixture(cross=0.,add=0.,special=0)
    yield Fixture(cross=-0.01,add=0.01)
    yield Fixture(cross=-0.01,add=0.01,scale=1,multiplier=2.)
    yield Fixture(cross=0.01,add=-0.01,scale=1,multiplier=2.,taker=0)
    yield Fixture(builder=2,ref=1,custom=2,scale=-2,second=10,shares=3)
    yield Fixture(builder=5,cross=0.01,scale=1,custom=2,ref=1,factor=0.5)
    yield Fixture(builder=3,custom=1,ref=1,mode=1)
    yield Fixture(builder=MAX,cross=1.,notional=LIMIT-2)
    yield Fixture(builder=3,custom=2,ref=1,aggregate=-LIMIT+1)
    yield Fixture(cross=0.,add=0.,zero=MAX-1)
    for k in range(8):
        yield Fixture(special=k,second=0)
        yield Fixture(other=k,builder=5)
    rng=random.Random(0x44859a0)
    pick=rng.choice
    for i in range(2300):
        fee=lambda:pick([0.,-0.0001,0.0002,0.0005,-0.125,1e-10,0.25,0.5,rng.uniform(-.0003,.001)])
        cut=pick([(0x9502f8+1)<<8,(0x2e90edc+1)<<11])
        yield Fixture(asset=pick([0,1]),taker=pick([0,1]),cross=fee(),add=fee(),old_cross=fee(),old_add=fee(),
                      custom=pick([0,1,2]),ref=pick([0,1]),volume=pick([0,cut-1,cut,cut+1,MAX]),
                      discount=pick([0.,0.05,0.1,0.2,1.]),level=pick([0.,0.5,0.75,1.,2.5]),
                      scale=pick([-3,-2,-1,0,1,2,3]),multiplier=pick([0.,0.1,0.5,1.,2.,5.]),
                      builder=pick([-1,0,1,10,100]),second=pick([-1,0,7]),shares=pick([0,1,3,5]),
                      mode=pick([0,1]),factor=pick([0.,0.1,0.75,1.]),developer=pick([0.,0.5,1.,2.]),
                      notional=pick([1,80,4000,1000001,10**9,10**15, LIMIT-2,rng.randint(1,10**11)]),
                      aggregate=pick([0,-LIMIT,-LIMIT+1,1000000000]),zero=pick([0,100,MAX-1]))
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
    print(hex(MAIN),len(tasks),"pairs,",expected.count("overflow"),"signed range stops",flush=True)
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





def bindings(image):
    result=au.bindings(image)
    relative=image.relative()
    require(relative[0x64e5ab0]==MAIN,"settlement slot")
    for slot,fn in SLOTS.items():
        if slot!=0x64f01d8:
            require(relative[slot]==fn,"indirect call target")
    for parent,pc,dest in [
        (0x23ebea0,0x23ed1bb,0x64e5ab0),(MAIN,0x4485b4d,0x64e5ae8),(MAIN,0x4485bf0,0x64e5ae8),
        (MAIN,0x4485d69,0x3c15ba0),(MAIN,0x4486085,0x42020f0),(MAIN,0x448637d,0x4472010),
        (MAIN,0x4486584,0x64e7918),(0x3c15ba0,0x3c160c5,0x64e9638),(0x3c15ba0,0x3c16362,0x64e9640),
    ]:
        n=6 if dest in relative else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"fee edge {pc:#x}")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(relative.get(dest,dest))])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x4485b72,0,0x94,0x95),(0x4485b9c,10,0x45,0x44),
        (0x4485c01,0,0x84,0x85),(0x4485b5e,0,0x85,0x84),
        (0x4485cd9,8,0x84,0x85),(0x4485dd2,7,0x29,0x01),
        (0x4486241,1,0x29,0x01),(0x448626e,2,0x29,0x01),(0x44862a3,1,0x29,0x01),
        (0x44862b6,8,0x01,0x29),(0x44862d5,0,0x01,0x29),
        (0x4486529,6,0x75,0x74),(0x448653a,7,0x75,0x74),(0x4486564,15,0x01,0x09),
        (0x3c16299,1,0x29,0x01),(0x3c162a1,1,0x01,0x29),(0x3c157ee,1,0x5c,0x58),
        (0x3c157f6,11,0x59,0x58),(0x3c154d2,1,0x74,0x75),(0x3c15fb5,1,0x01,0x09),
        (0x3c1650a,1,0x67,0x6f),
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
    print(TARGET,len(expected["perp"]),"fee pairs,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body, encoding="utf-8")
    else:
        require(body==path.read_text(encoding="utf-8"),"replay drift")


if __name__=="__main__":
    main()
