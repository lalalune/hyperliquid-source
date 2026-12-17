"""RE-010. Spot balance settlement on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-fees"/"verify.py"
spec=importlib.util.spec_from_file_location("spot_quotes",SOURCE)
ca=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ca
spec.loader.exec_module(ca)
p,x,ROOT,WORK,OUT=ca.p,ca.x,ca.ROOT,ca.WORK,ca.WORK/"spot-settlement"
require,digest,blob,put=ca.require,ca.digest,ca.blob,ca.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ca.TARGET,"node #115")
STATE,MAX,LIMIT,TRACKER,CH,PAIRS,HALT,FIXED=ca.STATE,ca.MAX,ca.LIMIT,ca.TRACKER,ca.CH,ca.PAIRS,ca.HALT,ca.FIXED
MAIN=0x3c0c8b0
SLOTS={**ca.SLOTS,0x64e4ef8:0x3c479c0,0x64dfaf8:0x63efec0,0x64e4eb0:0x3d4e900}
REAL=ca.REAL|{ca.MAIN,0x3d4e560,0x3d4e900,0x63efec0,0x3c479c0,0x3c4b280,0x45584b0,0x3876d40}
PAIR,META,ROWS,BALANCES,POOL=[STATE+i for i in (0x4000,0x4400,0x4a00,0x5000,0x5400)]
USERS=[bytes([i+1])*20 for i in range(4)]


@dataclass(frozen=True)
class Fixture:
    side:int=0
    price:int=50000
    lots:int=10
    decimals:int=3
    bid:int=500001
    ask:int=10002
    held:int=500000
    locked:int=10000
    cross:float=0.00045
    add:float=0.0001
    first:int=-1
    second:int=-1
    mode:int=1
    fixed:int=0
    tracked:int=0
    base:int=-1
    quote:int=-1
    collected:int=0
    recipient:int=0
    tree:int=0
    missing:int=0
    overlap:int=0
    start:int=23
    trial:int=0
    referral:int=0

    def line(self):
        return " ".join(str(x.to_bits(v) if isinstance(v,float) else v) for v in vars(self).values())


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.memory.statics.update({0x64df508:0x64df508,0x64fd9a8:0,0x64fd958:0,0x64fd960:8,0x64fd968:0,0x64fd970:0})
        self.calls={0x4716cc0:self.lookup,0x4716f00:self.tracker,0x4717440:self.hash,
            0x3ee69c0:self.resolve,0x4717fb0:self.account,0x3ccabb0:self.token,0x3f16820:self.balance,
            0x3c003c0:self.credit,0x3cd0da0:self.pool,0x3f14f20:self.slot}
        self.slots={0x64df508:self.copy,0x4524e40:self.log}

    def lookup(self,c):
        require(c.regs[x.RDI]==CH+0x370,"spot lookup")
        i=USERS.index(c.memory.bytes_at(c.regs[x.RSI],20))
        c.regs[x.RAX]=0 if self.f.missing==i+1 else ROWS+0x80*i

    def tracker(self,c):
        require(c.regs[x.RDI]==TRACKER+0xb0,"fee tracker")
        user=c.memory.bytes_at(c.regs[x.RSI],20)
        c.regs[x.RAX]=ca.ACTIVE if user in USERS[:2] and (self.f.trial or self.f.referral) else 0

    def hash(self,c):
        self.index=USERS.index(c.memory.bytes_at(c.regs[x.RDX],20))
        c.regs[x.RAX]=self.index+1

    def resolve(self,c):
        require(c.regs[x.RDI]==CH+0x388 and c.regs[x.RSI]==self.index+1,"account")
        ptr=c.memory.read(c.regs[x.RDX],8)
        require(c.memory.bytes_at(ptr,20)==USERS[self.index],"account address")
        c.regs[x.RAX]=1

    def account(self,c):
        c.regs[x.RAX]=ROWS+0x80*self.index

    def token(self,c):
        require(c.regs[x.RSI]==ROWS+0x80*self.index,"balance row")
        token=c.regs[x.RDX]
        require(token in (0,1),"token index")
        self.cell=BALANCES+self.index*0x80+32*token+8

    def balance(self,c):
        c.regs[x.RAX]=self.cell

    def credit(self,c):
        i=USERS.index(c.memory.bytes_at(c.regs[x.RSI],20))
        require(c.regs[x.RDI]==CH+0x590 and i==self.index,"credit")
        self.credits|=1<<(i*2+c.regs[x.RDX])

    def pool(self,c):
        token=c.regs[x.RDX]
        require(c.regs[x.RSI]==CH+0x530 and token in (0,1),"pool")
        self.cell=POOL+8*token
        self.pools|=1<<token

    def slot(self,c):
        c.regs[x.RAX]=self.cell

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def log(self,c):
        if c.regs[x.RSI]==0x64766c0:
            self.deficits|=1<<c.regs[x.R13]
            return
        self.logs.append({0x6487478:"s",0x6487460:"a",0x64766c0:"d"}[c.regs[x.RSI]])

    def probe(self,f):
        self.f=f
        self.credits=self.pools=self.deficits=0
        self.logs=[]
        m=self.memory
        m.reset(0x7000)
        m.put_bytes(STATE,bytes(0x6000))
        put(m,CH+0x10,1,PAIRS,1,2,META,2)
        put(m,PAIRS,1,0)
        m.put_bytes(META+0x158+0x48,bytes((0,f.decimals)))
        m.put_bytes(TRACKER+0x78,struct.pack("<dd",f.cross,f.add))
        m.put_bytes(TRACKER+0x88,struct.pack("<dd",0.125,0.2))
        put(m,ca.ACTIVE,1)
        m.put_bytes(ca.ACTIVE+0x18,struct.pack("<dd",f.cross,f.add))
        m.put_bytes(ca.ACTIVE+0x60,struct.pack("<ddQd",0.002,0.001,f.trial,1.))
        put(m,ca.ACTIVE+0xa0,1,ca.VOLUME,0,0)
        m.write(ca.ACTIVE+0xc4,1,f.referral)
        m.put_bytes(ca.ACTIVE+0xc5,bytes([7])*20)
        m.put_bytes(CH+0x1c8,struct.pack("<d",1.5))
        if f.fixed:
            put(m,CH+0x210,FIXED,0,1)
            m.write(FIXED+0x62,2,1)
            put(m,FIXED+8,1)
        if f.tree:
            put(m,CH+0x2f8,LIMIT,HALT,0,1+f.tracked)
            m.write(HALT+0x62,2,1+f.tracked)
            put(m,HALT+8,0,1)
        else:
            put(m,CH+0x2f8,2,HALT,0,1+f.tracked)
            put(m,HALT,0,0,1,0)
        for i,rate in enumerate((f.quote,f.base)):
            token=META+i*0x158
            if rate>=0:
                put(m,token+0x118,rate)
                m.write(token+0x142,1,1)
                m.put_bytes(token+0x143,USERS[1-i if f.overlap else 2+i])
            put(m,POOL+8*i,f.collected)
        for i in range(4):
            at=BALANCES+i*0x80
            put(m,ROWS+i*0x80,2,at,0,2)
            for t in range(2):
                total=(f.ask if i else f.bid) if i==t else f.recipient if i>1 else f.start
                hold=(f.locked if i else f.held) if i==t else 0
                put(m,at+32*t,t,total,hold,59+i)
        for i,fee in enumerate((f.first,f.second)):
            at=PAIR+0x128*i
            put(m,at,1)
            put(m,at+0x38,2)
            put(m,at+0xc0,LIMIT if fee<0 else 0,8,0,fee)
            m.put_bytes(at+0xe0,bytes([8])*20)
            m.put_bytes(at+0x100,USERS[i])
        put(m,PAIR+0x250,f.price,0,f.lots,(f.price*f.lots)&MAX)
        m.write(PAIR+0x284,1,f.side)
        self.run(MAIN,{x.RDI:CH,x.RSI:f.mode,x.RDX:PAIR,x.RCX:TRACKER})
        result=[self.pools,self.credits,self.deficits,"".join(self.logs) or "-"]
        for i in range(4):
            if f.missing==i+1:
                result.extend(["-"]*4)
                continue
            for t in range(2):
                at=BALANCES+i*0x80+t*32
                require(m.read(at+24,8)==59+i,"entry notional")
                result.extend([m.read(at+8,8),m.read(at+16,8)])
        result.extend([m.read(POOL,8),m.read(POOL+8,8)])
        for i in range(2):
            at=PAIR+0x128*i+0x38
            if m.read(at,8)==2:
                result.append("-")
                continue
            if m.read(at,8)==1:
                require(m.bytes_at(at+16,20)==bytes([7])*20,"referrer")
                result.append(m.read(at+8,8))
            else:
                require(m.read(at,8)==0,"option")
                result.append("-")
            result.extend(m.read(at+j,8) for j in range(0x60,0x88,8))
            result.append(m.read(at+0x40,8) if m.read(at+0x28,8)!=LIMIT else "-")
        return " ".join(map(str,result))


def cases():
    yield Fixture()
    yield Fixture(side=1)
    yield Fixture(fixed=1)
    yield Fixture(tracked=1)
    yield Fixture(held=0,locked=0,add=-0.0002)
    yield Fixture(bid=499999)
    yield Fixture(ask=9999)
    yield Fixture(ask=0,missing=2)
    yield Fixture(bid=0,missing=1)
    yield Fixture(first=2,second=7,mode=0)
    yield Fixture(tree=1,tracked=1,base=50000,quote=50000)
    yield Fixture(base=50000,quote=50000)
    yield Fixture(base=50000,quote=50000,tree=1,side=1)
    yield Fixture(add=-0.001,base=10000,quote=1000)
    yield Fixture(price=MAX,lots=2)
    yield Fixture(lots=MAX,price=1)
    yield Fixture(base=101000,quote=100001,recipient=MAX-1)
    yield Fixture(base=101001,quote=100001,collected=MAX-1)
    yield Fixture(side=1,add=-0.002,held=0,locked=0,collected=400)
    yield Fixture(trial=1,referral=1,first=10,second=20)
    yield Fixture(trial=1,referral=1,second=20,mode=0)
    yield Fixture(base=25000,quote=25000,overlap=1)
    yield Fixture(bid=500000,ask=10000)
    yield Fixture(add=-0.003,base=50000,quote=50000,collected=100)
    yield Fixture(price=1000,lots=10000,decimals=6,bid=10**7,ask=10**10,held=10**7,locked=10**10,
                  add=-0.00003,base=50123,quote=50500,referral=1)
    yield Fixture(side=1,price=10**8,lots=1,decimals=0,ask=4,bid=10**9,add=-0.00001)
    yield Fixture(side=1,base=20000,quote=0,trial=1,referral=1,second=75)
    yield Fixture(side=0,add=-0.000001)
    yield Fixture(ask=10000,bid=500000,add=-0.003,side=1,base=100000,quote=50000,recipient=MAX)
    yield Fixture(cross=0.,add=0.,base=0,quote=0)
    yield Fixture(side=1,add=-0.00005,referral=1,base=70000,quote=10000,recipient=55)
    yield Fixture(side=0,price=25,lots=10000,decimals=4,ask=100000000,base=50100,quote=5000,recipient=55)
    for side in range(2):
        for tree in range(2):
            for fixed in range(2):
                for tracked in range(2):
                    for rate in (0,1,50000,99999,100000,100001,101000,101001,MAX):
                        yield Fixture(side=side,tree=tree,fixed=fixed,tracked=tracked,base=rate,quote=rate,
                            price=123456,lots=150003,bid=10**11,ask=10**11,locked=10**10,held=10**11)
    rng=random.Random(0x3c0c8b0)
    pick=rng.choice
    for i in range(1630):
        decimals=pick([0,1,2,3,4,6,8,10,12,16,18])
        price=pick([1,10,1000,50001,10**8,10**12,10**16,rng.randrange(1,10**9)])
        lots=rng.randrange(1,1+min(10**8,(LIMIT-1)//max(price,10**decimals)))
        quote,base=price*lots,10**decimals*lots
        share=lambda: pick([-1,0,1,5000,10000,50000,100000,101000,101001,MAX,rng.randrange(100000)])
        pad=lambda v: v+pick([-1,0,0,1,50,10**12])
        yield Fixture(side=rng.randrange(2),price=price,lots=lots,decimals=decimals,bid=pad(quote),ask=pad(base),
            held=pick([0,quote-1,quote,MAX]),locked=pick([0,base-1,base,MAX]),
            cross=pick([0.,0.0001,0.00045,0.01]),add=pick([-0.002,-0.00005,0.,0.0001,0.001]),
            first=pick([-1,0,1,10,1000]),second=pick([-1,0,1,1000]),mode=pick([0,1,3]),
            fixed=int(i%7==0),tracked=pick([0,0,1]),base=share(),quote=share(),
            collected=pick([0,100,10**9,MAX-3]),recipient=pick([0,MAX-1]),tree=i%2,
            overlap=int(i%5==0),trial=rng.randrange(2),referral=rng.randrange(2))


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
    print(hex(MAIN),len(tasks),"settlements",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),pool_masks=counts,outputs=digest(raw)),{"spot":expected}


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
    sites=[(0x23f0a80,0x23f2089,0x64e5b00),(0x5905cf0,0x5907396,0x64e5b00),
           (0x590da50,0x590f0f6,0x64e5b00)]
    sites.extend((MAIN,pc,dest) for pc,dest in [
        (0x3c0c926,0x64e4ef8),(0x3c0c9cb,0x3876d40),(0x3c0ca41,0x3876d40),
        (0x3c0cc51,0x4716cc0),(0x3c0cd46,0x45584b0),(0x3c0d091,0x3d4e450),
        (0x3c0d1e3,ca.MAIN),(0x3c0d3c8,0x3d4e560),(0x3c0d431,0x3c003c0),
        (0x3c0d594,0x3c003c0),(0x3c0d736,0x64e4eb0),(0x3c0d85c,0x3c003c0),
        (0x3c0d6e3,0x3cd0da0),(0x3c0d8d1,0x3cd0da0)])
    sites.extend([(0x3d4e560,0x3d4e5e4,0x3c4b280),(0x3d4e560,0x3d4e689,0x3c4b280),
        (0x3d4e560,0x3d4e5fb,0x64dfaf8),(0x3d4e560,0x3d4e69e,0x64dfaf8),
        (0x3d4e900,0x3d4e9ea,0x4556d70)])
    for address,value in [(0x4590b8,1.01),(0x459510,100000.)]:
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
    edits=[(0x3c0c94a,0,0x80,0x81),(0x3c0c958,0,0x84,0x85),
       (0x3c0cc80,0,0x45,0x44),(0x3c0cc8b,0,0x45,0x44),(0x3c0cd82,22,0x73,0x77),
       (0x3c0d03c,0,0x45,0x44),(0x3c0d097,2,2,1),(0x3c0d17e,0,0x94,0x95),
       (0x3c0d3e8,0,0x2b,0x03),(0x3c0d437,13,3,0x0b),(0x3c0d59a,0,3,0x0b),
       (0x3c0d5c9,0,0x29,0x01),(0x3c0d5d9,0,0x29,0x01),
       (0x3c0d6ba,4,0x29,0x01),(0x3c0d6f7,23,0x29,0x01),
       (0x3c0d869,31,1,9),(0x3c0d872,11,0x29,0x01),(0x3c0d8e5,17,1,9),
       (0x3d4e5ad,0,0x75,0x74),(0x3d4e654,13,0x74,0x75),
       (0x3d4e711,30,3,0x0b),(0x3d4e737,9,0x40,0x38),(0x3d4e750,19,3,0x0b),
       (0x3d4e929,11,0x85,0x84),(0x3d4e9b6,10,0x74,0x75),
       (0x3d4ea6e,11,0x59,0x58),(0x3d4eb0c,11,0x5e,0x59),(0x3d4eb1f,11,0x83,0x82)]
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
    result["rust"]=compare(expected)
    result["mutations"]=controls(image,expected)
    print(TARGET,len(expected["spot"]),"spot settlements,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
