"""RE-010. Spot fee credits and daily volume on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-cost-basis"/"verify.py"
spec=importlib.util.spec_from_file_location("spot_basis",SOURCE)
ck=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ck
spec.loader.exec_module(ck)
p,x,ROOT,WORK,OUT=ck.p,ck.x,ck.ROOT,ck.WORK,ck.WORK/"spot-credit"
require,digest,blob,put=ck.require,ck.digest,ck.blob,ck.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ck.TARGET,"node #115")
STATE,MAX,LIMIT,CH,PAIRS=ck.STATE,ck.MAX,ck.LIMIT,ck.CH,ck.PAIRS
PAIR,META,ROWS,BALANCES,USERS=ck.PAIR,ck.META,ck.ROWS,ck.BALANCES,ck.USERS
MAIN=0x3c10000
TRACKER=ck.cb.TRACKER
SLOTS={0x64e5b60:MAIN,0x64e4ea8:0x4524e40,0x64df480:0x6355830,0x64df4a0:0x635de30,
       0x64e7168:0x3c49360,0x64e4ec8:0x3c07600}
USERS=[bytes([i+1])*20 for i in range(6)]
PRICES,FIXED,INDEX,QUOTES,BASES,TRACKED,SPLITS,CLONE=(
    STATE+i for i in (0x5800,0x5a00,0x5c00,0x5d00,0x5e00,0x5f00,0x6000,0x6100))
LEDGER,CELLS,SECOND,DAILY,TOTAL=(STATE+i for i in (0x6200,0x6900,0x6b00,0x6d00,0x6e00))
DAY=0xf6401a


@dataclass(frozen=True)
class Fixture:
    side:int=1
    price:int=50000
    lots:int=160
    quote:int=0
    path:int=0
    rate:int=1
    decimals:int=2
    tracked:int=0
    classified:int=0
    factor:float=1.5
    taker:int=0
    present:int=1
    debit:int=410
    rebate:int=20
    trial:int=21
    referral:int=70
    payment:int=205
    shares:int=2
    alias:int=0
    seed:int=0
    asset:int=0
    tree:int=0

    def line(self):
        return " ".join(str(x.to_bits(v) if isinstance(v,float) else v) for v in vars(self).values())


class Replay(ck.cb.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real={0x3c1ae50,0x3c1a250,0x45547e0,0x3c49360,0x434f660,0x3d4e450,0x4556d70,0x3c07600}
        self.memory.statics.update(SLOTS)
        self.slots.update({0x6355830:self.alloc,0x635de30:self.free})
        self.calls={0x4717440:self.hash,0x3ee6280:self.find,0x3ee69c0:self.resolve,
            0x4717c50:self.entry,0x4718060:self.entry,0x4717fb0:self.account,
            0x3cd7aa0:self.inner,0x3f14bc0:self.slot,0x3cd5840:self.recipient,0x3f171d0:self.slot,
            0x3cd0da0:self.secondary,0x3f14f20:self.slot,0x3cd6230:self.daily,0x3f18230:self.slot,
            0x3cd2dd0:self.total,0x3f163b0:self.slot}

    def hash(self,c):
        self.index=USERS.index(c.memory.bytes_at(c.regs[x.RDX],20))
        c.regs[x.RAX]=self.index+1

    def find(self,c):
        require(c.regs[x.RDI]==TRACKER+0xc8 and c.regs[x.RSI]==self.index+1,"tracker find")
        require(c.memory.bytes_at(c.memory.read(c.regs[x.RDX],8),20)==USERS[self.index],"tracker address")
        c.regs[x.RAX]=int(bool(self.mask&(1<<self.index)))

    def entry(self,c):
        require(c.memory.read(c.regs[x.RDI]+8,8)==TRACKER+0xb0,"tracker map")
        c.regs[x.RAX]=LEDGER+self.index*0x100

    def inner(self,c):
        require(c.regs[x.RSI]==LEDGER+self.index*0x100+0xa0 and c.regs[x.RDX]==self.f.quote,"cell")
        self.mask|=1<<self.index
        self.cell=CELLS+self.index*48

    def recipient(self,c):
        require(c.regs[x.RSI]==TRACKER+0x138,"secondary map")
        self.index=USERS.index(c.memory.bytes_at(c.regs[x.RDX],20))
        self.cell=SECOND+0x30*self.index

    def secondary(self,c):
        require(c.regs[x.RSI]==SECOND+0x30*self.index and c.regs[x.RDX]==self.f.quote,"secondary cell")
        self.second|=1<<self.index
        self.cell=SECOND+0x30*self.index

    def account(self,c):
        require(self.index<2,"spot user")
        self.volume|=1<<self.index
        return super().account(c)

    def daily(self,c):
        require(c.regs[x.RSI]==ROWS+0x80*self.index+0x20 and c.regs[x.RDX]==DAY,"user day")
        self.dates|=1<<self.index
        self.cell=DAILY+self.index*16

    def total(self,c):
        require(c.regs[x.RSI]==CH+0x4d0 and c.regs[x.RDX]==DAY,"total day")
        self.totals=1
        self.cell=TOTAL

    def log(self,c):
        self.logs.append({0x6487478:"s",0x6487460:"a",0x6493948:"a"}[c.regs[x.RSI]])

    def alloc(self,c):
        require(self.clone==0 and c.regs[x.RDI]==32*self.f.shares,"share length")
        self.clone=c.regs[x.RDI]
        c.regs[x.RAX]=CLONE

    def free(self,c):
        require(c.regs[x.RDI]==CLONE and self.clone==c.regs[x.RSI],"free")
        self.clone=0

    def probe(self,f):
        self.f=f
        self.logs=[]
        self.mask=self.second=63 if f.seed else 0
        self.volume=self.dates=3 if f.seed else 0
        self.totals=int(bool(f.seed))
        self.clone=0
        m=self.memory
        m.reset(0x7000)
        m.put_bytes(STATE,bytes(0x7000))
        put(m,CH+0x10,4,PAIRS,4,3,META,3)
        put(m,PAIRS+32*f.asset,1,f.quote)
        for i,(sz,wei) in enumerate([(8,8),(2,5),(2,2+f.decimals)]):
            m.put_bytes(META+0x158*i+0x48,bytes((sz,wei)))
        m.put_bytes(CH+0x1c8,struct.pack("<d",f.factor))
        if f.classified==2:
            put(m,CH+0x58,1,INDEX,1)
            put(m,INDEX,0,1,41)
        for yes,off,node,key in [(f.classified==1,0x210,FIXED,1),(f.path&1,0x350,QUOTES,2),(f.path&2,0x338,BASES,1)]:
            if yes:
                put(m,CH+off,node,0,1)
                m.write(node+0x62,2,1)
                put(m,node+8,key)
        put(m,CH+0x2f8,2,TRACKED,0,f.tracked)
        put(m,TRACKED,1,0)
        n=int(f.rate>=0)
        key=f.quote if f.quote==0 or f.path&1 else 1
        if f.tree:
            put(m,CH+0x298,LIMIT,PRICES if n else 0,0,n)
            m.write(PRICES+0xba,2,n)
            put(m,PRICES+8,key)
            put(m,PRICES+0x60,f.rate)
        else:
            put(m,CH+0x298,2,PRICES,1,n)
            put(m,PRICES+16,key,f.rate)
        for i in range(6):
            put(m,CELLS+48*i,f.seed,f.seed,777,f.seed,f.seed,f.seed)
            put(m,SECOND+0x30*i,f.seed)
        put(m,TOTAL,f.seed,f.seed)
        put(m,PAIR+0x250,f.price,f.asset,f.lots,f.price*f.lots&MAX,0)
        m.put_bytes(PAIR+0x278,struct.pack("<III",DAY,25,123456789)+bytes([f.taker]))
        for i in range(2):
            put(m,ROWS+0x80*i+0x40,f.seed,f.seed)
            put(m,DAILY+16*i,f.seed,f.seed)
            b=PAIR+i*0x128
            put(m,b,1)
            m.put_bytes(b+0x100,USERS[i])
            put(m,b+0x38,2)
            put(m,b+0xc0,LIMIT)
        if f.present:
            b=PAIR+f.side*0x128+0x38
            put(m,b,int(f.referral>=0),f.referral)
            m.put_bytes(b+16,USERS[f.side if f.alias else 2])
            put(m,b+0x28,LIMIT)
            if f.payment>=0:
                put(m,b+0x28,f.shares,SPLITS,f.shares,f.payment)
                m.put_bytes(b+0x48,USERS[1-f.side if f.alias else 3])
                for j,value in enumerate((25000,50000,25000)[:f.shares]):
                    put(m,SPLITS+32*j,value)
                    m.put_bytes(SPLITS+32*j+8,USERS[(j%2 if f.alias else 4+j%2)])
            put(m,b+0x60,f.debit,f.rebate,f.trial)
        self.run(MAIN,{x.RDI:CH,x.RSI:PAIR,x.RDX:f.side,x.RCX:TRACKER})
        require(self.clone==0,"outstanding clone")
        fields=[self.mask,self.second,self.volume,self.dates,self.totals,"".join(self.logs) or "-"]
        for i in range(6):
            b=CELLS+48*i
            require(m.read(b+16,8)==777,"reserved word")
            fields.extend(m.read(b+j,8) for j in (0,8,24,32,40))
            fields.append(m.read(SECOND+0x30*i,8))
        for a in [ROWS+0x40,ROWS+0xc0,DAILY,DAILY+16,TOTAL]:
            fields.extend([m.read(a,8),m.read(a+8,8)])
        return " ".join(map(str,fields))


def cases():
    yield Fixture()
    yield Fixture(side=0)
    yield Fixture(tracked=1)
    yield Fixture(classified=1)
    yield Fixture(classified=2,taker=1)
    yield Fixture(classified=1,debit=275)
    yield Fixture(classified=1,debit=276)
    yield Fixture(classified=1,debit=77,referral=90,payment=-1)
    yield Fixture(present=0,side=0)
    yield Fixture(present=0,side=1,tracked=1)
    yield Fixture(present=0,classified=1)
    yield Fixture(quote=2,path=3,rate=1500,tree=1)
    yield Fixture(quote=2,path=2,rate=50000)
    yield Fixture(quote=2,path=0)
    yield Fixture(quote=2,path=1,rate=-1)
    yield Fixture(price=999999,lots=1)
    yield Fixture(price=1000000,lots=1)
    yield Fixture(price=4999999,lots=1,tracked=1)
    yield Fixture(price=5000000,lots=1,tracked=1)
    yield Fixture(price=LIMIT-2,lots=1)
    yield Fixture(price=LIMIT-1,lots=1)
    yield Fixture(price=MAX,lots=2,quote=2,path=2,rate=LIMIT-1)
    yield Fixture(price=MAX//100,lots=1,rate=2)
    yield Fixture(price=1,lots=1,rate=MAX//100)
    yield Fixture(price=1,lots=1,rate=MAX//100-1)
    yield Fixture(debit=10,rebate=30,trial=5,alias=1)
    yield Fixture(alias=1,seed=MAX-1,classified=2)
    yield Fixture(payment=0,referral=-1,seed=MAX-1)
    yield Fixture(quote=2,path=1,rate=1,decimals=0,price=1000000,lots=2,classified=1,factor=1e22)
    yield Fixture(quote=2,path=1,rate=1,decimals=0,price=1000000,lots=2,classified=1,factor=float("inf"))
    yield Fixture(quote=2,path=1,rate=1,decimals=0,price=1000000,lots=2,classified=1,factor=-1.)
    yield Fixture(quote=2,path=1,rate=1500,tree=1,classified=1,tracked=1,asset=3)
    rng=random.Random(MAIN)
    pick=rng.choice
    for i in range(1850):
        value=lambda:pick((0,1,MAX,MAX-4,rng.randrange(1000),rng.getrandbits(64)))
        side=i%2
        lots=pick((0,1,10,100,MAX,rng.randrange(10**6)))
        price=pick((50000,1,10**6,MAX,1000,10**9,rng.randrange(10**13)))
        rate=pick((-1,1,0,100,MAX,10**8,rng.randrange(10**9)))
        yield Fixture(side=side,price=price,lots=lots,quote=pick((0,2,2)),path=i//2%4,
            rate=rate,decimals=pick((0,1,2,6,8,19)),tracked=pick((0,0,0,1)),
            classified=pick((0,0,1,2)),factor=pick((1.,0.,1.5,0.001,-1.,1.e18,1.e308,float("nan"))),
            taker=i//8%2,present=int(i%9!=0),debit=value(),rebate=value(),trial=value(),
            referral=pick((-1,value())),payment=pick((-1,value(),value())),shares=pick((0,1,2,3)),
            alias=pick((0,0,1)),seed=pick((0,0,0,MAX-1,1,100)),asset=i//16%4,tree=i//64%2)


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
    counts=Counter("reported" if row.split()[5]!="-" else "clean" for row in expected)
    print(hex(MAIN),len(tasks),"credits",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),reports=counts,outputs=digest(raw)),{"spot":expected}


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
    sites=[(0x241a3c0,0x241abca,0x64e5b60),(0x3d4e450,0x3d4e526,0x64e4ec8),
           (0x3d4e450,0x3d4e500,0x4556d70),(0x3c1ae50,0x3c1b29b,0x3c1a250),
           (0x3c1ae50,0x3c1b315,0x3c1a250),(0x3c1ae50,0x3c1b0e4,0x4718060),
           (0x3c1a250,0x3c1a359,0x3cd5840),(0x3c1a250,0x3c1a374,0x3cd0da0)]
    sites.extend((MAIN,pc,dest) for pc,dest in [
        (0x3c101c2,0x45547e0),(0x3c1020c,0x64e7168),(0x3c1029b,0x434f660),
        (0x3c102c0,0x3d4e450),(0x3c1077e,0x45547e0),(0x3c107ce,0x64e7168),
        (0x3c10818,0x4717c50),(0x3c10834,0x3cd7aa0),(0x3c10922,0x4717c50),
        (0x3c1093e,0x3cd7aa0),(0x3c10a0f,0x64df480),(0x3c10bc9,0x3c1ae50),
        (0x3c10be7,0x64df4a0),(0x3c10d4c,0x4717fb0),(0x3c10f4c,0x4717fb0),
        (0x3c10f86,0x3cd6230),(0x3c110c7,0x3cd2dd0),(0x3c111ed,0x64e4ea8)])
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
    edits=[
        (0x3c10063,0,0x84,0x85),(0x3c10077,11,0x84,0x85),(0x3c100f7,20,0xfe,0xff),
        (0x3c10102,19,0x47,0x43),(0x3c10108,0,0x45,0x44),(0x3c1021e,12,0x38,0x50),
        (0x3c102a5,23,0x5c,0x5d),(0x3c102b2,11,0x43,0x42),(0x3c102b8,11,0x44,0x45),
        (0x3c102cb,0,0x84,0x85),(0x3c102ee,2,2,1),(0x3c10308,3,0x59,0x5e),
        (0x3c1044b,16,0x43,0x42),(0x3c1063e,0,2,1),(0x3c1065c,0,0,1),
        (0x3c10670,5,0x2b,3),(0x3c10697,5,0x86,0x82),(0x3c1084b,3,16,24),
        (0x3c10955,2,16,24),(0x3c10c44,0,0x94,0x95),(0x3c10c82,16,0x40,0x41),
        (0x3c10d5c,17,24,16),(0x3c10dff,5,0x86,0x82),(0x3c10f5f,3,16,24),
        (0x3c10f71,3,24,16),(0x3c10f9e,2,16,24),(0x3c11042,0,0x75,0x74),
        (0x3c110ac,5,0x76,0x72),(0x3c110e0,0,1,0x29),(0x3c110f3,0,1,0x29),
        (0x3c1af45,0,0x70,0x68),(0x3c1af5a,0,0x74,0x75),(0x3c1afa2,0,0x2b,3),
        (0x3c1afbc,0,1,0x29),(0x3c1afd4,0,3,0x2b),(0x3c1b130,0,0x40,0x60),
        (0x3c1a33c,0,1,0x29),(0x3c1a388,0,1,0x29),(0x3d4e50d,2,1,0),(0x3c07681,3,1,0)]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {pc:#x} {i}")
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
    result["rust"]=compare(expected)
    result["mutations"]=controls(image,expected)
    print(TARGET,len(expected["spot"]),"spot fee credits,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
