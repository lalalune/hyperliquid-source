"""RE-010. Deferred outcome charges on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-settlement"/"verify.py"
spec=importlib.util.spec_from_file_location("spot_accounts",SOURCE)
cb=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=cb
spec.loader.exec_module(cb)
p,x,ROOT,WORK,OUT=cb.p,cb.x,cb.ROOT,cb.WORK,cb.WORK/"spot-outcome-fees"
require,digest,blob,put=cb.require,cb.digest,cb.blob,cb.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==cb.TARGET,"node #115")
STATE,MAX,LIMIT,CH,PAIRS=cb.STATE,cb.MAX,cb.LIMIT,cb.CH,cb.PAIRS
PAIR,META,ROWS,BALANCES,USERS=cb.PAIR,cb.META,cb.ROWS,cb.BALANCES,cb.USERS
MAIN=0x3c0e500
ca=cb.ca
TRACKER,HALT,FIXED,POOL=cb.TRACKER,cb.HALT,cb.FIXED,cb.POOL
SLOTS={**cb.SLOTS,0x64e5b58:MAIN,0x64e5af8:0x3bf4b00}
BUCKET,TREE=STATE+0x5900,STATE+0x5a00


@dataclass(frozen=True)
class Fixture:
    side:int=1
    price:int=50000
    lots:int=200
    quote:int=0
    asset:int=0
    tracked:int=0
    scale:int=2
    multiplier:float=1.5
    share:float=0.25
    owner:int=1
    alias:int=0
    taker:int=1
    mode:int=1
    builder:int=10
    shares:int=0
    cross:float=0.0004
    add:float=0.0001
    referral:int=0
    trial:int=0
    total:int=80000
    hold:int=20000
    recipient:int=37
    deployer:int=-1
    pool:int=10
    tree:int=0
    old:int=0
    empty:int=0

    def line(self):
        return " ".join(str(x.to_bits(v) if isinstance(v,float) else v) for v in vars(self).values())


class Replay(cb.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=cb.REAL|{0x3bf4b00}
        self.memory.statics.update(SLOTS)
        self.slots.update({0x6355830:self.alloc,0x635de30:self.free})

    def alloc(self,c):
        require(c.regs[x.RDI]==self.f.shares*32,"share size")
        c.regs[x.RAX]=ca.ALLOC

    def free(self,c):
        require(c.regs[x.RDI]==ca.ALLOC and c.regs[x.RSI]==self.f.shares*32,"free")

    def log(self,c):
        if c.regs[x.RSI]==0x6476720:
            self.deficits|=1<<c.regs[x.R15]
        else:
            super().log(c)

    def resolve(self,c):
        super().resolve(c)
        c.regs[x.RAX]=BUCKET+8*self.index+8

    def account(self,c):
        c.regs[x.RAX]=ROWS+0x70*self.index

    def token(self,c):
        token=c.regs[x.RDX]
        require(c.regs[x.RSI]==ROWS+0x70*self.index and token in (1,self.f.quote),"balance")
        j=int(token==1)
        self.touched|=1<<(2*self.index+j)
        self.cell=BALANCES+self.index*0x80+32*j+8

    def credit(self,c):
        require(c.regs[x.RDI]==CH+0x590 and c.memory.bytes_at(c.regs[x.RSI],20)==USERS[self.index],"credit")
        self.credits|=1<<(2*self.index+int(c.regs[x.RDX]==1))

    def pool(self,c):
        token=c.regs[x.RDX]
        require(c.regs[x.RSI]==CH+0x530 and token in (1,self.f.quote),"pool")
        j=int(token==1)
        self.cell=POOL+8*j
        self.pools|=1<<j

    def probe(self,f):
        self.f=f
        self.deficits=self.credits=self.touched=self.pools=0
        self.logs=[]
        m=self.memory
        m.reset(0x7000)
        m.put_bytes(STATE,bytes(0x6000))
        put(m,CH+0x10,4,PAIRS,4,3,META,3)
        put(m,PAIRS+f.asset*32,1,f.quote)
        put(m,CH+0x378,ROWS,4)
        put(m,BUCKET,0,1,2,3)
        for i,(sz,wei) in enumerate([(8,8),(2,5),(2,4)]):
            m.put_bytes(META+0x158*i+0x48,bytes((sz,wei)))
        m.put_bytes(TRACKER+0x78,struct.pack("<dd",f.cross,f.add))
        m.put_bytes(TRACKER+0x88,struct.pack("<dd",0.125,0.2))
        put(m,ca.ACTIVE,1)
        m.put_bytes(ca.ACTIVE+0x18,struct.pack("<dd",f.cross,f.add))
        m.put_bytes(ca.ACTIVE+0x60,struct.pack("<ddQd",0.002,0.001,f.trial,1.))
        put(m,ca.ACTIVE+0xa0,1,ca.VOLUME,0,0)
        m.write(ca.ACTIVE+0xc4,1,f.referral)
        m.put_bytes(ca.ACTIVE+0xc5,bytes([7])*20)
        m.put_bytes(CH+0x1c8,struct.pack("<d",f.multiplier))
        if f.scale in (1,4):
            put(m,CH+0x210,FIXED,0,1)
            m.write(FIXED+0x62,2,1)
            put(m,FIXED+8,1)
        if f.scale!=1:
            put(m,CH+0x58,1,ca.MAP,1)
            put(m,ca.MAP,0,1,41)
            put(m,CH+0xe8,1,ca.ROW,int(f.scale!=3))
            put(m,ca.ROW+0x98,41)
            m.put_bytes(ca.ROW+0x70,struct.pack("<d",f.share))
            m.put_bytes(ca.ROW+0x78,bytes([f.owner])+USERS[f.side if f.alias else 2])
        put(m,CH+0x2f8,2,HALT,0,int(f.quote==0)+f.tracked)
        put(m,HALT,0 if f.quote==0 else 1,0,1,0)
        if f.deployer>=0:
            token=META+0x158*f.quote
            put(m,token+0x118,f.deployer)
            m.write(token+0x142,1,1)
            m.put_bytes(token+0x143,USERS[f.side if f.alias else 3])
        put(m,POOL,f.pool,f.pool)
        for i in range(4):
            user=ROWS+0x70*i
            row=BALANCES+0x80*i
            total,hold=(f.total,f.hold) if f.side==i else (f.recipient,0)
            put(m,row,f.quote,total,hold,901+i,1,27,12,801+i)
            if f.empty and f.side==i:
                put(m,user,0,8,0,0)
                put(m,row,f.quote,0,0,0,1,0,0,0)
            elif f.tree and f.side==i:
                put(m,user,LIMIT,TREE,0,1)
                m.write(TREE+0x16a,2,1)
                put(m,TREE+8,f.quote)
                put(m,TREE+0x60,total,hold,901+i)
            else:
                put(m,user,2,row,0,1)
        put(m,PAIR+0x250,f.asset,f.price,f.lots,f.price*f.lots&MAX,0)
        m.write(PAIR+0x284,1,f.taker)
        m.put_bytes(ca.SHARES,bytes(range(f.shares*32)))
        for i in range(2):
            at=PAIR+0x128*i
            put(m,at,1)
            put(m,at+0x38,2)
            if f.old:
                put(m,at+0x38,0)
                put(m,at+0x60,LIMIT)
                put(m,at+0x98,83,19,7,11,12)
            put(m,at+0xc0,LIMIT if f.builder<0 else f.shares,ca.SHARES,f.shares,f.builder)
            m.put_bytes(at+0xe0,bytes([8])*20)
            m.put_bytes(at+0x100,USERS[i])
        self.run(MAIN,{x.RDI:CH,x.RSI:f.mode,x.RDX:f.side,x.RCX:PAIR,x.R8:TRACKER})
        result=[3 if f.pool else self.pools,self.credits,self.deficits,"".join(self.logs) or "-"]
        for i in range(4):
            if i==f.side and f.empty and not self.touched&(1<<(i*2)):
                result.extend(["-"]*3)
            else:
                result.extend(m.read(BALANCES+i*0x80+j,8) for j in (8,16,24))
        result.extend([m.read(POOL,8),m.read(POOL+8,8)])
        for i in range(2):
            a=PAIR+0x128*i+0x38
            if m.read(a,8)==2:
                result.append("-")
                continue
            if m.read(a,8):
                require(m.bytes_at(a+16,20)==bytes([7])*20,"referrer")
                result.append(m.read(a+8,8))
            else:
                result.append("-")
            result.extend(m.read(a+j,8) for j in range(0x60,0x88,8))
            if m.read(a+0x28,8)!=LIMIT:
                require(m.read(a+0x38,8)==f.shares and m.bytes_at(a+0x48,20)==bytes([8])*20,"builder")
                require(not f.shares or m.bytes_at(m.read(a+0x30,8),32*f.shares)==bytes(range(f.shares*32)),"shares")
                result.append(m.read(a+0x40,8))
            else:
                result.append("-")
        return " ".join(map(str,result))


def cases():
    yield Fixture()
    yield Fixture(side=0)
    yield Fixture(hold=79999)
    yield Fixture(side=0,hold=79999,tree=1)
    yield Fixture(side=0,builder=-1,old=1)
    yield Fixture(share=1.4,trial=1,referral=1,shares=2)
    yield Fixture(quote=2,deployer=30000)
    yield Fixture(side=0,hold=80001)
    yield Fixture(side=0,price=0,old=1)
    yield Fixture(price=0,old=1)
    yield Fixture(empty=1)
    yield Fixture(side=0,empty=1,shares=1)
    yield Fixture(owner=0)
    yield Fixture(owner=2)
    yield Fixture(owner=1,alias=1)
    yield Fixture(scale=1,owner=1)
    yield Fixture(scale=3)
    yield Fixture(scale=4,shares=3)
    yield Fixture(builder=-1,trial=1)
    yield Fixture(builder=0,shares=3,referral=1,old=1)
    yield Fixture(side=0,builder=0,shares=3,old=1)
    yield Fixture(hold=80001)
    yield Fixture(recipient=MAX,pool=MAX,quote=2,deployer=50000)
    yield Fixture(share=0.,owner=1,quote=2,deployer=100000)
    yield Fixture(cross=-0.01,tracked=1,trial=1)
    yield Fixture(side=0,mode=0,trial=1,referral=1)
    yield Fixture(hold=0,total=MAX)
    yield Fixture(asset=3,price=100000,quote=2,scale=1,tracked=1,tree=1)
    rng=random.Random(MAIN)
    pick=rng.choice
    for i in range(1800):
        rate=lambda:pick((0.,-0.001,0.0004,0.0001,0.002,0.017))
        total=pick((0,1,1000,100000,MAX,MAX-1,rng.randrange(10**12)))
        yield Fixture(side=i%2,price=pick((0,1,50000,1000000,rng.randrange(1,10**6))),
            lots=pick((1,200,10000,rng.randrange(1,10**7))),quote=pick((0,2)),asset=i//2%4,
            tracked=pick((0,0,0,1)),scale=pick((1,2,2,2,3,4)),multiplier=pick((0.,0.05,1.,1.5,2.)),
            share=pick((0.,0.25,1.,1.2)),owner=pick((0,1,1,2)),alias=i//16%2,taker=i//8%2,
            mode=pick((0,1,3)),builder=pick((-1,0,1,10,100)),shares=pick((0,1,2,3)),
            cross=rate(),add=rate(),referral=i//32%2,trial=i//64%2,total=total,
            hold=pick((0,0,1,total,total//2,total-1 if total else 1,MAX)),recipient=pick((0,11,MAX)),
            deployer=pick((-1,0,40000,100000,101001)),pool=pick((0,MAX,10**8)),tree=i//128%2,
            old=i//256%2,empty=int(i%23==0))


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
    counts=Counter("reported" if row.split()[3]!="-" else "clean" for row in expected)
    print(hex(MAIN),len(tasks),"outcome charges",counts,flush=True)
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
    sites=[(0x241a3c0,0x241a9c0,0x64e5b58),(0x3bf4b00,0x3bf4b91,0x3ee69c0),
           (0x3bf4b00,0x3bf4bb9,0x3ccabb0),(0x3bf4b00,0x3bf4bc1,0x3f16820)]
    sites.extend((MAIN,pc,dest) for pc,dest in [
        (0x3c0e5e4,ca.MAIN),(0x3c0e721,ca.MAIN),(0x3c0e8f9,0x4717fb0),
        (0x3c0e9ba,0x45584b0),(0x3c0ea41,0x64e5af8),(0x3c0eb56,0x3f16820),
        (0x3c0ed32,0x3d4e560),(0x3c0ee36,0x4717fb0),(0x3c0ee58,0x3f16820),
        (0x3c0f19b,0x3cd0da0),(0x3c0f1e3,0x64e4eb0),(0x3c0f2f3,0x3c003c0),
        (0x3c0f33f,0x3cd0da0),(0x3c0f407,0x4717fb0),(0x3c0f445,0x3c003c0)])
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
        (0x3c0e51f,0,0x84,0x85),(0x3c0e52f,0,0x84,0x85),(0x3c0e5d0,0,1,0),
        (0x3c0e5f2,24,0x74,0x75),(0x3c0e70d,1,1,0),(0x3c0e735,1,0x80,0x81),
        (0x3c0e8b0,0,0x85,0x84),(0x3c0e9f2,1,0x73,0x72),(0x3c0ea2c,1,0x43,0x42),
        (0x3c0ea4a,1,0x84,0x85),(0x3c0eb62,1,0x29,1),(0x3c0eb72,1,0x29,1),
        (0x3c0ebe1,1,0x78,0x80),(0x3c0ec04,1,0x98,0xa0),(0x3c0ec9b,0,2,1),
        (0x3c0ee6f,0,0x96,0x97),(0x3c0eeba,2,0xe5,0xed),(0x3c0eee7,0,0x29,1),
        (0x3c0ef96,0,0x84,0x85),(0x3c0efa6,0,0x85,0x84),(0x3c0efe4,2,0x42,0x43),
        (0x3c0f094,0,0x29,1),(0x3c0f16b,0,0x29,1),(0x3c0f2ff,6,1,0x29),
        (0x3c0f353,0,1,0x29),(0x3c0f451,0,1,0x29),(0x3bf4b1b,11,1,0),
        (0x3bf4be4,1,8,16)]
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
    print(TARGET,len(expected["spot"]),"spot outcome charges,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body, encoding="utf-8")
    else:
        require(body==path.read_text(encoding="utf-8"),"replay drift")


if __name__=="__main__":
    main()
