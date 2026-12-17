"""RE-010. Spot maker fill and taker reservation on node #115."""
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
spec=importlib.util.spec_from_file_location("spot_settlement",SOURCE)
cb=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=cb
spec.loader.exec_module(cb)
p,x,ROOT,WORK,OUT=cb.p,cb.x,cb.ROOT,cb.WORK,cb.WORK/"spot-fill"
require,digest,blob,put=cb.require,cb.digest,cb.blob,cb.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==cb.TARGET,"node #115")
CH,PAIR,MAX,LIMIT,STATE,USERS=cb.CH,cb.PAIR,cb.MAX,cb.LIMIT,cb.STATE,cb.USERS
CORE=CH-0x80
BOOK,LEVEL,SLAB,WHEN,PRICES,IDX=[STATE+i for i in (0x5700,0x5900,0x5a00,0x5c00,0x5d00,0x5e00)]
MAIN=0x23f0a80
VARIANTS={MAIN:(0x23f1759,0x23f1f1a,0x23f208f,0x23f2c07,0x23f2918,0x22efa60,0x2bbfd50),
    0x5905cf0:(0x5906a87,0x5907240,0x590739c,0x5907a2a,0x590791f,0x50bd800,0x57cc7e0),
    0x590da50:(0x590e7e7,0x590efa0,0x590f0fc,0x590f78a,0x590f67f,0x50be510,0x57cd2c0)}
SLOTS={**cb.SLOTS,0x64e5ae8:0x421a520,0x64e5af0:0x3c0dc30,0x64e4ef0:0x434f580,0x64e5af8:0x3bf4b00,
       0x64e7810:0x3c49220,0x64e7168:0x3c49360,0x64e7858:0x63f08e0}
REAL=cb.REAL|{cb.MAIN,0x421a520,0x3c0dc30,0x434f580,0x3bf4b00,0x46de680,0x45547e0,
    0x4217e60,0x434f660,0x4ef4010,0x26f5c10,0x3c49220,0x3c49360,0x63f08e0}
REAL.update(a for data in VARIANTS.values() for a in data[-2:])
STAMP=(0xf6401a,239,415)


@dataclass(frozen=True)
class Fixture(cb.Fixture):
    priority:int=0
    remaining:int=10
    client:int=0
    maker_client:int=0
    hype:int=2
    hype_price:int=100
    hype_scale:int=3
    reduce:int=0
    owner:int=0
    oid:int=999
    resting:int=888


class Stop(Exception):
    pass


class Replay(cb.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.memory.statics[0x64f01d8]=0
        self.calls.update({a:lambda c:None for a in (0x2c94f00,0x57e1600,0x5630000,0x2308120,0x50f0280)})

    def tracker(self,c):
        require(c.regs[x.RDI]==self.fees+0xb0,"tracker")
        c.regs[x.RAX]=0

    def resolve(self,c):
        super().resolve(c)
        put(c.memory,IDX,self.index)
        c.regs[x.RAX]=IDX+8

    def token(self,c):
        require(c.regs[x.RSI] in (cb.ROWS+0x80*self.index,cb.ROWS+0x70*self.index),"row")
        c.regs[x.RSI]=cb.ROWS+0x80*self.index
        super().token(c)

    def run(self,entry,args,stack=()):
        require(entry==cb.MAIN,"caller")
        f,m=self.f,self.memory
        self.timed=self.entry!=MAIN
        self.start,self.done,self.stop,self.overflow,self.failed,_,_=VARIANTS[self.entry]
        self.fees=CORE+(0x1348 if self.entry==0x590da50 else 0x7d8)
        m.copy(self.fees,cb.TRACKER,0x188)
        m.write(CORE+(0x170a if self.entry==0x590da50 else 0xb9a),1,f.mode)
        put(m,CH,int(f.hype>=0),f.hype)
        put(m,CH+0x28,3,cb.META,3)
        m.put_bytes(cb.META+0x48,bytes((8,8)))
        m.put_bytes(cb.META+2*0x158+0x48,bytes((2,2+f.hype_scale)))
        put(m,CORE+0x318,4,PRICES,0,3)
        put(m,PRICES,0,1,1,50000,2,f.hype_price)
        put(m,CH+0x370,4,cb.ROWS,4)
        put(m,BOOK+0x80,1,SLAB,1,1,1)
        put(m,LEVEL,1,0)
        put(m,SLAB+0xe0,f.lots,f.lots,f.resting)
        m.write(SLAB+0xd2,1,1-f.side)
        m.write(SLAB+0xc0,1,f.reduce)
        m.put_bytes(SLAB+0xf8,USERS[1-f.side] if not f.owner else USERS[f.side])
        m.put_bytes(SLAB+0xc1,bytes([f.maker_client])+bytes(range(16)))
        m.put_bytes(WHEN,struct.pack("<III",*STAMP))
        self.fields=[]
        try:
            x.Machine.run(self,self.start,{})
        except Stop:
            return
        raise ValueError("no stop")

    def step(self,row):
        m,r,f=self.memory,self.regs,self.f
        if row.va==self.start:
            s=r[x.RSP]-0x1700
            r[x.RSP]=s
            r[x.R13]=BOOK
            r[x.R14]=f.price
            r[x.R12 if self.timed else x.R15]=LEVEL
            r[x.RBX]=s+(0x570 if self.timed else 0x700)
            m.put_bytes(r[x.RBX],USERS[f.side]+bytes([f.side,f.client])+bytes(range(16,32)))
            for a,b,v in [(0x38,0x18,CORE),(0xa0,0x88,CH+0x370),(0xa8,0x48,0),
                (0x48,0x90,CH),(0x1a8,0x178,f.remaining),(0x228,0x1d0,self.fees),
                (0xb8,0xb8,WHEN),(0x238,0x1e8,CH+0x10),(0x6f8,0x568,f.oid),
                (0x6e8,0x558,int(bool(f.priority))+(f.priority<<32)),(0x6a0,0x510,0),(0x6a8,0x518,0)]:
                put(m,s+(b if self.timed else a),v)
            for i,fee in enumerate((f.first,f.second)):
                at=s+(0x520 if self.timed else 0x6b0) if f.side==i else SLAB+0x78
                put(m,at,LIMIT if fee<0 else 0,8,0,fee)
                m.put_bytes(at+32,bytes([8])*20)
        if row.va in (self.overflow,self.failed):
            self.fields=["invalid"]
            raise Stop
        if row.va==self.done:
            at=r[x.RSP]+(0x4c8 if self.timed else 0x538)
            self.fields=[m.read(at+40,1),m.read(at,8),m.read(at+32,8)]
            if m.read(at-0x288,8)==2:
                self.fields.append(0)
                raise Stop
        if row.va==self.stop:
            at=r[x.RSP]+(0x240 if self.timed else 0x2b0)
            m.copy(PAIR,at,0x288)
            self.fields.extend(m.read(at+off,8) for off in (0x260,0x250,0x258,0x268))
            self.fields.extend([m.read(at+0x284,1),*struct.unpack("<III",m.bytes_at(at+0x278,12))])
            for side in range(2):
                base=at+side*0x128
                self.fields.extend([USERS.index(m.bytes_at(base+0x100,20)),m.read(base+0xf8,8),
                    m.read(base+8,8),m.read(base+16,8)])
                self.fields.append(m.bytes_at(base+0x115,16).hex() if m.read(base+0x114,1) else "-")
                self.fields.append(m.read(base+0x30,8) if m.read(base+0x28,8) else "-")
                self.fields.append(m.read(base+0xd8,8) if m.read(base+0xc0,8)!=LIMIT else "-")
            raise Stop
        return super().step(row)

    def probe(self,f,entry=MAIN):
        self.entry=entry
        balances=super().probe(f)
        if self.fields==["invalid"]:
            return "invalid"
        return " ".join(map(str,self.fields))+" / "+balances


def cases():
    yield Fixture(held=0)
    yield Fixture(side=1,locked=0)
    yield Fixture(held=0,priority=3000000,client=1,maker_client=1,first=5,second=4)
    yield Fixture(held=0,priority=3000000,hype=-1)
    yield Fixture(side=1,locked=0,priority=1,hype=0,first=1)
    yield Fixture(held=0,bid=300000)
    yield Fixture(remaining=0)
    yield Fixture(lots=0)
    yield Fixture(reduce=1)
    yield Fixture(owner=1)
    yield Fixture(held=0,price=LIMIT-1,bid=MAX,lots=1)
    yield Fixture(side=1,locked=0,priority=101000001,maker_client=1,second=1)
    yield Fixture(held=0,remaining=5,priority=100000000,first=1)
    yield Fixture(held=0,ask=100)
    yield Fixture(held=0,fixed=1,client=1)
    yield Fixture(held=0,tracked=1,first=2,second=10)
    yield Fixture(held=0,price=LIMIT-2,bid=MAX,lots=1)
    yield Fixture(side=1,locked=0,price=LIMIT,lots=2)
    yield Fixture(side=1,locked=0,price=10001,priority=123456,remaining=2,oid=MAX)
    yield Fixture(held=0,priority=5000000,base=50000,quote=50000)
    yield Fixture(held=0,owner=1,reduce=1)
    yield Fixture(held=0,remaining=20)
    for exponent in (2,3):
        yield Fixture(held=9,bid=300009,priority=3000000,client=1,maker_client=1,oid=22,resting=21,start=0,hype_scale=exponent)
    rng=random.Random(0x23f1d9f)
    pick=rng.choice
    for i in range(1040):
        decimals=pick([0,1,3,6,10,12,15])
        price=pick([1,2,99,50000,10**8,10**11,rng.randrange(1,10**10)])
        lots=rng.randrange(1,min(1000000,10**18//max(price,10**decimals)))
        remaining=pick([1,lots,lots+1,lots*2,MAX,rng.randrange(1,lots+1)])
        side=rng.randrange(2)
        cap=pick([0,1,lots-1,lots,lots+3,lots*2])
        unit=10**decimals if side else price
        hold=pick([0,13,5000])
        spend=cap*unit+hold+pick([0,unit-1])
        quote,base=price*lots,10**decimals*lots
        yield Fixture(side=side,price=price,lots=lots,remaining=remaining,decimals=decimals,
            bid=quote+3 if side else spend,ask=spend if side else base+2,
            held=quote if side else hold,locked=hold if side else base,
            cross=pick([0.,0.0001,0.00045,0.01]),add=pick([-0.001,0.,0.0001,0.002]),
            first=pick([-1,0,1,1000]),second=pick([-1,0,7,1000]),tracked=pick([0,0,1]),
            fixed=int(i%5==0),mode=pick([0,1,2]),tree=i%2,
            base=pick([-1,10,10000]),quote=pick([-1,10]),client=i%2,maker_client=i//2%2,
            priority=pick([0,1,5000000,100000000,101000000,101000001,2**32-1]),
            hype=pick([0,2,2,2,-1]),hype_price=pick([1,100,5000,10**9]),hype_scale=rng.randrange(13),
            reduce=int(i%17==0),owner=int(i%19==0),oid=rng.randrange(MAX),resting=rng.randrange(MAX))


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
    sites=[]
    for entry,(_,_,_,_,_,one,charge) in VARIANTS.items():
        for a,b,dest in [(0x23f1d9f,0x59070c1,one),(0x23f1dbc,0x59070e6,one),
             (0x23f2029,0x5907330,0x64e4ef8),(0x23f205a,0x5907364,0x64e5af8),
             (0x23f2089,0x5907396,0x64e5b00),(0x23f1a0c,0x5906d30,cb.ca.MAIN),
             (0x23f1af2,0x5906e15,cb.ca.MAIN),(0x23f1b3e,0x5906e61,0x64e5af0)]:
            sites.append((entry,a if entry==MAIN else entry+b-0x5905cf0,dest))
        for a,b,dest in [(0x22efacc,0x50bd86f,0x4716cc0),(0x22efb1f,0x50bd8c2,0x46de680),
             (0x22efba2,0x50bd944,charge),(0x22efcb9,0x50bda91,0x2308120 if entry==MAIN else 0x50f0280)]:
            sites.append((one,a if entry==MAIN else one+b-0x50bd800,dest))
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
    for entry,(_,_,_,_,_,one,_) in VARIANTS.items():
        edits=[(0x3bf4be4,5,8,0)]
        for a,b,i,old,new in [
            (0x23f1c1b,0x5906f3d,2,0x74,0x75),(0x23f1db8,0x59070e2,2,1,0),
            (0x23f1e26,0x5907153,16,0x96,0x92),(0x23f1e2b,0x5907158,0,0x84,0x85),
            (0x23f2018,0x590731f,5,1,0),(0x23f2038,0x590733f,0,0x85,0x84),
            (0x23f2063,0x590736d,0,0x84,0x85)]:
            edits.append((a if entry==MAIN else entry+b-0x5905cf0,i,old,new))
        for a,b,i,old,new in [
            (0x22efa87,0x50bd827,2,0x44,0x45),(0x22efb2f,0x50bd8d2,2,0x75,0x74),
            (0x22efb4b,0x50bd8ee,2,0xf0,0xe0),(0x22efb7c,0x50bd91e,2,0x84,0x85),
            (0x22efbb2,0x50bd954,2,0x85,0x84),(0x22efcc2,0x50bda99,3,1,0)]:
            edits.append((a if entry==MAIN else one+b-0x50bd800,i,old,new))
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
    print(TARGET,len(expected["spot"]),"spot fill cases per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
