"""RE-010. Spot event consumption on node #115."""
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
p,x,ROOT,WORK,OUT=ck.p,ck.x,ck.ROOT,ck.WORK,ck.WORK/"spot-consumer"
require,digest,blob,put=ck.require,ck.digest,ck.blob,ck.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ck.TARGET,"node #115")
STATE,MAX,LIMIT,CH,PAIRS=ck.STATE,ck.MAX,ck.LIMIT,ck.CH,ck.PAIRS
PAIR,META,ROWS,BALANCES,USERS=ck.PAIR,ck.META,ck.ROWS,ck.BALANCES,ck.USERS
MAIN=0x241a3c0
SLOTS={**ck.SLOTS,0x64e4ee0:0x3c0f670,0x64e5b58:0x3c0e500,0x64e5b60:0x3c10000}
PRICES,FIXED,INDEX,SECOND,QUEUE,DATA=[STATE+i for i in (0x5800,0x5a00,0x5c00,0x5e00,0x6000,0x6100)]
EXCHANGE=CH-0x80


@dataclass(frozen=True)
class Fixture:
    asset:int=0
    quote:int=2
    price:int=50000
    lots:int=10
    rate:int=750
    start:int=25001
    cash:int=1000010
    basis:int=900000
    cost:int=200000
    classified:int=0
    mode:int=1
    flip:int=0
    alias:int=0
    sequence:tuple=(2,6,8,9,3,10)
    missing=0

    def line(self):
        fields=list(vars(self).values())
        return " ".join(map(str,fields[:-1]+list(self.sequence)))


class Replay(ck.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real.update({ck.MAIN,ck.SNAPSHOT,0x3c0f670,0x296cfa0,0x282bee0,0x2824790})
        self.memory.statics.update(SLOTS)
        self.slots.update({0x3c0e500:self.outcome,0x3c10000:self.credit_fill})
        self.memory.statics[0x64df4a0]=0x64df4a0
        self.slots[0x64df4a0]=self.free

    def step(self,row):
        if row.va==0x282bee0:
            self.release(self)
        if row.va==0x2824790:
            self.finish(self)
        return super().step(row)

    def free(self,c):
        region=(c.regs[x.RDI],c.regs[x.RSI])
        require(region in self.owned and c.regs[x.RDX]==0,f"deallocation {region}")
        self.owned.remove(region)

    def token(self,c):
        require(c.regs[x.RSI]==ROWS+0x80*self.index,"user row")
        token=c.regs[x.RDX]
        require(token in (1,2),"token")
        self.cell=BALANCES+0x80*self.index+32*(token-1)+8

    def basis(self,i):
        return BALANCES+0x80*i+24

    def charge(self,a,side,mode):
        m=self.memory
        i=USERS.index(m.bytes_at(a+0x128*side+0x100,20))
        first,second=(m.read(a+off,8) for off in (0x250,0x258))
        live=self.basis(i)
        self.trace.extend(["F" if mode is None else "O",side,i,first,second,
            m.read(a+0x260,8),m.read(a+0x268,8),m.read(a+0x284,1),
            m.read(a+0xf8,8),m.read(a+0x220,8),m.read(live,8)])
        # Make the point at which the snapshot is taken observable.
        if mode is not None:
            self.trace.append(mode)
        put(m,live,(m.read(live,8)+(7 if mode is None else 19))&MAX)

    def outcome(self,c):
        require(c.regs[x.RDI]==CH and c.regs[x.R8]==EXCHANGE+0x7d8,"outcome context")
        self.charge(c.regs[x.RCX],c.regs[x.RDX],c.regs[x.RSI])

    def credit_fill(self,c):
        require(c.regs[x.RDI]==CH and c.regs[x.RCX]==EXCHANGE+0x7d8,"credit context")
        self.charge(c.regs[x.RSI],c.regs[x.RDX],None)

    def release(self,c):
        m=c.memory
        a=c.regs[x.RSI]
        require((c.regs[x.RDI],c.regs[x.RDX],c.regs[x.RCX],c.regs[x.R8])==
                (EXCHANGE+0xb9b,CH+0x10,CH,EXCHANGE+0x7c0),"release context")
        tag=m.read(a,8)
        self.trace.extend(["R",tag])
        if tag==1:
            self.trace.extend([m.read(a+0x2a2,1),m.read(a+0x298,8),m.read(a+0x288,8),m.read(a+0x290,8)])
        elif tag==6:
            self.trace.extend([m.read(a+0x258,8),m.read(a+0x260,8)])
        elif tag==9:
            self.trace.append(m.read(a+40,8))
        elif tag in (2,3):
            self.trace.append(m.read(a+8,8))
        self.trace.extend(m.read(self.basis(i),8) for i in range(2))

    def finish(self,c):
        m=c.memory
        a=c.regs[x.RDI]
        require(m.read(a+8,8)==DATA+712*len(self.f.sequence),"exhausted iterator")
        require(m.read(QUEUE+8,8)==8,"empty sentinel")
        self.trace.extend(["D",m.read(QUEUE,8),m.read(QUEUE+16,8)])
        for i in range(2):
            for j in range(2):
                self.trace.extend(m.read(self.basis(i)+32*j+k,8) for k in (-16,-8,0))

    def probe(self,f):
        self.f=f
        self.trace=[]
        self.owned={(DATA,32*712)}
        m=self.memory
        m.reset(0x10000)
        m.put_bytes(STATE,bytes(0xc000))
        put(m,CH+0x10,4,PAIRS,4,3,META,3)
        put(m,PAIRS+32*f.asset,1,f.quote)
        for i,(sz,wei) in enumerate([(8,8),(2,5),(2,4)]):
            m.put_bytes(META+0x158*i+0x48,bytes((sz,wei)))
        put(m,CH+0x298,2,PRICES,1,1)
        put(m,PRICES+16,f.quote,f.rate)
        if f.classified==1:
            put(m,CH+0x210,FIXED,0)
            m.write(FIXED+0x62,2,1)
            put(m,FIXED+8,1)
        if f.classified>=2:
            put(m,CH+0x58,1,INDEX,1)
            put(m,INDEX,0,3 if f.classified==5 else 1,41)
            if f.classified>=3:
                put(m,CH+0xe8,1,SECOND,1)
                put(m,SECOND+0x98,41 if f.classified==3 else 42)
        m.write(EXCHANGE+0xb9a,1,f.mode)
        for i in range(2):
            data=BALANCES+0x80*i
            put(m,ROWS+0x80*i,2,data,0,2)
            put(m,data,1,700,100,f.basis+i,2,701,101,f.cost+i)
        put(m,QUEUE,32,DATA,len(f.sequence))
        for j,code in enumerate(f.sequence):
            k,tag=divmod(code,20)
            a=DATA+712*j
            put(m,a,8 if tag==9 else tag)
            if tag==2:
                put(m,a+8,2)
            elif tag==3:
                put(m,a+8,LIMIT+2)
            elif tag==10:
                put(m,a+8,0,8,0,0,f.asset)
                if f.flip:
                    ring=STATE+0xa800
                    put(m,a+8,5,ring,4,3,f.asset)
                    self.owned.add((ring,240))
                    for h in range(3):
                        at=ring+48*((4+h)%5)
                        ids=STATE+0xaa00+0x40*h
                        put(m,at+24,h+1,ids,h+1)
                        put(m,ids,*range(10,11+h))
                        m.put_bytes(at,USERS[h])
                        self.owned.add((ids,(h+1)*8))
            else:
                b=a+8
                price=(f.price+k)&MAX
                lots=f.lots+k
                put(m,b+0x250,f.asset,price,lots,price*lots&MAX,0)
                m.put_bytes(b+0x278,struct.pack("<III",0xf6401a,25,123456789)+bytes([f.flip]))
                for side in range(2):
                    s=b+0x128*side
                    put(m,s,1,f.start+10*side+k,f.cash+10*side+k)
                    put(m,s+0x38,2)
                    put(m,s+0xc0,LIMIT)
                    put(m,s+0xf8,1000+k+100*side)
                    m.put_bytes(s+0x100,USERS[0 if f.alias else side])
                if tag==6:
                    m.write(a+0x290,1,1)
                    m.write(a+0x2b2,1,1)
                else:
                    put(m,a+0x290,price^13)
                    m.write(a+0x29a,1,tag-8)
                    m.write(a+0x29b,1,1)
        self.run(MAIN,{x.RDI:QUEUE,x.RSI:EXCHANGE})
        require(not self.owned,"unreleased vectors")
        return " ".join(map(str,self.trace))


def cases():
    yield Fixture()
    yield Fixture(classified=1,flip=1,alias=1,asset=3)
    yield Fixture(classified=3,price=0)
    yield Fixture(sequence=())
    yield Fixture(sequence=(3,3))
    yield Fixture(sequence=(8,8,8,9,9),classified=4)
    yield Fixture(sequence=(2,6,9,8,26,28,29,3,10),quote=0)
    yield Fixture(sequence=(8,9),classified=2,mode=255)
    yield Fixture(sequence=(8,9),classified=5,mode=0)
    rng=random.Random(MAIN)
    pick=rng.choice
    for i in range(810):
        seq=[]
        for k in range(rng.randrange(6)):
            seq.extend(20*k+t for t in pick(((6,8,9),(9,8),(8,),(9,),(6,),(8,8,9))))
        if i%3:
            seq=[2]+seq+[3,10]
        yield Fixture(asset=i%4,quote=pick((0,2,2)),price=pick((0,1,50000,MAX,rng.randrange(10**10))),
            lots=pick((0,1,10,rng.randrange(10**9))),rate=pick((0,1,100,750,MAX)),start=rng.randrange(10**8),
            cash=rng.randrange(10**14),basis=pick((0,100000,MAX//100-1,MAX-1)),cost=pick((0,900000,MAX-1)),
            classified=i%6,mode=pick((0,1,2,255)),flip=i//6%2,alias=i//12%2,sequence=tuple(seq))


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
    counts=Counter(v for row in expected for v in row.split() if v in ("O","F","R","D"))
    print(hex(MAIN),len(tasks),"vectors",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),operations=counts,outputs=digest(raw)),{"spot":expected}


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
    tables={}
    for va,targets in [(0x5ec9d0,[0x241a500,0x241a7c6,0x241a642,0x241a6a3,0x241a56c,0x241a821,
                                   0x241a8ea,0x241a6fe,0x241aeb5]),
                       (0x5f6030,[0x282c31f,0x282bf1b,0x282c01c,0x282c053,0x282bf74,0x282c0f5,
                                   0x282c10f])]:
        require([va+v for v in struct.unpack("<%di"%len(targets),blob(image,va,4*len(targets)))]==targets,
                "dispatch table")
        tables[hex(va)]=[hex(v) for v in targets]
    edges=[]
    sites=[(0x22e8390,0x22e9c53,MAIN),(0x2c22790,0x2c23222,MAIN),
           (0x2c26ca0,0x2c27f42,MAIN)]
    sites.extend((MAIN,pc,dest) for pc,dest in [
        (0x241a98c,0x64e4ee0),(0x241a9c0,0x64e5b58),(0x241aa4a,0x296cfa0),
        (0x241aaba,0x296cfa0),(0x241abca,0x64e5b60),(0x241acaf,0x64e5b68),
        (0x241accf,0x64e5b70),(0x241ae83,0x282bee0),(0x241af28,0x2824790)])
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"spot edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(tables=tables,edges=edges,slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x241a3df,0,0,1),(0x241a3f7,3,0,1),(0x241a511,0,0x84,0x8c),(0x241a613,0,6,2),
        (0x241a80a,4,3,2),(0x241a8ef,0,0xc2,0xc1),(0x241a945,0,0xb8,0xb0),
        (0x241a968,0,0x45,0x44),(0x241a99a,1,0x74,0x75),(0x241a9a7,7,0x9a,0x9b),
        (0x241a9e7,2,0x84,0x85),(0x241a9f5,1,0xc8,0xd0),(0x241ab22,0,2,1),
        (0x241ab5a,1,0xb0,0xb8),(0x241ab67,0,0xb8,0xb0),(0x241acbc,0,0x54,0x44),
        (0x241adda,1,0x50,0x48),(0x241ade7,0,0x48,0x50),(0x241adf4,1,0x58,0x48),
        (0x241ae19,0,5,6),(0x241aed4,0,9,2),(0x3c0f701,1,1,0),
        (0x3c0f725,7,0x85,0x84),(0x3c0f788,7,1,0),(0x296d008,0,0xf8,0xd8)]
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
    print(TARGET,len(expected["spot"]),"spot event vectors,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
