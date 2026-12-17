"""RE-010. Spot crossing iterator through the last selected maker on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-fill"/"verify.py"
spec=importlib.util.spec_from_file_location("spot_fills",SOURCE)
cc=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=cc
spec.loader.exec_module(cc)
p,x,ROOT,WORK,OUT=cc.p,cc.x,cc.ROOT,cc.WORK,cc.WORK/"spot-sweep"
require,digest,blob,put=cc.require,cc.digest,cc.blob,cc.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==cc.TARGET,"node #115")
cb=cc.cb
CH,CORE,STATE,LIMIT,USERS,BOOK=cc.CH,cc.CORE,cc.STATE,cc.LIMIT,cc.USERS,cc.BOOK
MAIN,TIMED=cc.MAIN,0x5905cf0
VARIANTS={MAIN:(0x23f153b,0x23f16c4,0x23f179f,0x23f2b2a,0x23f35b6),
    TIMED:(0x5906871,0x59069f7,0x5906ad0,0x5907b8b,0x59095f5),
    0x590da50:(0x590e5d1,0x590e757,0x590e830,0x590f8eb,0x5911355)}
SLOTS={**cc.SLOTS,0x64e5ae0:0x3c0fe80}
REAL=cc.REAL|{0x3c0fe80,0x25da200,0x5192240,0x2d55a60,0x262dea0,0x4da39a0,0x4e199f0}
LEVEL,SLAB,DIFF,RECORD,STATUS,CANCEL,LIST,IDS,FILLED=(
    STATE+i for i in (0x7100,0x8000,0x9000,0x9100,0xb000,0xb200,0xb400,0xb500,0xc000))


@dataclass(frozen=True)
class Fixture:
    side:int=0
    depth:int=3
    start:int=100000000
    step:int=20000000
    limit:int=160000000
    lots:int=22
    capacity:int=10000000000
    own:int=0
    sizes:tuple=(4,2,3,8,5,1)
    tracked:int=0
    immediate:int=0
    layout:int=0
    rates:int=0

    def line(self):
        return " ".join(map(str,[self.side,self.depth,self.start,self.step,self.limit,self.lots,
            self.capacity,self.own,*self.sizes,self.tracked,self.immediate,self.layout,self.rates]))

    def price(self,i):
        return self.start+(1-2*self.side)*i*self.step


class Replay(cc.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.calls.update({0x2db9060:self.key,0x4dcc420:self.key,0x2421970:self.ids,0x4da66e0:self.ids})
        self.step_limit=800000

    def key(self,c):
        require(c.memory.bytes_at(c.regs[x.RDX],20)==USERS[self.task.side],"self trade")

    def ids(self,c):
        c.regs[x.RAX]=LIST

    def run(self,entry,args,stack=()):
        require(entry==cb.MAIN,"settlement fixture")
        f,m=self.task,self.memory
        self.timed=self.entry!=MAIN
        self.start,self.loop,self.maker,self.finish,self.failed=VARIANTS[self.entry]
        self.vec=0x110 if self.timed else 0x140
        self.trace=[]
        self.base=None
        self.fees=CORE+(0x1348 if self.entry==0x590da50 else 0x7d8)
        m.copy(self.fees,cb.TRACKER,0x188)
        m.write(CORE+(0x170a if self.entry==0x590da50 else 0xb9a),1,1)
        m.put_bytes(CORE+0x60,struct.pack("<III",*cc.STAMP))
        m.put_bytes(cb.META+0x48,bytes((8,8)))
        put(m,CH+0x370,4,cb.ROWS,4)
        m.put_bytes(LEVEL,bytes(0x6000))
        put(m,BOOK+0x80,6,SLAB,2*f.depth,6,2*f.depth)
        put(m,BOOK+0x110,0,sum(f.sizes[:2*f.depth]))
        self.half=BOOK+0xa8+32*(1-f.side)
        if f.layout==2:
            put(m,self.half,LIMIT,LEVEL if f.depth else 0,0,f.depth)
            m.write(LEVEL+0x5e2,2,f.depth)
        else:
            put(m,self.half,4,LEVEL,3*f.layout,f.depth)
        self.levels=[]
        for i in range(f.depth):
            if f.layout==2:
                key,level=LEVEL+0x588+i*8,LEVEL+i*128
            else:
                key=LEVEL+136*((3*f.layout+i)%4)
                level=key+8
            self.levels.append(level)
            put(m,key,(1-2*f.side)*f.price(i))
            put(m,level,1,2*i,1,2*i+1)
            put(m,level+0x70,sum(f.sizes[i*2:i*2+2]))
            for k in (2*i,2*i+1):
                slot=SLAB+k*0x110
                put(m,slot+0x10,int(k%2==0),k+1)
                put(m,slot+0x78,LIMIT,8,0)
                put(m,slot+0xb0,f.price(i))
                put(m,slot+0xe0,f.sizes[k],f.sizes[k],81-k)
                m.write(slot+0xd2,1,1-f.side)
                m.put_bytes(slot+0xf8,USERS[f.side if f.own>>k&1 else 1-f.side])
        put(m,LIST,6,IDS,0)
        put(m,DIFF,6,RECORD,0)
        try:
            x.Machine.run(self,self.start,{x.R12:self.half,x.R13:BOOK})
        except cc.Stop:
            return
        raise ValueError("no stop")

    def step(self,row):
        m,r,f=self.memory,self.regs,self.task
        if row.va==self.start:
            r[x.RSP]=s=r[x.RSP]-0x1700
            self.base=s
            taker=s+(0x570 if self.timed else 0x700)
            m.put_bytes(taker,USERS[f.side]+bytes([f.side,0])+bytes(16))
            if self.timed:
                m.put_bytes(s+0x1b0,USERS[f.side])
            else:
                r[x.R13]=taker
                put(m,s+0x28,BOOK)
            for a,b,v in [(0x38,0x18,CORE),(0x48,0x90,CH),(0x1e0,0xd0,0),
                          (0x80,0x28,f.limit),
                          (0x40,0x58,f.immediate),(0x50,0x20,f.side),(0x60,0x78,f.lots),
                          (0x238,0x1e8,CH+0x10),(0x6f8,0x568,99),(0x6e8,0x558,0),
                          (0x6a0,0x510,0),(0x6a8,0x518,0),(0x1530,0x14d0,DIFF)]:
                put(m,s+(b if self.timed else a),v)
            put(m,taker-0x50,LIMIT,8,0)
        if row.va==self.loop and not self.trace:
            put(m,self.base+self.vec,6,STATUS,0,6,FILLED,0,6,CANCEL,0)
        if row.va==0x3c0fe80:
            self.trace.append("p"+str(r[x.R8]))
        if row.va==self.maker:
            addr=r[x.RBP if self.timed else x.RCX]
            self.trace.append("m"+str(m.read(addr+0xf0,8)))
        if row.va==self.failed:
            self.fields=[m.read(self.base+(0xe8 if self.timed else 0x118),8)]
            raise cc.Stop
        if row.va==self.finish:
            s=self.base+self.vec
            self.fields=[0,m.read(s+0x90,1),m.read(s+0x68,8),m.read(s+0x70,8),
                         m.read(BOOK+0x108,8),m.read(BOOK+0x118,8)]
            self.fields.extend(m.read(SLAB+k*0x110+0xe0,8) for k in range(2*f.depth))
            self.fields.extend(m.read(level+0x70,8) for level in self.levels)
            n=m.read(s+0x28,8)
            require(m.read(DIFF+16,8)==n,"changes")
            self.fields.append(n)
            for i in range(n):
                at=FILLED+i*0x288
                self.fields.extend([m.read(at+(1-f.side)*0x128+0xf8,8),m.read(at+0x250,8),
                                    m.read(at+0x260,8),m.read(at+f.side*0x128+8,8),m.read(at+f.side*0x128+16,8)])
            for at,size,count,off in [(STATUS,32,0x10,28),(CANCEL,40,0x40,32)]:
                n=m.read(s+count,8)
                self.fields.append(n)
                for i in range(n):
                    self.fields.extend([m.read(at+i*size,8),m.read(at+i*size+off,1)])
            n=m.read(LIST+16,8)
            self.fields.extend([n,*[m.read(IDS+8*i,8) for i in range(n)]])
            raise cc.Stop
        return x.Machine.step(self,row)

    def probe(self,f,entry=MAIN):
        self.entry,self.task=entry,f
        base=cc.Fixture(side=f.side,tracked=f.tracked,start=0,
            cross=0.00045 if f.rates else 0.,add=0.0001 if f.rates else 0.,
            bid=10**14 if f.side else f.capacity+17,ask=f.capacity+17 if f.side else 10**12,
            held=10**13 if f.side else 17,locked=17 if f.side else 10**11)
        balances=cb.Replay.probe(self,base).split()
        return " ".join(map(str,self.fields+balances[4:12]+balances[20:22]))


def cases():
    yield Fixture()
    yield Fixture(layout=1,own=5)
    yield Fixture(layout=2,tracked=1)
    yield Fixture(tracked=1,start=120000001)
    yield Fixture(capacity=0)
    yield Fixture(side=1,limit=60000000,layout=2,rates=1)
    yield Fixture(lots=4)
    yield Fixture(own=63)
    yield Fixture(depth=0)
    yield Fixture(limit=100000000)
    yield Fixture(capacity=200000000)
    yield Fixture(lots=50,immediate=1)
    yield Fixture(side=1,limit=50000000,tracked=1)
    yield Fixture(lots=50)
    yield Fixture(limit=99999999)
    yield Fixture(side=1,limit=100000001)


    yield Fixture(own=1,lots=2,capacity=0)
    yield Fixture(own=63,immediate=1)
    yield Fixture(side=1,tracked=1,start=79999999,limit=30000000)
    yield Fixture(side=1,tracked=1,start=80000000,limit=30000000)
    rng=random.Random(0x23f16c4)
    pick=rng.choice
    for i in range(480):
        side=i%2
        start=pick([79999999,80000000,90000000,100000000,120000000,120000001])
        step=pick([1,1000000,10000000,20000000])
        limit=start+(1-2*side)*pick([-1,0,step-1,step,2*step-1,2*step+1])
        sizes=tuple(rng.randrange(1,101) for _ in range(6))
        lots=pick([1,sizes[0],sum(sizes[:2]),sum(sizes),10000,rng.randrange(1,401)])
        cost=1000 if side else start
        cap=pick([0,cost-1,cost,cost*sizes[0],cost*sum(sizes[:2]),10**12,
                  cost*rng.randrange(1,401)+rng.randrange(cost)])
        yield Fixture(side=side,depth=pick([0,1,2,3,3,3]),start=start,step=step,limit=limit,
            lots=lots,capacity=cap,own=pick([0,0,1,3,63,rng.randrange(64)]),sizes=sizes,
            tracked=i//2%2,immediate=i//4%2,layout=i%3,rates=i//8%2)


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    replay=Replay(image)
    variants={}
    for entry in VARIANTS:
        rows,log=[],[]
        for i,f in enumerate(tasks):
            try:
                rows.append(replay.probe(f,entry))
                log.append(" ".join(replay.trace))
            except Exception:
                print(hex(entry),i,f,replay.trace)
                raise
        raw="".join(row+"\n" for row in rows).encode()
        trace="".join(row+"\n" for row in log).encode()
        (OUT/f"spot-{entry:x}.target").write_bytes(raw)
        (OUT/f"spot-{entry:x}.trace").write_bytes(trace)
        variants[hex(entry)]=dict(outputs=digest(raw),trace=digest(trace))
        if entry==MAIN:
            expected,visits=rows,log
            (OUT/"spot.target").write_bytes(raw)
        else:
            for i,row in enumerate(rows):
                require(row==expected[i] and log[i]==visits[i],f"{entry:#x} {i}: {row} vs {expected[i]}")
    functions={}
    for addr in sorted((replay.real & replay.cache.keys())|set(VARIANTS)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    counts=Counter(row.split()[0] for row in expected)
    print(hex(MAIN),len(tasks),"decisions",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),variants=variants,decisions=counts,outputs=digest(raw),
                prices=trace.count(b"p"),makers=trace.count(b"m")),{"spot":expected}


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
    for entry in VARIANTS:
        for a,b,dest in [
            (0x23f1605,0x5906934,0x2d55a60 if entry==MAIN else 0x4da39a0),
            (0x23f16cc,0x59069ff,0x262dea0 if entry==MAIN else 0x4e199f0),
            (0x23f174b,0x5906a79,0x64e5ae0),
            (0x23f205a,0x5907364,0x64e5af8),(0x23f2089,0x5907396,0x64e5b00),
            (0x23f20f0,0x59073fe,0x25da200 if entry==MAIN else 0x5192240)]:
            pc=a if entry==MAIN else entry+b-TIMED
            n=6 if dest in SLOTS else 5
            raw=blob(image,pc,n)
            require(image.fde(pc)[0]==entry and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                    and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"sweep call {pc:#x}")
            edges.append([hex(entry),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    table=0x5ec7ac
    raw=blob(image,table,20)
    require([table+v for v in struct.unpack("<5i",raw)]==
            [0x23f0f92,0x23f0f78,0x23f0fec,0x23f0f78,0x23f0f78],"tif")
    return dict(edges=edges,slots={hex(k):hex(v) for k,v in SLOTS.items()},tif=[hex(table),raw.hex()])


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    for entry in VARIANTS:
        for a,b,i,old,new in [
            (0x23f1540,0x5906876,13,1,0),(0x23f16fb,0x5906a2b,0,0x93,0x92),
            (0x23f16f8,0x5906a28,9,0x95,0x94),(0x23f1754,0x5906a82,0,0x84,0x85),
            (0x23f27f7,0x5907822,4,0x85,0x84),(0x23f280e,0x5907841,0,0x84,0x85),
            (0x23f2821,0x5907852,0,0x85,0x84),(0x23f2a14,0x59079f9,10,0x84,0x85),
            (0x23f2a44,0x5907a53,6,0,1),(0x23f33ee,0x59084aa,2,0x84,0x85),
            (0x23f33fa,0x59084b6,2,0,1),(0x23f3489,0x59085ba,3,19,18)]:
            pc=a if entry==MAIN else entry+b-TIMED
            require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
            changed=Replay(image,{pc:new}).probe(tasks[i],entry)
            require(changed!=outputs[i],f"undetected {pc:#x} {i} {changed}")
            records.append(dict(entry=hex(entry),at=hex(pc),index=i,original=old,replacement=new,before=outputs[i],after=changed))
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
    print(TARGET,len(expected["spot"]),"spot sweeps per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
