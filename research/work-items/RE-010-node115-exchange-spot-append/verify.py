"""RE-010. Spot book insertion after resting reservation on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-append"/"verify.py"
spec=importlib.util.spec_from_file_location("perp_append",SOURCE)
bd=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=bd
spec.loader.exec_module(bd)
p,x,ROOT,WORK,OUT=bd.p,bd.x,bd.ROOT,bd.WORK,bd.WORK/"spot-append"
require,digest,blob,put=bd.require,bd.digest,bd.blob,bd.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==bd.TARGET,"node #115")
STATE,MAX,LIMIT=bd.STATE,bd.MAX,bd.LIMIT
MAIN,START,END=0x23f0a80,0x23f30b3,0x23f3ceb
LINK,COUNT,PREP=0x23cd700,bd.COUNT,bd.PREP
REAL=(bd.REAL-{bd.LINK})|{LINK}
BOOK,LEVEL,SLAB,STATUS,RECORD,RING,PRIORITY,OPEN,USER,CLOCK=[
    bd.BOOK,bd.LEVEL,bd.SLAB,bd.STATUS,bd.RECORD,bd.RING,bd.PRIORITY,bd.OPEN,bd.USER,bd.CLOCK]
ADDRESS,Fixture,End=bd.ADDRESS,bd.Fixture,bd.End


class Replay(bd.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.calls.update({0x2db1040:self.level,0x2db8ce0:self.user_key,0x2423360:self.user})

    def user_key(self,c):
        require(c.regs[x.RSI]==BOOK+0xe8 and c.memory.bytes_at(c.regs[x.RDX],20)==ADDRESS,"user index")

    def step(self,row):
        if row.va==START:
            f,m,r,i=self.f,self.memory,self.regs,self.i
            s=r[x.RSP]-0x1600
            r[x.RSP]=s
            r[x.R14]=f.lots+i
            r[x.RBX]=0
            client=(f.cloids>>i)&1
            put(m,s+0x28,BOOK,client,STATE)
            m.write(s+0x50,1,0)
            put(m,s+0x60,f.original+i)
            m.write(s+0x6c,4,f.bids[i])
            put(m,s+0x70,f.oid(i),int(f.bids[i]!=0))
            put(m,s+0xb8,CLOCK)
            put(m,s+0x220,BOOK+0x118)
            m.put_bytes(s+0x580,ADDRESS)
            put(m,s+0x5e8,0)
            m.put_bytes(s+0xf20,bytes(0xb8))
            put(m,s+0xf68,1)
            put(m,s+0xfb0,f.price,60000)
            m.write(s+0xfc1,1,client)
            for pos in [s+0xfc2,s+0x11d0]:
                m.put_bytes(pos,bytes([i+1])*16)
            m.write(s+0xfd2,1,f.side)
            put(m,s+0x1530,STATUS)
        if row.va==END:
            raise End
        return super().step(row)

    def probe(self,f):
        self.f=f
        self.ids={}
        self.clients={}
        self.slots_seen=set()
        self.reduced=set()
        self.logs=0
        m=self.memory
        m.reset(0x21000)
        m.put_bytes(STATE,bytes(0x21000))
        put(m,BOOK+0x80,12,SLAB,2*f.reuse,0,f.reuse)
        if f.reuse:
            put(m,SLAB,2,2)
            put(m,SLAB+0x110,2,0)
        put(m,BOOK+0x110,f.asset,0)
        put(m,STATUS,12,RECORD,0)
        put(m,LEVEL+0x30,12,RING,0,0,12,PRIORITY,0,0)
        put(m,OPEN+0x20,f.opened)
        put(m,CLOCK,0xf6401a+(60<<32),0)
        put(m,STATE+0xa58,x.to_bits(120.))
        for i in range(len(f.bids)):
            self.i=i
            try:
                self.run(START,{x.RBP:f.lots+i})
            except End:
                continue
            raise ValueError("no insertion")
        row=[m.read(BOOK+0x118,8),m.read(LEVEL+0x70,8),m.read(LEVEL+0x78,8),
             m.read(OPEN+0x20,8),self.logs]
        for i in range(len(f.bids)):
            key=f.oid(i)
            idx=self.ids[key]
            a=SLAB+idx*0x110
            b=RECORD+i*712
            before=m.read(b+8,8)
            row.extend([int(idx in self.slots_seen),int(key in self.reduced),
                        int.from_bytes(self.clients.get(key,b""),"little"),
                        m.read(a+0xe0,8),m.read(a+0xe8,8),m.read(a+0xc0,1),
                        m.read(a+0xd8,4),m.read(a+0xdc,4),m.read(a+0xb8,8)])
            for off in (0,16):
                row.append(m.read(a+off+8,8)+1 if m.read(a+off,8) else 0)
            row.extend([m.read(b,8),before,m.read(b+16,8) if before else 0,m.bytes_at(b+24,53).hex()])
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(bids=(0,1,2,0,1))
    yield Fixture(bids=(9,1,5,5,0),ids=(102,101,99,98,104),reuse=1)
    yield Fixture(side=0,asset=0,opened=MAX,cloids=7,reduce=0)
    yield Fixture(bids=(1,),reuse=1,cloids=1)
    yield Fixture(bids=(1000,1,2,5,8,4,6,2))
    yield Fixture(bids=(0,0,0),ids=(7,3,2),lots=MAX//2,original=MAX//2)
    rng=random.Random(START)
    pick=rng.choice
    for _ in range(729):
        depth=rng.randint(1,10)
        lots=pick([1,3,100,MAX//4,rng.randint(1,100000)])
        yield Fixture(side=rng.randrange(2),price=pick([1,50000,10**15,rng.randint(1,10**9)]),
                      asset=pick([0,1,41,10101]),opened=pick([0,33,MAX,MAX-2]),
                      reuse=rng.randrange(2),cloids=rng.randrange(1<<depth),reduce=0,
                      bids=tuple(pick([0,0,0,1,2,9,1<<31,0xffffffff,rng.randint(1,10000)]) for j in range(depth)),
                      ids=tuple(rng.sample(range(10,9000),depth)),lots=lots,original=lots+rng.randrange(51))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    counts=Counter()
    for i,f in enumerate(tasks):
        try:
            row=cpu.probe(f)
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
        replies.append(row)
        counts["insertions"]+=len(f.bids)
        counts["priority"]+=sum(v!=0 for v in f.bids)
        counts["before"]+=sum(int(v) for v in row.split()[17::15])
        counts["clients"]+=len(cpu.clients)
        counts["reuse"]+=min(len(f.bids),2*f.reuse)
        counts["diagnostics"]+=cpu.logs
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    require(REAL<=cpu.seen,"missing insert helper")
    for addr in sorted({MAIN}|REAL):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),dict(counts),flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                counts=dict(counts),cases=len(tasks),outputs=digest(raw)),{"spot":replies}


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
    require(rel[0x64e5a88]==0x434ddd0 and rel[0x64e1890]==0x63efe40,"slots")
    sites=[
        (MAIN,0x23f308e,0x64e5b10),(MAIN,0x23f32f5,0x2db1040),(MAIN,0x23f39be,PREP),
        (MAIN,0x23f3a15,0x2dbd590),(MAIN,0x23f3a22,0x262dc90),
        (MAIN,0x23f3a7a,LINK),(MAIN,0x23f3af1,LINK),(MAIN,0x23f3b18,0x2daee20),
        (MAIN,0x23f3b65,0x24c43b0),(MAIN,0x23f3b78,0x2a8d340),
        (MAIN,0x23f3bc0,0x64e5a88),(MAIN,0x23f3c03,0x2db8ce0),
        (MAIN,0x23f3c13,0x2423360),(MAIN,0x23f3c25,0x243d260),(MAIN,0x23f3c62,COUNT),
        (COUNT,0x23fcbd2,0x26f6bd0),(0x2dbd590,0x2dbd6a2,0x24c4910),
        (0x2daee20,0x2daefc0,0x24cacc0),(0x2daee20,0x2daf0af,0x24bd180),
        (0x24bd180,0x24bd1f1,0x24dfc10),(0x24bd180,0x24bd222,0x24dfc10),
    ]
    edges=[]
    for parent,pc,dest in sites:
        n=6 if dest in rel else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return {"edges":edges}


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x23f326a,0,0x20,0x28),(0x23f3277,0,0x28,0x20),
        (0x23f39ce,1,1,0),(0x23f3a86,1,0x75,0x74),(0x23f3b81,3,1,0),
        (0x23fcbe7,3,0x44,0x45),(0x23fcbdd,0,0xc2,0xca),
        (0x23cd728,0,0xe0,0xe8),(0x23cd79c,1,0xf0,0xe0),
        (0x23cd842,0,0x58,0x50),(0x23cd847,0,0x60,0x50),
        (0x23cd863,0,2,3),(0x23cda32,0,0x18,0x8),
        (0x23cda49,0,0xc0,0xc8),
        (0x24c4a70,1,0x96,0x97),(0x24c4a39,1,0x97,0x96),(0x24c4a43,5,0x97,0x96),
        (0x24c4a66,1,0x96,0x97),(0x24c4955,5,0x96,0x97),(0x24c495e,2,0x96,0x97),
    ]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {pc:#x} {i}")
        records.append(dict(at=hex(pc),index=i,original=old,replacement=new,
                            differences=[[j,a,b] for j,(a,b) in enumerate(zip(outputs[i].split(),changed.split(),strict=True))
                                         if a!=b]))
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
    print(TARGET,len(expected["spot"]),"spot insertion sequences,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
