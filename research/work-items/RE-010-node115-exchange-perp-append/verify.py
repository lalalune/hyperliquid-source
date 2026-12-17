"""RE-010. Perpetual book insertion after resting reservation on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-fill-margin"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-append"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,av.LIMIT
MAIN,START,END=0x23ebea0,0x23ee035,0x23eec5e
LINK,COUNT,PREP=0x23cd2d0,0x23fcb20,0x23fea20
REAL={LINK,COUNT,PREP,0x2dbd590,0x24c4910,0x262dc90,0x2daee20,0x24cacc0,
      0x24bd180,0x24dfc10,0x24c43b0}
BOOK,LEVEL,SLAB,STATUS,RECORD,RING,PRIORITY,OPEN,USER,CLOCK=[STATE+i*0x3000 for i in range(1,11)]
ADDRESS=bytes(range(20))
SLOTS={0x64e5a88:0x434ddd0,0x64e4ea8:0x4524e40,0x64df508:0x64df508,0x64df568:0x64df568}


@dataclass(frozen=True)
class Fixture:
    side:int=1
    price:int=50000
    asset:int=10001
    opened:int=12
    reuse:int=0
    cloids:int=0
    reduce:int=0
    bids:tuple=(0,0,0)
    ids:tuple=()
    lots:int=4
    original:int=10

    def oid(self,i):
        return self.ids[i] if self.ids else 100+i

    def line(self):
        values=[self.side,self.price,self.asset,self.opened,self.reuse,self.cloids,self.reduce,
                self.lots,self.original,len(self.bids)]
        for i,bid in enumerate(self.bids):
            values.extend((bid,self.oid(i)))
        return " ".join(map(str,values))


class End(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        # x86_115.decode handles predicate 0 only. Bind the two
        # scalar predicate-5 encodings reached on a fresh priority ring.
        for pc,dst,src in [(0x23feb23,2,0),(0x23feb30,0,1)]:
            require(self.read_code(pc,5)==bytes([0xf2,15,0xc2,0xc0+8*dst+src,5]),"cmpnltsd")
            self.cache[pc]=x.Insn(pc,5,"cmpnltsd",("x",dst),("x",src))
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.memory.statics[0x64e1890]=0x63efe40
        self.slots={0x64df508:self.copy,0x64df568:self.copy,0x434ddd0:self.cloid,0x4524e40:self.warn}
        self.slots[0x63efe40]=self.round
        self.calls={0x2db9e30:self.level,0x2a8d340:self.link,0x2dbb380:lambda c:None,
                    0x2422cd0:self.user,0x243d260:self.listed,0x2b6e540:lambda c:None,
                    0x26fe6d0:lambda c:None,0x26f6bd0:self.account,0x24c4420:self.reduce}

    def round(self,c):
        require(x.to_float(c.xmm[0]&MAX)==120000.,"integral window")
        c.xmm_result=x.to_bits(120000.)

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def warn(self,c):
        self.logs+=1

    def level(self,c):
        require(c.regs[x.RSI]==BOOK+0xa8+self.f.side*32,"map")
        require(c.regs[x.RDX]==(self.f.price*(2*self.f.side-1))&MAX,"level key")
        put(c.memory,c.regs[x.RDI],1,LEVEL,0,0)

    def link(self,c):
        require(c.regs[x.RDI]==BOOK,"book")
        self.ids[c.regs[x.RSI]]=c.regs[x.RDX]

    def cloid(self,c):
        require(c.regs[x.RDI]==BOOK+0x38 and c.memory.bytes_at(c.regs[x.RSI],20)==ADDRESS,"cloid")
        self.clients[c.regs[x.RDX]]=c.memory.bytes_at(c.regs[x.RCX],16)

    def user(self,c):
        c.regs[x.RAX]=USER

    def listed(self,c):
        require(c.regs[x.RDI]==USER+0x40,"slot set")
        self.slots_seen.add(c.regs[x.RSI])

    def account(self,c):
        c.regs[x.RAX]=OPEN

    def reduce(self,c):
        self.reduced.add(c.regs[x.RSI])

    def step(self,row):
        if row.op=="cmpnltsd":
            left,right=[x.to_float(self.low(v)) for v in (row.a,row.b)]
            self.set_low(row.a[1],0 if left<right else MAX)
            return row.next
        if row.va==START:
            f,m,r,i=self.f,self.memory,self.regs,self.i
            s=r[x.RSP]-0x1100
            r[x.RSP]=s
            put(m,s+0x10,0,BOOK,x.to_bits(120.),STATE)
            m.write(s+0x50,1,(f.reduce>>i)&1)
            put(m,s+0x68,0)
            m.write(s+0x74,4,f.bids[i])
            put(m,s+0x80,f.oid(i),(f.cloids>>i)&1)
            put(m,s+0xa0,f.original+i,int(f.bids[i]!=0))
            put(m,s+0xe8,BOOK+0x118)
            put(m,s+0x108,CLOCK)
            m.put_bytes(s+0x230,ADDRESS)
            put(m,s+0x6d0,0)
            m.put_bytes(s+0x7b0,bytes(0xb8))
            put(m,s+0x7f8,1)
            put(m,s+0x840,f.price,60000)
            m.write(s+0x850,1,(f.reduce>>i)&1)
            m.write(s+0x851,1,(f.cloids>>i)&1)
            for pos in [s+0x852,s+0xcc0]:
                m.put_bytes(pos,bytes([i+1])*16)
            m.write(s+0x862,1,f.side)
            put(m,s+0xf80,STATUS)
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
            b=RECORD+i*696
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
    yield Fixture(side=0,asset=0,opened=MAX,cloids=7,reduce=5)
    yield Fixture(bids=(1,),reuse=1,cloids=1)
    yield Fixture(bids=(1000,1,2,5,8,4,6,2))
    yield Fixture(bids=(0,0,0),ids=(7,3,2),lots=MAX//2,original=MAX//2)
    rng=random.Random(START)
    pick=rng.choice
    for _ in range(619):
        depth=rng.randint(1,10)
        lots=pick([1,3,100,MAX//4,rng.randint(1,100000)])
        yield Fixture(side=rng.randrange(2),price=pick([1,50000,10**15,rng.randint(1,10**9)]),
                      asset=pick([0,1,10000,10001]),opened=pick([0,33,MAX,MAX-2]),
                      reuse=rng.randrange(2),cloids=rng.randrange(1<<depth),reduce=rng.randrange(1<<depth),
                      bids=tuple(pick([0,0,0,1,2,9,1<<31,0xffffffff,rng.randint(1,10000)]) for j in range(depth)),
                      ids=tuple(rng.sample(range(10,9000),depth)),lots=lots,original=lots+rng.randrange(51))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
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
    (OUT/"perp.target").write_bytes(raw)
    functions={}
    require(REAL<=cpu.seen,"missing insert helper")
    for addr in sorted({MAIN}|REAL):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),dict(counts),flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                counts=dict(counts),cases=len(tasks),outputs=digest(raw)),{"perp":replies}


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
        (MAIN,0x23ee281,0x2db9e30),(MAIN,0x23ee8fd,PREP),
        (MAIN,0x23ee95f,0x2dbd590),(MAIN,0x23ee96c,0x262dc90),
        (MAIN,0x23ee9ca,LINK),(MAIN,0x23eea45,LINK),(MAIN,0x23eea6a,0x2daee20),
        (MAIN,0x23eeaba,0x24c43b0),(MAIN,0x23eead7,0x2a8d340),
        (MAIN,0x23eeb2a,0x64e5a88),(MAIN,0x23eeb94,0x243d260),
        (MAIN,0x23eebce,COUNT),(MAIN,0x23eec37,0x24c4420),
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
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23ee1f4,0,0xa0,0x80),(0x23ee204,0,0x80,0xa0),
        (0x23ee915,1,1,0),(0x23ee9d7,1,0x85,0x84),
        (0x23eeae3,3,1,0),(0x23eebd7,3,0,1),
        (0x23fcbe7,3,0x44,0x45),(0x23fcbdd,0,0xc2,0xca),
        (0x23cd308,0,1,0x29),(0x23cd36c,1,0xf0,0xe0),
        (0x23cd412,0,0x58,0x50),(0x23cd417,0,0x60,0x50),
        (0x23cd433,0,2,3),(0x23cd556,1,8,0x18),(0x23cd602,0,0x18,8),
        (0x23cd60b,0,1,0x29),(0x23cd619,0,0xc0,0xc8),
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
    print(TARGET,len(expected["perp"]),"perpetual insertion sequences,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
