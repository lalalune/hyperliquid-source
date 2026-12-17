"""RE-010. Two user sets produced by perpetual fills on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-fill-margin"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-fill-effects"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,av.LIMIT
MAIN=0x23ebea0
START,STOP=0x23ed27a,0x23ed5c9
REST,END=0x23eec3c,0x23eec5e
TRANSITION,INSERT,LEAF,ADD=0x22f6d50,0x26dc590,0x1c64f90,0x243cc80
REAL={TRANSITION,INSERT,LEAF,ADD}
SLOTS={0x64df480:0x6355830,0x64e4ea8:0x4524e40,0x64df508:0x64df508,
       0x64df568:0x64df568,0x64dfb50:0x64dfb50}


class Done(Exception):
    pass


class Invalid(Exception):
    pass


def address(i):
    return bytes([i//10])+bytes(18)+bytes([i%10])


@dataclass(frozen=True)
class Fixture:
    # Bid user, ask user, starting signed positions, executed lots.
    fills:tuple=((3,1,-10,10,10),)
    rest:int=-1

    def line(self):
        return " ".join(map(str,[self.rest,len(self.fills),*[v for f in self.fills for v in f]]))


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.slots={0x6355830:self.alloc,0x4524e40:self.log,0x64df508:self.copy,
                    0x64df568:self.copy,0x64dfb50:self.compare}

    def alloc(self,c):
        n=c.regs[x.RDI]
        require(n in (0xe8,0x148),"tree allocation "+hex(n))
        c.regs[x.RAX]=self.top
        self.top+=n
        require(self.top<STATE+0xf000,"tree capacity")

    def log(self,c):
        require(c.regs[x.RSI]==0x6482770,"signed overflow")
        self.reports+=1

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def compare(self,c):
        left,right,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(n==20,"address")
        a,b=(c.memory.bytes_at(k,n) for k in (left,right))
        c.regs[x.RAX]=((a>b)-(a<b))&MAX

    def step(self,row):
        m,r=self.memory,self.regs
        if row.va in (START,REST):
            s=r[x.RSP]-0x1100
            r[x.RSP]=self.base=s
            if self.first:
                self.first=False
                m.put_bytes(s,bytes(0x1000))
                put(m,s+0x150,1)
            if row.va==START:
                bid,ask,before,other,lots=self.fill
                for a,i,pos in ((s+0xcd0,bid,before),(s+0xdf0,ask,other)):
                    put(m,a,1,pos)
                    m.put_bytes(a+0xf8,address(i))
                put(m,s+0xf20,lots)
            else:
                m.put_bytes(s+0x6d0,m.bytes_at(s+0x150,32))
                m.put_bytes(s+0x230,address(self.rest))
        if row.va in (STOP,END):
            raise Done
        if row.va==0x22f71ad:
            raise Invalid
        return super().step(row)

    def extract(self,desc):
        m=self.memory
        root,h,n=(m.read(desc+i*8,8) for i in range(3))
        def walk(at,height):
            count=m.read(at+0xe6,2)
            require(count<=11 and height<5,"tree height")
            for i in range(count+1):
                if height:
                    yield from walk(m.read(at+0xe8+i*8,8),height-1)
                if i<count:
                    yield m.bytes_at(at+8+i*20,20).hex()
        rows=list(walk(root,h)) if root else []
        require(len(rows)==n,"set count")
        self.height=max(self.height,h if root else 0)
        return [n,*rows]

    def probe(self,f):
        self.memory.reset(0x10000)
        self.top=STATE
        self.first=True
        self.reports=0
        self.height=0
        self.rest=f.rest
        for self.fill in f.fills:
            try:
                self.run(START,{})
            except Invalid:
                return "invalid"
            except Done:
                pass
            else:
                raise ValueError("missing transition join")
        if f.rest>=0:
            try:
                self.run(REST,{})
            except Done:
                pass
        broad=self.extract(self.base+(0x6d8 if f.rest>=0 else 0x158))
        sign=self.extract(self.base+0x1e8)
        return " ".join(map(str,[self.reports,*broad,*sign]))


def cases():
    yield Fixture()
    yield Fixture(((3,1,-11,11,10),))
    yield Fixture(((3,1,-9,9,10),),2)
    yield Fixture(((3,1,0,0,10),),3)
    yield Fixture(((3,1,LIMIT-1,-LIMIT,10),))
    yield Fixture(((3,1,-1,1,LIMIT),))
    yield Fixture(((9,2,-2,2,3),(7,2,-20,1,1),(9,3,-1,0,1)),8)
    yield Fixture(tuple((2*i,2*i+1,-9,10,10) for i in range(14)))
    yield Fixture((),3)
    yield Fixture(((1,2,-1,0,1),),1)
    yield Fixture(((2,1,0,1,1),),1)
    yield Fixture(((1,2,-LIMIT,LIMIT-1,LIMIT-1),))
    rng=random.Random(TRANSITION)
    pick=rng.choice
    for _ in range(1050):
        count=pick([1,2,3,4,6,7,10,12,15])
        users=pick([3,5,9,11,22,35])
        fills=[]
        for i in range(count):
            bid,ask=rng.sample(range(users),2)
            lots=pick([1,2,10,100,rng.randint(1,10**10),LIMIT-1])
            def position():
                return pick([0,-1,1,lots,-lots,lots-1,1-lots,LIMIT-1,-LIMIT,rng.randint(-LIMIT,LIMIT-1)])
            fills.append((bid,ask,position(),position(),lots))
        yield Fixture(tuple(fills),pick([-1,-1,0,rng.randint(1,40)]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    heights=Counter()
    for i,f in enumerate(tasks):
        try:
            line=cpu.probe(f)
            replies.append(line)
            heights[cpu.height]+=1
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"perp.target").write_bytes(raw)
    counts=dict(fills=sum(len(f.fills) for f in tasks),invalid=replies.count("invalid"),
                resting=sum(f.rest>=0 for f in tasks),
                reports=sum(int(r.split()[0]) for r in replies if r!="invalid"))
    print(hex(TRANSITION),len(tasks),heights,counts)
    return dict(target=TARGET,cases=len(tasks),inputs=digest(inputs),outputs=digest(raw),
                counts=counts,heights=dict(heights)),{"perp":replies}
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
    require(all(rel.get(k,k)==v for k,v in SLOTS.items()),"slots")
    functions={}
    for addr in sorted({MAIN}|REAL):
        start,end=image.exact_fde(addr)
        functions[hex(start)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    edges=[]
    for parent,pc,dest in [
        (MAIN,0x23ed295,TRANSITION),(MAIN,0x23ed45b,INSERT),(MAIN,0x23ed5c4,INSERT),
        (MAIN,0x23eec59,ADD),(TRANSITION,0x22f6efa,INSERT),(TRANSITION,0x22f70af,INSERT),
        (TRANSITION,0x22f7167,0x64e4ea8),(TRANSITION,0x22f719c,0x64e4ea8),
        (ADD,0x243cda2,INSERT),(INSERT,0x26dc5e3,LEAF),(INSERT,0x26dc604,0x64df480),
    ]:
        n=6 if dest in rel else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"fill edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges,functions=functions)


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x22f6d6c,0,1,2),(0x22f6d8c,0,1,0x29),(0x22f6d8f,4,0x80,0x84),
        (0x22f6dbb,3,0x84,0x85),(0x22f6dc3,1,0x84,0x85),
        (0x22f6f1e,0,1,2),(0x22f6f44,0,1,0x29),(0x22f6f47,4,0x80,0x84),
        (0x22f6f73,3,0x84,0x85),(0x22f6f7b,1,0x84,0x85),
        (0x22f710d,7,0x14,0x15),(0x23ed2e0,0,0x85,0x84),
        (0x23eec44,2,0x75,0x74),
    ]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {pc:#x} {i}")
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
    print(TARGET,len(expected["perp"]),"fill user sequences,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
