"""RE-010. Perpetual fixed and trailing trigger status on node #115."""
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
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-stored-description"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,av.LIMIT
MAIN=0x23ebea0
START,END=0x23cf34c,0x23cf75a
REMOVE=0x23ce3e0
FIXED,TRAIL,TEXT,NAMES=0x23de9f0,0x23ddd90,0x2d39480,0x4497070
REAL={FIXED,TRAIL,TEXT,NAMES,0x234e5f0,0x63efe40}
SLOTS={0x64df480:0x6355830,0x64df4a0:0x635de30,0x64df508:0x64df508,
       0x64e5a58:NAMES,0x64df6e8:0x141e3a0,0x64df6f0:0x1680500,
       0x64e5a68:0x44e5c20,0x64e0a78:0x1688740,0x64e1890:0x63efe40}
BOOK,USER,CH,META,NAME,DIFF,DATA,HEAP=(STATE+i*0x1000 for i in range(1,9))
LABELS=(b"ABC",b"",b"dex:XYZ",b"Wide-Name-0123456789")


@dataclass(frozen=True)
class Fixture:
    fixed:int=1
    side:int=0
    market:int=1
    stop:int=1
    price:int=113
    trigger:int=105
    distance:int=12
    absolute:int=1
    best:int=118
    present:int=1
    size:int=10
    reduce:int=1
    asset:int=10000
    decimals:int=4
    oid:int=134
    client:int=1
    tag:int=2
    code:int=10
    timestamp:int=90

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Done(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.slots={0x6355830:self.allocate,0x635de30:lambda c:None,0x64df508:self.copy,
                    0x141e3a0:self.format,0x1680500:self.write}

    def reserve(self,n):
        at=self.top
        self.top+=n
        require(self.top<STATE+0x9000,"arena")
        return at

    def allocate(self,c):
        c.regs[x.RAX]=self.reserve(c.regs[x.RDI])

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def string(self,ptr):
        m=self.memory
        n=m.read(ptr+16,8)
        return m.bytes_at(m.read(ptr+8,8),n) if n else b""

    def emit(self,dst,data):
        address=self.reserve(len(data))
        self.memory.put_bytes(address,data)
        put(self.memory,dst,len(data),address,len(data))

    def arg(self,ptr):
        m=self.memory
        data=m.read(ptr,8)
        fn=m.read(ptr+8,8)
        if fn==0x24a7c50:
            return m.bytes_at(m.read(data,8),m.read(data+8,8))
        if fn==0x2cefcb0:
            return self.string(data)
        require(fn in (0x44e5c20,0x1688740),f"format argument {fn:#x}")
        return str(m.read(data,8)).encode()

    def write(self,c):
        dst,template,args=(c.regs[i] for i in (x.RDI,x.RDX,x.RCX))
        require(template==0x43b857 and self.memory.read(dst+16,8)==0,"write")
        self.emit(dst,self.arg(args))
        c.regs[x.RAX]=0

    def format(self,c):
        dst,template,args=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(template in (0x444a44,0x43697b,0x431ae6,0x44f673),"template")
        data=b""
        while True:
            size=c.memory.read(template,1)
            template+=1
            if size==0:
                break
            if size==0xc0:
                data+=self.arg(args)
                args+=16
            else:
                require(size<0x80,"literal")
                data+=c.memory.bytes_at(template,size)
                template+=size
        self.emit(dst,data)

    def step(self,row):
        pc,r,m=row.va,self.regs,self.memory
        if pc==START:
            f=self.f
            r[x.RSP]=s=r[x.RSP]-0x1000
            put(m,s+8,BOOK)
            put(m,s+0x18,f.oid)
            put(m,s+0x30,STATE,USER)
            m.write(s+0x64,4,f.code)
            put(m,s+0x70,DIFF)
            a=s+0x660
            m.put_bytes(a,bytes(0xd8))
            if f.fixed:
                put(m,a,2)
                a+=8
            put(m,a,f.present,f.size)
            put(m,a+0x38,8,0,2+2*f.stop+(1-f.market),0,LIMIT)
            put(m,a+0x90,f.price,f.timestamp)
            m.write(a+0xa0,1,f.reduce)
            m.write(a+0xa1,1,f.client)
            m.put_bytes(a+0xa2,bytes(range(16)))
            m.write(a+0xb2,1,f.side)
            if f.fixed:
                put(m,a+0xb8,f.trigger,f.market+256*f.stop)
            else:
                put(m,a+0xb8,f.absolute,f.distance,f.trigger,f.best)
        if pc==END:
            raise Done
        return super().step(row)

    def probe(self,f):
        self.f=f
        self.top=HEAP
        m=self.memory
        m.reset(0x9000)
        m.put_bytes(STATE,bytes(0x9000))
        m.put_bytes(STATE+0x60,struct.pack("<III",0xf6401a,700,3))
        m.put_bytes(USER,bytes([f.tag])*20)
        put(m,BOOK+0x110,f.asset)
        put(m,CH,2,META,2)
        put(m,CH+0x50,f.asset//10000)
        label=LABELS[f.tag%4]
        m.put_bytes(NAME,label)
        a=META+32*(f.asset%10000)
        put(m,a,len(label),NAME,len(label))
        m.write(a+0x1d,1,f.decimals)
        put(m,DIFF,1,DATA,0)
        try:
            self.run(START,{x.R12:CH,x.R13:LIMIT})
        except Done:
            pass
        else:
            raise AssertionError("missing status join")
        require(m.read(DIFF+16,8)==1 and m.read(DATA+8,8)==LIMIT,"event")
        b=DATA+16
        require(m.read(b+0x40,8)==0 and m.read(DATA+0xb8,8)==LIMIT,"no children/metadata")
        row=[m.read(DATA,8),*[self.string(b+k).hex() or "-" for k in (0,24,72)],
             *[m.read(b+k,8) for k in (0x60,0x68,0x70,0x78,0x80,0x88)],
             *[m.read(b+k,1) for k in (0x90,0x91,0x92,0x93,0x94)],
             m.read(b+0x95,16) if m.read(b+0x94,1) else 0,
             m.read(b+0xa5,1),m.bytes_at(DATA+0xf0,12).hex(),m.bytes_at(DATA+0xfc,20).hex(),m.read(DATA+0x110,1)]
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(side=1,market=0,stop=0,present=0,client=0)
    yield Fixture(fixed=0)
    yield Fixture(fixed=0,side=1,best=12,distance=12)
    yield Fixture(fixed=0,side=1,best=40,distance=12)
    yield Fixture(fixed=0,side=1,best=0,trigger=0)
    yield Fixture(fixed=0,absolute=0,distance=50000,best=123)
    yield Fixture(fixed=0,absolute=0,distance=50000,best=123,side=1)
    yield Fixture(fixed=0,best=MAX,distance=1)
    yield Fixture(fixed=0,absolute=0,best=MAX,distance=1)
    yield Fixture(fixed=0,absolute=0,best=20,distance=100001,side=1)
    rng=random.Random(FIXED)
    pick=rng.choice
    for _ in range(1550):
        def q():
            return pick([0,1,10,100,99999,100000,100001,LIMIT,MAX,rng.getrandbits(64)])
        yield Fixture(*(rng.randrange(2) for _ in range(4)),q(),q(),q(),rng.randrange(2),
                      q(),rng.randrange(2),q(),rng.randrange(2),pick([0,1,10000,10001,20001]),
                      rng.randrange(7),q(),rng.randrange(2),rng.randrange(1,255),pick([1,5,9,10,11]),q())


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    expected=[]
    for i,f in enumerate(tasks):
        try:
            expected.append(cpu.probe(f))
        except Exception:
            print(i,f,[hex(k) for k in list(cpu.cache)[-6:]])
            raise
    raw="".join(row+"\n" for row in expected).encode()
    (OUT/"perp.target").write_bytes(raw)
    functions={}
    for addr in sorted(REAL|{REMOVE,0x44e5c20,0x1688740}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    count=sum(f.fixed for f in tasks)
    print(hex(FIXED),count,"fixed",hex(TRAIL),len(tasks)-count,"trailing",flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                cases=len(tasks),fixed=count,outputs=digest(raw)),{"perp":expected}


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
    edges=[]
    for parent,pc,dest in [
        (REMOVE,0x23cf3bb,FIXED),(REMOVE,0x23cf3e1,TRAIL),
        (FIXED,0x23dece3,0x64df6e8),(FIXED,0x23ded4f,0x234e5f0),
        (FIXED,0x23ded69,0x64e5a58),(TRAIL,0x23ddf4f,TEXT),
        (TRAIL,0x23de008,0x64e1890),(TRAIL,0x23de096,0x64e1890),
        (TRAIL,0x23de18f,0x64e5a58),(TEXT,0x2d395ac,0x64df6e8),
        (TEXT,0x2d39695,0x64df6f0),(TEXT,0x2d3979b,0x64df6f0),
        (TEXT,0x2d398c4,0x64df6e8),(TEXT,0x2d3990d,0x64df6e8),
        (0x44e5c20,0x44e5c48,0x64df6f0)
    ]:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"description edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    tables={hex(a):blob(image,a,n).hex() for a,n in [
        (0x7cf5b0,24),(0x5ed71e,10),(0x616c78,10),(0x43697b,12),
        (0x444a44,5),(0x431ae6,4),(0x44f673,39),(0x43b857,2),
        (0x458f20,8),(0x459510,8),(0x459498,8),(0x5ed748,56),(0x60d448,56)]}
    return dict(edges=edges,tables=tables)


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23dec52,0,0x45,0x44),(0x23deb5c,0,0x75,0x74),
        (0x23ded8f,0,0x5e,0x59),(0x23deda1,0,0x5e,0x59),
        (0x23dee43,1,1,0),(0x23dee80,0,5,4),
        (0x23ddf7f,2,0x74,0x75),(0x23ddf83,4,0x74,0x75),
        (0x23ddf88,4,0x29,1),(0x23ddfa5,2,1,0x29),
        (0x23de10b,10,1,0),(0x23de244,2,0,1),(0x23de27a,2,5,4),
        (0x2d394b3,3,0x45,0x44),(0x2d396cb,4,0x85,0x84),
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
    print(TARGET,len(expected["perp"]),"stored descriptions,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
