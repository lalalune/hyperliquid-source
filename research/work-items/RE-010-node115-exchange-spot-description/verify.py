"""RE-010. Spot descriptions at removal and closure on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-removal"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"spot-description"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=x.HEAP_BASE+0x20000,av.MAX,av.LIMIT
MAIN,REMOVED,CLOSED=0x23dbe90,0x23d1e51,0x23f3de5
BOOK,INDEX,SLAB,CHILDREN=av.BOOK,av.INDEX,av.SLAB,av.CHILDREN
DIFF,RECORD,PAIRS,META,MAP=STATE+0x4000,av.RECORD,av.PAIRS,av.META,av.SPOT
SLOTS={0x64e5a60:0x3c087b0,0x64e5a58:0x4497070,0x64df6e8:0x141e3a0,0x64df480:0x6355830,
       0x64df6c8:0x1689420,0x64dfee8:0x168a370,0x64df508:0x64df508}
CLIENT=bytes(range(16,32))


@dataclass(frozen=True)
class Fixture:
    close:int=0
    pair:int=0
    outcome:int=0
    outcome_id:int=41
    size_decimals:int=2
    price_decimals:int=6
    side:int=0
    tif:int=2
    kind:int=0
    reduce:int=0
    unspecified:int=0
    client:int=1
    price:int=123456
    original:int=12000
    remaining:int=10000
    oid:int=87
    stamp:int=123456789
    code:int=39
    children:tuple=()

    def line(self):
        return " ".join(map(str,[self.close,self.pair,self.outcome,self.outcome_id,self.size_decimals,
            self.price_decimals,self.side,self.tif,self.kind,self.reduce,self.unspecified,self.client,
            self.price,self.original,self.remaining,self.oid,self.stamp,self.code,len(self.children),*self.children]))


class Complete(Exception):
    pass


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real={MAIN,0x3c087b0,0x4497070,0x236a2e0,0x2427470}
        self.memory.statics.update(SLOTS)
        self.slots.update({0x6355830:self.malloc,0x141e3a0:self.format})
        self.calls={0x26f5c10:self.lookup,0x231e050:self.expand}

    def allocate(self,size):
        addr=self.heap
        self.heap+=(size+15)&-16
        require(0<size<0x2000 and self.heap<STATE+0x20000,"allocation")
        return addr

    def malloc(self,c):
        c.regs[x.RAX]=self.allocate(c.regs[x.RDI])

    def expand(self,c):
        ptr,n,width=(c.regs[i] for i in (x.RDI,x.RSI,x.R8))
        require(width==168 and n==4,"child growth")
        m=c.memory
        dst=self.allocate(2*n*width)
        m.copy(dst,m.read(ptr+8,8),n*width)
        put(m,ptr,2*n,dst)

    def format(self,c):
        m=c.memory
        dst,template,args=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(template==0x433517 and m.bytes_at(template,3)==bytes.fromhex("c0c000"),"format")
        require(m.read(args+8,8)==0x168a370 and m.read(args+24,8)==0x1689420,"formatters")
        text=m.bytes_at(m.read(args,8),1)+str(m.read(m.read(args+16,8),8)).encode()
        ptr=self.allocate(len(text))
        m.put_bytes(ptr,text)
        put(m,dst,len(text),ptr,len(text))

    def fill(self,a,i):
        m,f=self.memory,self.f
        m.put_bytes(a,bytes(0x110))
        put(m,a+0x58,CHILDREN,len(f.children) if not i else 0,0 if i else f.kind,0,LIMIT)
        put(m,a+0xb0,(f.price%(1<<62))+i if i else f.price,f.stamp+i)
        m.write(a+0xc0,1,f.reduce)
        m.write(a+0xc1,1,f.client)
        m.put_bytes(a+0xc2,CLIENT)
        m.write(a+0xd2,1,f.side)
        put(m,a+0xd8,123,f.remaining,f.original,f.oid if not i else i)
        m.put_bytes(a+0xf8,av.USERS[i%2])
        if i==3 and f.client:
            m.write(a+0x10a,1,0x99)
        m.write(a+0x10c,1,f.unspecified)
        m.write(a+0x10d,1,f.tif if not i else 2)

    def step(self,row):
        pc,m,r,f=row.va,self.memory,self.regs,self.f
        if pc in (REMOVED,CLOSED):
            s=r[x.RSP]-0x1800
            r[x.RSP]=s
            if pc==REMOVED:
                r[x.R15]=DIFF
                put(m,s+8,BOOK)
                put(m,s+0x38,STATE)
                m.put_bytes(s+0x40,av.USERS[0])
                m.write(s+0x5c,4,f.code)
                self.fill(s+0x5d0,0)
            else:
                r[x.R13],r[x.RBP]=BOOK,DIFF
                put(m,s+0xb8,STATE+0x60)
                put(m,s+0x238,STATE+0x90)
                m.put_bytes(s+0x5d0,av.USERS[0])
                self.fill(s+0x940,0)
        if pc in (0x23d2032,0x23f3fe8):
            raise Complete
        return x.Machine.step(self,row)

    def description(self,a):
        m=self.memory
        chunks=[m.bytes_at(m.read(a+k+8,8),m.read(a+k+16,8)).hex() for k in (0,24,72)]
        chunks.extend(m.read(a+k,8) for k in range(0x60,0x90,8))
        chunks.extend(m.read(a+k,1) for k in range(0x90,0x95))
        chunks.extend([m.bytes_at(a+0x95,16).hex() if m.read(a+0x94,1) else "-",m.read(a+0xa5,1)])
        count=m.read(a+0x40,8)
        children=m.read(a+0x38,8)
        chunks.append(count)
        for i in range(count):
            chunks.extend(self.description(children+i*168))
        return chunks

    def probe(self,f):
        m=self.memory
        self.f=f
        self.heap=STATE+0x10000
        m.reset(0x40000)
        m.put_bytes(STATE,bytes(0x10000))
        m.put_bytes(BOOK,bytes(0x200))
        put(m,STATE+0x60,av.STAMP,456)
        put(m,STATE+0x90,f.pair+1,PAIRS,f.pair+1)
        put(m,PAIRS+32*f.pair,1,0)
        put(m,STATE+0xa8,2,META,2)
        m.write(META+0x49,1,f.size_decimals+f.price_decimals)
        m.write(META+0x158+0x48,1,f.size_decimals)
        if f.outcome:
            put(m,STATE+0xd8,1,MAP+0x100,1)
            put(m,MAP+0x108,1,f.outcome_id)
            put(m,STATE+0x168,1,MAP+0x200,1)
            put(m,MAP+0x298,f.outcome_id)
            put(m,MAP+0x218,1 if f.outcome==1 else 2)
            put(m,MAP+0x238,1 if f.outcome==2 else 2)
        put(m,DIFF,2,RECORD,0)
        put(m,BOOK+0x88,SLAB,3,3,3)
        put(m,BOOK+0xe8,LIMIT,0)
        put(m,BOOK+0x110,f.pair)
        put(m,CHILDREN,*f.children)
        self.live=[1,2,3]
        self.slot={i:i-1 for i in self.live}
        self.index()
        for i in self.live:
            self.fill(SLAB+(i-1)*0x110,i)
        try:
            self.run(CLOSED if f.close else REMOVED,{})
        except Complete:
            pass
        if not m.read(DIFF+16,8):
            return "-"
        require(m.read(DIFF+16,8)==1 and m.read(RECORD+8,8)==LIMIT and m.read(RECORD+0xb8,8)==LIMIT,"options")
        return " ".join(map(str,[m.read(RECORD,8),m.read(RECORD+0x110,1),m.bytes_at(RECORD+0xf0,12).hex(),
                 m.bytes_at(RECORD+0xfc,20).hex(),*self.description(RECORD+16)]))


def cases():
    yield Fixture()
    yield Fixture(close=1,pair=3)
    yield Fixture(outcome=1)
    yield Fixture(outcome=2,pair=2,kind=1,tif=3)
    yield Fixture(outcome=2,outcome_id=MAX,kind=4)
    yield Fixture(children=(3,99,1,3,2,2,1),kind=7,reduce=1,client=0)
    yield Fixture(close=1,kind=9)
    yield Fixture(kind=9)
    yield Fixture(remaining=0,original=0)
    yield Fixture(outcome=3,pair=1)
    for i in range(11):
        yield Fixture(kind=i,side=1,tif=i%5,client=i%2,unspecified=1,reduce=1)
    for n in range(256):
        yield Fixture(pair=1,size_decimals=n,price_decimals=255-n,price=MAX,remaining=MAX,original=MAX)
    rng=random.Random(MAIN)
    pick=rng.choice
    for _ in range(1536):
        original=pick([1,MAX,2**53+1,rng.randrange(MAX)])
        yield Fixture(rng.randrange(2),rng.randrange(6),rng.randrange(4),pick([0,41,MAX,MAX//10,rng.randrange(MAX)]),
                      rng.randrange(9),rng.randrange(19),rng.randrange(2),rng.randrange(5),rng.randrange(11),
                      rng.randrange(2),rng.randrange(2),rng.randrange(2),pick([1,MAX-3,rng.randrange(MAX-3)]),
                      original,pick([0,original,rng.randrange(original+1)]),rng.randrange(5,MAX),rng.randrange(MAX-3),
                      rng.randrange(256),tuple(pick([1,2,3,99]) for _ in range(pick([0,0,1,2,5,7]))))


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
            replies.append(cpu.probe(f))
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
        counts.update([replies[-1].split()[4] if replies[-1]!="-" else "-"])
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted({0x23d0600,0x23f0a80}|cpu.real):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),dict(counts.most_common(4)),flush=True)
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
    require(all(rel.get(s,s)==a for s,a in SLOTS.items()),"slots")
    edges=[]
    sites=[
        (0x22ef790,0x22ef9b0,MAIN),(0x2362850,0x236299b,MAIN),(0x2362850,0x2362e5e,MAIN),
        (0x23d0600,0x23d1e84,MAIN),(0x23da5f0,0x23daa83,MAIN),(0x23f0a80,0x23f3e2b,MAIN),
        (MAIN,0x23dbf94,0x64e5a60),(MAIN,0x23dc072,0x64df6e8),
        (MAIN,0x23dc1ff,0x236a2e0),(MAIN,0x23dc216,0x64e5a58),
        (0x236a2e0,0x236a336,0x2427470),(0x236a2e0,0x236a3e8,0x2427470),
        (0x2427470,0x24277c3,MAIN)]
    require(blob(image,0x5ed748,2048)==blob(image,0x60d448,2048),"decimal tables")
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"spot edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges,powers=digest(blob(image,0x5ed748,2048)),names=digest(blob(image,0x7cf5b0,44)),slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x23f3dec,6,9,8),(0x23f3fa3,1,1,2),(0x23d1fe8,0,3,4),
        (0x23dbea4,0,0xe0,0xe8),(0x23dbeb0,3,0xd2,0xc1),(0x23dbebb,0,0xb0,0xb8),
        (0x23dbeca,0,0xc0,0xc1),(0x23dbed5,0,0xb8,0xb0),(0x23dbee4,4,0x68,0x70),
        (0x23dbef9,0,0xf0,0xe8),(0x23dbf08,0,0x0c,0x0d),(0x23dbf51,0,0xe8,0xe0),
        (0x23dbf60,0,0x0d,0x0c),(0x23dbfa6,2,10,9),(0x23dbfd0,2,0,1),
        (0x23dbff4,0,0x84,0x85),(0x23dc0dc,0,0x48,0x49),(0x23dc0e5,0,0x28,0),
        (0x23dc120,0,0x5e,0x59),(0x23dc152,3,2,1),(0x23dc179,0,0x41,0x42),
        (0x23dc1b8,4,0x64,0x65),(0x23dc248,0,0x48,0x49),(0x23dc273,0,0x5e,0x59),
        (0x23dc2a2,0,0x5e,0x59),(0x23dc2d1,0,0xc1,0xc0),
        (0x2427757,5,2,0),(0x44970a9,0,0x6d,0x6e),
    ]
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
    print(TARGET,len(expected["spot"]),"spot status cases,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
