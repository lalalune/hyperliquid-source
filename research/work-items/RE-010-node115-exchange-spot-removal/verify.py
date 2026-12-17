"""RE-010. Spot book removal and hold release on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-removal"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"spot-removal"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=x.HEAP_BASE+0x20000,av.MAX,av.LIMIT
MAIN=0x2c31ae0
BOOK,INDEX,SLAB,LEVEL=av.BOOK,av.INDEX,av.SLAB,av.LEVEL
CHILDREN,TREE,ALLOC,USERS,oid=av.CHILDREN,av.TREE,av.ALLOC,av.USERS,av.oid
USER,PAIRS,META,BALANCE,ROWS,OPEN,SPOT,RESULT,RECORD=(
    STATE+i for i in (0x5000,0x5100,0x5300,0x5600,0x6000,0x6200,0x6400,0x6600,0x8000))
STAMP=0xf6401a+(345<<32)
SLOTS={0x64e5a50:0x3c0daf0,0x64e4ef8:0x3c479c0,0x64e4ea8:0x4524e40,0x64e4f88:0x5962310,
       0x64e5a60:0x3c087b0}


@dataclass(frozen=True)
class Fixture:
    side:int=0
    asset:int=3
    decimals:int=3
    hold:int=9000000
    count:int=8
    index:int=1
    code:int=39
    wrong:int=0
    size:int=11
    outcome:int=0
    outcome_id:int=41
    peers:tuple=()
    parents:tuple=()

    def line(self):
        row=[self.side,self.asset,self.decimals,self.hold,self.count,self.index,self.code,self.wrong,self.size,self.outcome,self.outcome_id]
        for pairs in (self.peers,self.parents):
            row.append(len(pairs))
            for pair in pairs:
                row.extend(pair)
        return " ".join(map(str,row))


def ret(value):
    return lambda c:c.regs.__setitem__(x.RAX,value)


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real={0x23cdf70,0x23d0600,0x23d3af0,0x3c0daf0,0x3c479c0,0x23f6a30,0x46aae30,0x3c087b0}
        self.memory.statics.update(SLOTS)
        self.slots.update({0x4524e40:self.underflow,0x5962310:self.grow})
        self.calls.update({
            0x2db8ce0:self.orders,0x26e02a0:self.erase_slot,0x2dca860:self.user_remove,
            0x2423360:ret(BOOK+0x300),0x2dc9800:self.drop_level,0x23dbe90:self.describe,
            0x2b6e540:ret(0),0x26fe6d0:ret(0),0x26f6bd0:ret(OPEN),0x2db7db0:ret(0),
            0x2423be0:ret(OPEN+0x80),0x26d4e50:ret(0),0x4717440:ret(0),0x3ee69c0:ret(1),
            0x4717fb0:ret(SPOT),0x3ccabb0:self.token,0x3f16820:ret(BALANCE),
            0x3c003c0:self.credit,0x241a3c0:self.collect})

    def step(self,row):
        return x.Machine.step(self,row)

    def grow(self,c):
        ptr=c.regs[x.RDI]
        require(c.memory.read(ptr,8)==0,"growth")
        put(c.memory,ptr,24,RECORD)

    def orders(self,c):
        put(c.memory,c.regs[x.RDI],1,ROWS,0,0)

    def erase_slot(self,c):
        m=c.memory
        n=m.read(TREE+0x62,2)
        ptr=c.regs[x.RDI]
        i=m.read(ptr+16,8)
        require(i<n and m.read(ptr,8)==TREE,"tree")
        for j in range(i,n-1):
            put(m,TREE+8*(j+1),m.read(TREE+8*(j+2),8))
        m.write(TREE+0x62,2,n-1)
        put(m,ROWS+0x58,n-1)

    def describe(self,c):
        require(c.regs[x.RSI]==BOOK and c.regs[x.RCX]==STATE+0x90,"description")
        data=c.regs[x.RDX]
        c.memory.put_bytes(c.regs[x.RDI],bytes(0xa8))
        put(c.memory,c.regs[x.RDI],c.memory.read(data+0xf0,8))

    def token(self,c):
        require(c.regs[x.RSI]==SPOT and c.regs[x.RDX]==self.f.side,"balance token")

    def credit(self,c):
        require(c.regs[x.RDI]==STATE+0x610 and c.memory.bytes_at(c.regs[x.RSI],20)==USERS[0],"credit user")
        self.credits.add(c.regs[x.RDX])

    def underflow(self,c):
        self.warnings+=1

    def collect(self,c):
        m=c.memory
        ptr=c.regs[x.RDI]
        require(m.read(ptr+8,8)==RECORD and c.regs[x.RSI]==STATE,"record vector")
        self.n=m.read(ptr+16,8)

    def probe(self,f):
        self.f=f
        self.n=self.warnings=0
        self.credits=set()
        self.free=ALLOC
        self.dropped=[]
        self.live=[oid(i) for i in range(8)]
        self.slot={key:i for i,key in enumerate(self.live)}
        self.keys=[((2*f.side-1)*(50000+(2*f.side-1)*1000*j))&MAX for j in range(2)]
        m=self.memory
        m.reset(0x30000)
        m.put_bytes(STATE,bytes(0x10000))
        m.put_bytes(BOOK,bytes(0x400))
        self.index()
        put(m,STATE+0x60,STAMP,456)
        put(m,STATE+0x90,6,PAIRS,6)
        if f.outcome:
            put(m,STATE+0xd8,1,SPOT+0x100,1)
            put(m,SPOT+0x108,1,f.outcome_id)
            put(m,STATE+0x168,1,SPOT+0x200,1)
            put(m,SPOT+0x298,f.outcome_id)
            put(m,SPOT+0x218,1 if f.outcome==1 else 2)
            put(m,SPOT+0x238,1 if f.outcome==2 else 2)
        put(m,PAIRS+32*f.asset,1,0)
        put(m,STATE+0xa8,2,META,2)
        m.write(META+0x158+0x49,1,f.decimals)
        put(m,STATE+0x3ae0,BOOK-f.asset*0x120,6)
        put(m,STATE+0x7c8,STATE+0x1000,3)
        put(m,BALANCE,MAX,f.hold)
        put(m,OPEN+0x20,f.count)
        put(m,BOOK+0x88,SLAB,8,8,8)
        put(m,BOOK+0xa8+32*f.side,2,LEVEL,0,2)
        put(m,BOOK+0xe8,LIMIT,0)
        put(m,BOOK+0x110,f.asset)
        put(m,ROWS+0x48,TREE,0,8)
        put(m,TREE+8,*range(8))
        m.write(TREE+0x62,2,8)
        m.put_bytes(USER,USERS[f.wrong])
        sizes=[f.size if i==f.index else 10+i for i in range(8)]
        put(m,BOOK+0x118,sum(sizes))
        for j,key in enumerate(self.keys):
            a=LEVEL+j*136
            put(m,a,key,1,j*4,1,j*4+3,0)
            put(m,a+120,sum(sizes[j*4:j*4+4]),4)
        peers=dict(f.peers)
        peers.update((j,i) for i,j in f.peers)
        parents=dict(f.parents)
        for i in range(8):
            a=SLAB+i*0x110
            m.put_bytes(a,bytes(0x110))
            put(m,a,int(i%4!=0),max(0,i-1),int(i%4!=3),i+1)
            if i in parents:
                put(m,a+0x30,1,oid(parents[i]))
            if i in peers:
                put(m,a+0x40,1,oid(peers[i]))
            children=[oid(j) for j,k in f.parents if k==i]
            ptr=CHILDREN+i*0x80
            put(m,ptr,*children)
            put(m,a+0x50,12,ptr,len(children))
            put(m,a+0xb0,50000+(2*f.side-1)*1000*(i//4))
            m.write(a+0xd2,1,f.side)
            put(m,a+0x78,LIMIT)
            put(m,a+0xe0,sizes[i],max(20+i,sizes[i]))
            put(m,a+0xf0,oid(i))
            m.put_bytes(a+0xf8,USERS[0])
        self.run(MAIN,{x.RDI:RESULT,x.RSI:STATE,x.RDX:f.asset,x.RCX:oid(f.index),x.R8:USER,x.R9:f.code})
        status=m.read(RESULT,2)
        require(self.n%2==1 and 1<=self.n<=17,"record count")
        last=RECORD+(self.n-1)*712
        require((m.read(last,8),m.read(last+8,8))==(3,LIMIT+2),"terminator")
        row=[status,m.read(RESULT+2,1) if status==201 else 0,m.read(RESULT+4,4) if status==201 else 0,
             m.read(BOOK+0x118,8),m.read(BALANCE,8),m.read(BALANCE+8,8),
             m.read(OPEN+0x20,8),sum(1<<i for i in self.credits),self.n//2,self.warnings]
        for j in range(self.n//2):
            a=RECORD+j*1424
            b=a+712
            require(m.read(b,8)==3 and m.read(b+8,8)==LIMIT and m.read(b+16,8)==m.read(a+48,8),"status")
            require(m.bytes_at(b+0xfc,20)==USERS[0] and m.read(b+0xf0,8)==STAMP and m.read(b+0xf8,4)==456,"time")
            row.extend([m.read(b+0x110,1),m.bytes_at(a,16).hex(),m.bytes_at(a+32,45).hex()])
        for j,key in enumerate(self.keys):
            a=LEVEL+136*j+8
            row.extend([int(key not in self.dropped),m.read(a+0x70,8),m.read(a+0x78,8)])
        for i in range(8):
            a=SLAB+i*0x110
            if m.read(a,8)==2:
                row.append(0)
                continue
            row.append(1)
            for offset in [0,16,0x30,0x40]:
                row.append(m.read(a+offset+8,8)+int(offset<32) if m.read(a+offset,8) else 0)
            count=m.read(a+0x60,8)
            row.append(count)
            row.extend(m.read(CHILDREN+i*0x80+8*k,8) for k in range(count))
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(side=1)
    yield Fixture(index=8)
    yield Fixture(wrong=1)
    yield Fixture(peers=((1,6),))
    yield Fixture(parents=((1,6),))
    yield Fixture(parents=((2,1),(3,2),(4,1)),count=2)
    yield Fixture(index=0,parents=tuple((i,0) for i in range(1,8)),side=1)
    yield Fixture(count=0,hold=1)
    yield Fixture(size=MAX//50000)
    yield Fixture(size=MAX//50000+1)
    yield Fixture(size=MAX//1000+1,side=1)
    yield Fixture(hold=550000)
    yield Fixture(index=9,outcome=1)
    yield Fixture(index=8,outcome=2)
    yield Fixture(index=8,outcome=2,outcome_id=MAX)
    yield Fixture(size=0)
    yield Fixture(parents=((2,1),(2,1),(3,2)))
    rng=random.Random(MAIN)
    pick=rng.choice
    for _ in range(1024):
        group=list(range(8))
        rng.shuffle(group)
        peers=tuple((group[j-1],group[j]) for j in range(1,8,2) if rng.randrange(2))
        parents=tuple((group[j],pick(group[:j])) for j in range(1,8) if rng.randrange(2))
        yield Fixture(rng.randrange(2),rng.randrange(6),rng.randrange(19),
                      pick([0,MAX,500000,10000000,rng.randrange(MAX)]),pick([0,1,3,8,MAX]),
                      pick([group[0],rng.randrange(9)]),rng.randrange(256),int(rng.random()<0.08),
                      pick([0,1,rng.randrange(2,100000),MAX//50000+1]),rng.randrange(3),
                      pick([1,41,419496729,419496730,MAX]),peers,parents)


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
        counts.update([int(replies[-1].split()[8])])
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted({MAIN}|cpu.real):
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
    require(all(rel.get(s)==a for s,a in SLOTS.items()),"slots")
    edges=[]
    sites=[
        (0x2bb33a0,0x2bb36b2,MAIN),(0x2c22790,0x2c22a93,MAIN),
        (0x2c28f20,0x2c2b198,MAIN),(0x2c6ad70,0x2c6b1c8,MAIN),
        (MAIN,0x2c31b5f,0x23cdf70),(MAIN,0x2c31b8f,0x64e4f88),
        (MAIN,0x2c31bd0,0x241a3c0),(MAIN,0x2c31bf1,0x46aae30),
        (0x46aae30,0x46aae72,0x64e5a60),(0x23cdf70,0x23ce34d,0x23cdf70),
        (0x23cdf70,0x23ce383,0x23d0600),(0x23d0600,0x23d09a7,0x23d3af0),
        (0x23d0600,0x23d1ae2,0x23fea20),(0x23d0600,0x23d1e84,0x23dbe90),
        (0x23d0600,0x23d23fe,0x23f6a30),(0x23d0600,0x23d2490,0x64e5a50),
        (0x3c0daf0,0x3c0db13,0x64e4ef8),(0x3c0daf0,0x3c0dbf9,0x3c003c0),
        (0x3c0daf0,0x3c0dc13,0x64e4ea8)]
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
        (0x2c31bd7,0,0xa2,0xa1),(0x2c31bdc,2,2,0),(0x2c31bff,3,0xc9,0xc8),
        (0x23ce080,0,0xff,0xfe),(0x23ce085,0,0x85,0x84),(0x23ce09a,6,0x85,0x84),
        (0x23ce389,0,2,1),(0x23d1bfb,0,3,4),(0x23d1c30,1,2,1),
        (0x23d1c78,0,0x80,0x88),(0x23d1c89,0,0x29,1),(0x23d2036,0,0xb0,0xb8),
        (0x23d237c,0,1,2),(0x23f6af6,8,0x74,0x75),(0x23f6afa,0,0xc9,0xc1),
        (0x23f6afe,0,0x20,0x18),(0x3c0db1f,1,0x85,0x84),(0x3c0db2d,0,0x30,0x28),
        (0x3c0dc04,0,0x29,1),(0x3c0dc06,8,0x73,0x72),(0x3c0dc1d,0,8,0),
        (0x46aae84,13,10,9),(0x46aaeae,14,0,1),(0x46aaec5,2,0x10,0x11),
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
    print(TARGET,len(expected["spot"]),"spot cancellation cases,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
