"""RE-010. Maker removal and cancellation cascade on node #115."""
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
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-removal"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,av.LIMIT
MAIN,START,END=0x23ebea0,0x23edc0c,0x23edd86
PEER,CASCADE,REMOVE,CLEAR,SET=0x23e4340,0x23cdb30,0x23ce3e0,0x23d4140,0x22bc320
REAL={PEER,CASCADE,REMOVE,CLEAR,SET}
BOOK,INDEX,SLAB,LEVEL,STATUS,CANCEL,DIFF,RECORD,CHILDREN,TREE,ALLOC=(
    x.HEAP_BASE+i*0x2000 for i in range(1,12))
USERS=[bytes(range(20)),bytes(range(19))+b'\x99']


def oid(i):
    return 503-i*13


@dataclass(frozen=True)
class Fixture:
    side:int=1
    asset:int=3
    users:int=0
    peers:tuple=()
    parents:tuple=()
    statuses:tuple=((0,0),(1,2))
    cancels:tuple=((4,10),(5,9))

    def owner(self,i):
        return (self.users>>i)&1

    def line(self):
        row=[self.side,self.asset,self.users]
        for pairs in (self.peers,self.parents,self.statuses,self.cancels):
            row.append(len(pairs))
            for pair in pairs:
                row.extend(pair)
        return " ".join(map(str,row))


class End(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.slots={0x64df480:self.alloc,0x64df508:self.copy,0x64df4a0:lambda c:None,
                    0x64df9f0:lambda c:None,0x64e5a40:lambda c:None}
        self.memory.statics.update({k:k for k in self.slots})
        self.memory.statics[0x64f01d8]=0
        self.calls={0x243c310:self.tree,0x26f5c10:self.lookup,0x2dbb380:lambda c:None,
                    0x2422cd0:lambda c:c.regs.__setitem__(x.RAX,BOOK+0x300),
                    0x2dca280:self.user_remove,0x44e0810:lambda c:None,
                    0x26f5d10:self.erase,0x26f6010:self.last,0x24c8ac0:self.find_level,
                    0x23fea20:lambda c:None,0x2dcb770:self.drop_level}
        self.step_limit=240000

    def alloc(self,c):
        size=c.regs[x.RDI]
        require(0<size<=64,"alloc")
        c.regs[x.RAX]=self.free
        self.free+=64

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def tree(self,c):
        m=c.memory
        ptr=c.regs[x.RSI]
        data,n=m.read(ptr+8,8),m.read(ptr+16,8)
        keys=[m.read(data+i*8,8) for i in range(n)]
        require(n<=8,"set size")
        put(m,TREE+8,*keys)
        m.write(TREE+0x62,2,n)
        put(m,c.regs[x.RDI],TREE,0,n)

    def lookup(self,c):
        key=c.memory.read(c.regs[x.RDX],8)
        c.regs[x.RAX]=int(key in self.live)
        c.regs[x.RDX]=self.live.index(key) if key in self.live else 0
        c.keep_rdx=True

    def user_remove(self,c):
        put(c.memory,c.regs[x.RDI],3)

    def index(self):
        put(self.memory,BOOK+8,INDEX,len(self.live))
        for j,key in enumerate(self.live):
            put(self.memory,INDEX+j*24,0,key,self.slot[key])

    def erase(self,c):
        key=c.memory.read(c.regs[x.RCX],8)
        out=c.regs[x.RDI]
        if key not in self.live:
            put(c.memory,out,0)
            return
        put(c.memory,out,1,0,key,self.slot[key])
        self.live.remove(key)
        self.index()

    def last(self,c):
        key=self.live.pop()
        put(c.memory,c.regs[x.RDI],1,key,self.slot[key])
        self.index()

    def find_level(self,c):
        m=c.memory
        key=m.read(c.regs[x.RSI],8)
        require(c.regs[x.RDI]==BOOK+0xa8+32*self.f.side,"side map")
        c.regs[x.RAX]=int(key not in self.keys)
        c.regs[x.RDX]=self.keys.index(key) if key in self.keys else 0
        c.keep_rdx=True

    def drop_level(self,c):
        key=c.memory.read(c.regs[x.RDX],8)
        self.dropped.append(key)
        put(c.memory,c.regs[x.RDI],2)

    def step(self,row):
        pc=row.va
        r,m=self.regs,self.memory
        if pc==START:
            s=r[x.RSP]-0x1100
            r[x.RSP]=s
            put(m,s+0x18,BOOK)
            put(m,s+0x28,STATE)
            put(m,s+0x6f8,STATUS,len(self.f.statuses))
            put(m,s+0x728,CANCEL,len(self.f.cancels))
            put(m,s+0xf80,DIFF)
        if pc==END:
            raise End
        if pc==REMOVE:
            self.code=r[x.R9]&255
            self.requests.append((r[x.RSI],self.code))
        if pc==0x23cfcba:
            self.codes.append(self.code)
            return 0x23cf82f
        return super().step(row)

    def probe(self,f):
        self.f=f
        self.free=ALLOC
        self.dropped=[]
        self.codes=[]
        self.requests=[]
        self.live=[oid(i) for i in range(8)]
        self.slot={key:i for i,key in enumerate(self.live)}
        self.keys=[((2*f.side-1)*(50000+(2*f.side-1)*1000*j))&MAX for j in range(2)]
        m=self.memory
        m.reset()
        m.put_bytes(BOOK,bytes(0x400))
        self.index()
        put(m,STATE+0x7c8,STATE+0x1000,3)
        put(m,BOOK+0x88,SLAB,8,8,8)
        put(m,BOOK+0xa8+32*f.side,2,LEVEL,0,2)
        put(m,BOOK+0xe8,LIMIT,0)
        put(m,BOOK+0x110,f.asset)
        put(m,DIFF,8,RECORD,0)
        for ptr,size,pairs in [(STATUS,32,f.statuses),(CANCEL,40,f.cancels)]:
            for j,(i,code) in enumerate(pairs):
                a=ptr+j*size
                put(m,a,oid(i))
                m.put_bytes(a+8,USERS[f.owner(i)])
                m.write(a+(28 if size==32 else 32),1,code)
        full={i for i,code in f.statuses if code==0}
        sizes=[0 if i in full else 10+i for i in range(8)]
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
            put(m,a+0xe0,sizes[i])
            put(m,a+0xf0,oid(i))
            m.put_bytes(a+0xf8,USERS[f.owner(i)])
        try:
            self.run(START,{})
        except End:
            pass
        n=m.read(DIFF+16,8)
        require(n==len(self.codes),"removal copies")
        row=[n,m.read(BOOK+0x118,8)]
        for i,code in enumerate(self.codes):
            a=RECORD+i*696
            row.extend([code,m.bytes_at(a,16).hex(),m.bytes_at(a+32,45).hex()])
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
    yield Fixture(peers=((0,3),))
    yield Fixture(peers=((0,1),))
    yield Fixture(parents=((1,4),(2,4),(3,2)),statuses=(),cancels=((4,9),))
    yield Fixture(parents=((1,0),(2,0)),statuses=((0,0),),cancels=())
    yield Fixture(parents=((1,0),(2,0),(1,0)),statuses=((1,2),),cancels=())
    yield Fixture(peers=((0,5),),statuses=((0,1),),cancels=())
    yield Fixture(statuses=tuple((i,0) for i in range(8)),cancels=())
    yield Fixture(statuses=(),cancels=())
    yield Fixture(peers=((1,3),),parents=((5,3),(2,5)),statuses=((1,2),),cancels=())
    yield Fixture(peers=((0,1),),statuses=((0,0),(1,1)),cancels=())
    yield Fixture(parents=((7,4),(6,4),(5,4)),statuses=((6,0),),cancels=())
    yield Fixture(statuses=(),cancels=((2,9),(2,10),(3,9)))
    rng=random.Random(START)
    for _ in range(1024):
        users=rng.choice([0,0,255,rng.randrange(256)])
        available=list(range(8))
        rng.shuffle(available)
        peers=[]
        parents=[]
        for user in [0,1]:
            group=[i for i in available if ((users>>i)&1)==user]
            for j in range(1,len(group),2):
                if rng.randrange(2):
                    peers.append((group[j-1],group[j]))
            for j in range(1,len(group)):
                if rng.randrange(2):
                    parents.append((group[j],rng.choice(group[:j])))
        rng.shuffle(available)
        statuses=[]
        cancels=[]
        for i in available[:rng.randrange(9)]:
            code=rng.choice([0,0,1,2,9,10])
            (statuses if code<3 else cancels).append((i,code))
        yield Fixture(rng.randrange(2),rng.choice([0,9999,10003,20005]),users,tuple(peers),
                      tuple(parents),tuple(statuses),tuple(cancels))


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
            replies.append(cpu.probe(f))
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
        counts.update(map(str,cpu.codes))
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"perp.target").write_bytes(raw)
    functions={}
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
    result={"edges":[]}
    for parent,pc,dest in [
        (MAIN,0x23edc34,SET),(MAIN,0x23edcf9,PEER),(MAIN,0x23edc8e,REMOVE),(MAIN,0x23edd7c,CASCADE),
        (SET,0x22bc441,0x243c310),(PEER,0x23e478d,CLEAR),(PEER,0x23e47a9,CASCADE),
        (CASCADE,0x23cdee2,CASCADE),(CASCADE,0x23cdf16,REMOVE),
        (REMOVE,0x23ce773,CLEAR),(REMOVE,0x23cf4c6,0x26f5d10),(REMOVE,0x23cf322,0x26f6010),
        (REMOVE,0x23cf84b,0x24c8ac0),(REMOVE,0x23cf954,0x23fea20),(REMOVE,0x23d0110,0x2dcb770),
        (REMOVE,0x23cfcd0,0x23db9b0),
    ]:
        raw=blob(image,pc,5)
        require(image.fde(pc)[0]==parent and raw[0]==0xe8 and
                pc+5+struct.unpack("<i",raw[1:])[0]==dest,f"removal edge {pc:#x}")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(dest)])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23edc6c,0,5,6),(0x23edd05,0,2,3),(0x23edd0e,6,1,3),(0x23edd12,0,1,2),
        (0x23edd68,0,32,28),(0x23e4705,2,0x74,0x75),(0x23e47a5,1,11,10),
        (0x23cdeb5,3,0x14,0x17),(0x23ceed6,4,0,1),(0x23cf905,5,0x84,0x85),
        (0x23d447e,6,1,2),(0x23d4745,6,0,1),
        (0x23cfa6a,0,3,2),(0x23cfa9f,0,2,3),(0x23cfaf5,0,0x29,1),
        (0x23cfbb7,0,0x29,1),(0x23cfbc8,0,255,254),(0x23cfc1a,5,16,0),
        (0x23cfc75,4,0x3a,0x32),(0x23cfc8d,7,0x84,0x85),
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
    print(TARGET,len(expected["perp"]),"removal passes,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body, encoding="utf-8")
    else:
        require(body==path.read_text(encoding="utf-8"),"replay drift")


if __name__=="__main__":
    main()
