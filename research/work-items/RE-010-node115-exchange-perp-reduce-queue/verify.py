"""RE-010. Reduce-only order reconciliation on node #115."""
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
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-reduce-queue"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,av.LIMIT
MAIN=0x23ebea0
START=0x23ef1fd
FILTER=0x2346ea0
PRED=0x2427bc0
CHANGE=0x25da3e0
APPEND=0x24c4420
REAL={FILTER,PRED,CHANGE,0x26f5c10,0x24c8ac0,0x2dcfc90,APPEND}
SLOTS={0x64df480:0x6355830,0x64e4e80:0x44895f0,0x64df508:0x64df508,
       0x64e5048:0x43bbcd0,0x64df4a0:0x635de30,0x64e4ea8:0x4524e40}
BOOK,BUCKET,RING,INDEX,CTRL,SLAB,CH,LEVELS,DIFF,RECORDS,KEPT,REJECTED=(
    STATE+i*0x1000 for i in (*range(1,11),13,14))
USER=bytes(range(20))


@dataclass(frozen=True)
class Fixture:
    position:int
    rows:tuple
    head:int=0
    asset:int=10001

    def line(self):
        return " ".join(map(str,[self.position,self.asset,len(self.rows),
                     *(n for row in self.rows for n in row)]))


class End(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.slots={0x6355830:self.allocate,0x44895f0:self.position,0x64df508:self.copy,
                    0x43bbcd0:self.grow,0x635de30:self.free,0x4524e40:self.log}
        self.calls={0x231e050:self.grow,0x44e0810:self.drop,0x23cdb30:self.cancel}

    def allocate(self,c):
        require(c.regs[x.RDI]==32,"initial capacity")
        c.regs[x.RAX]=KEPT

    def position(self,c):
        require(c.regs[x.RDX]==self.f.asset and c.regs[x.RDI]==CH+0x510*(self.f.asset//10000)
                and c.memory.bytes_at(c.regs[x.RSI],20)==USER,"position arguments")
        c.regs[x.RAX]=self.f.position & MAX

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(RECORDS<=dst<KEPT-0x2b8 and n==0x2b8,f"record copy {dst-RECORDS} {n}")
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def grow(self,c):
        a=c.regs[x.RDI]
        cap=c.memory.read(a,8)
        if cap:
            require(c.memory.read(a+8,8)==KEPT,"filter grow")
            put(c.memory,a,16)
        else:
            put(c.memory,a,16,REJECTED)

    def free(self,c):
        require(c.regs[x.RDI]==RING,"original queue")

    def log(self,c):
        self.logs.append(c.regs[x.RSI])

    def drop(self,c):
        require(c.memory.read(c.regs[x.RDI],2)==0x156,"marker")

    def cancel(self,c):
        require([c.regs[i] for i in (x.RDI,x.RCX,x.R8)]==[BOOK,STATE,DIFF]
                and c.memory.bytes_at(c.regs[x.RSI],20)==USER,"cancel arguments")
        self.cancels.extend([c.regs[x.RDX],c.regs[x.R9]])

    def step(self,row):
        if row.va==0x23efa0b:
            raise End
        if row.va==START:
            self.regs[x.RSP]=s=self.regs[x.RSP]-0x1100
            m=self.memory
            for off,value in [(0x18,BOOK),(0x28,STATE),(0x78,1),(0xa0,BOOK+0x80),(0xe8,BOOK+0x118),
                              (0x348,BOOK+0xa8),(0x3b0,self.f.asset),(0xf80,DIFF)]:
                put(m,s+off,value)
            m.put_bytes(s+0x250,USER)
        return super().step(row)

    def probe(self,f):
        self.f=f
        self.logs=[]
        self.cancels=[]
        m=self.memory
        m.reset(0x10000)
        m.put_bytes(STATE,bytes(0xf000))
        put(m,STATE+0x7c8,CH,3)
        put(m,BUCKET,16,RING,f.head,0)
        put(m,DIFF,16,RECORDS,0)
        n=sum(row[-1]!=1 for row in f.rows)
        put(m,BOOK,16,INDEX,n,CTRL,15,14-n,n)
        put(m,BOOK+0x80,16,SLAB,n)
        put(m,BOOK+0x108,81,f.asset)
        tags=bytearray([255]*16)
        sizes={}
        total=0
        j=0
        active=[]
        for oid,side,px,sz,cap,state in f.rows:
            self.run(APPEND,{x.RDI:BUCKET,x.RSI:oid})
            if state==1:
                continue
            v=oid*0xf1357aea2e62a9c5 & MAX
            h=((v<<20)|(v>>44)) & MAX
            at=h&15
            while tags[at]!=255:
                at=(at+1)&15
            tags[at]=h>>57
            put(m,CTRL-8*(at+1),j)
            put(m,INDEX+24*j,h,oid,n if state==2 else j)
            a=SLAB+0x110*j
            j+=1
            if state:
                put(m,a,2)
                continue
            put(m,a+0x20,int(cap>=0),cap)
            put(m,a+0xb0,px)
            m.write(a+0xd2,1,side)
            put(m,a+0xe0,sz,sz,oid)
            m.put_bytes(a+0xf8,USER)
            active.append(a)
            total=min(total+sz,MAX)
            sizes[side,px]=min(sizes.get((side,px),0)+sz,MAX)
        m.put_bytes(CTRL,tags*2)
        put(m,BOOK+0x118,total)
        levels=[]
        for side in range(2):
            keys=sorted((px if side else -px) for s,px in sizes if s==side)
            base=LEVELS+0x800*side
            put(m,BOOK+0xa8+32*side,14,base,f.head%14,len(keys))
            for i,key in enumerate(keys):
                a=base+136*((f.head+i)%14)
                put(m,a,key)
                put(m,a+0x78,sizes[side,abs(key)])
                levels.append(a+0x78)
        try:
            self.run(START,{x.RAX:BUCKET,x.RBP:STATE,x.R15:BOOK})
        except End:
            pass
        else:
            raise AssertionError("did not reach cancellation join")
        out=[m.read(BOOK+0x118,8),m.read(BOOK+0x108,8),len(self.logs)]
        out.extend(m.read(a+0xe0,8) for a in active)
        out.extend(m.read(a,8) for a in levels)
        cap,ptr,head,n=(m.read(BUCKET+8*i,8) for i in range(4))
        out.append(n)
        out.extend(m.read(ptr+8*((head+i)%cap),8) for i in range(n))
        out.extend([len(self.cancels)//2,*self.cancels])
        changes=m.read(DIFF+16,8)
        out.append(changes)
        out.extend(m.bytes_at(RECORDS+0x2b8*i,77).hex() for i in range(changes))
        return " ".join(map(str,out))


def cases():
    a=(24,1,210,12,19,0)
    b=(19,1,213,9,-1,0)
    c=(23,1,209,6,7,0)
    d=(42,0,197,7,4,0)
    yield Fixture(16,(a,b,c,d),14)
    yield Fixture(8,(a,b,c,d),0)
    yield Fixture(0,(a,b,c,d),15)
    yield Fixture(-6,(a,d),15)
    yield Fixture(27,(a,b,c),12)
    yield Fixture(4,(a,))
    yield Fixture(9,())
    yield Fixture(17,(a,(*b[:-1],1),(*c[:-1],3),(*d[:-1],2)))
    yield Fixture(9,(a,b,c))
    yield Fixture(-LIMIT,tuple((k,0,90,MAX,-1,0) for k in range(6)),14)
    rng=random.Random(START)
    pick=rng.choice
    for _ in range(1050):
        q=lambda:pick([1,2,3,9,10,99,100,500,rng.getrandbits(64),LIMIT,MAX])
        pos=pick([1,10,16,90,500,-1,-4,-16,-90,-500,0,LIMIT-1,-LIMIT])
        rows=[]
        for oid in rng.sample(range(1,10**9),rng.randrange(1,11)):
            side=pick([0,1,int(pos>0),int(pos>0)])
            px=pick([1,20,77,100,102,201,LIMIT-1])
            rows.append((oid,side,px,q(),pick([-1,-1,0,q(),q()]),pick([0]*10+[1,2,3])))
        yield Fixture(pos,tuple(rows),rng.randrange(16),pick([0,9999,10001,20024]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    expected=[cpu.probe(f) for f in tasks]
    raw="".join(row+"\n" for row in expected).encode()
    (OUT/"perp.target").write_bytes(raw)
    functions={}
    for addr in sorted(REAL|{MAIN}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    count=sum(len(f.rows) for f in tasks)
    print(hex(MAIN),len(tasks),"queues,",count,"IDs",flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                cases=len(tasks),ids=count,outputs=digest(raw)),{"perp":expected}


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
        (MAIN,0x23eec37,APPEND),(MAIN,0x23ef34c,FILTER),(FILTER,0x2346efb,PRED),
        (FILTER,0x2346f3f,PRED),(PRED,0x2427c18,0x26f5c10),(PRED,0x2427c8e,0x64e4e80),
        (FILTER,0x23470f6,0x64e4e80),(FILTER,0x2347216,0x64e4e80),
        (MAIN,0x23ef47c,0x26f5c10),(MAIN,0x23ef52f,0x64e4e80),
        (MAIN,0x23ef654,0x24c8ac0),(MAIN,0x23ef6d6,CHANGE),
        (MAIN,0x23ef6f9,0x64e4ea8),(MAIN,0x23ef755,0x64e4e80),
        (MAIN,0x23ef806,0x26f5c10),(MAIN,0x23ef98e,0x2dcfc90),
        (MAIN,0x23ef9af,CHANGE),(MAIN,0x23efa04,0x23cdb30),
    ]:
        n=6 if dest in rel else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"queue edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges)


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x2427c9a,0,0x74,0x75),(0x2427ca0,0,0x74,0x75),
        (0x2347102,1,0x74,0x75),(0x2347108,1,0x84,0x85),
        (0x23ef540,0,0x75,0x74),(0x23ef556,3,0x43,0x42),
        (0x23ef560,3,0x44,0x45),(0x23ef56e,0,0x43,0x42),
        (0x23ef6e6,0,0x03,0x2b),(0x23ef6eb,9,0x83,0x82),
        (0x23ef7a8,0,0x29,0x01),(0x23ef7af,0,0x86,0x87),
        (0x23ef8a9,0,0x29,0x01),(0x23ef8ac,1,0x87,0x86),
        (0x23ef919,1,0x29,0x01),(0x23efa00,1,10,9),
        (0x25da444,0,2,3),(0x25da516,0,0x70,0x78),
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
    print(TARGET,len(expected["perp"]),"reduce queues,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
