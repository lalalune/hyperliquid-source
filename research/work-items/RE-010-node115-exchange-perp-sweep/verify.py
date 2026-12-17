"""RE-010. Ordered perpetual matching loop on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-fill-positions"/"verify.py"
spec=importlib.util.spec_from_file_location("positions",SOURCE)
ax=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ax
spec.loader.exec_module(ax)
p,x,ROOT,WORK,OUT=ax.p,ax.x,ax.ROOT,ax.WORK,ax.WORK/"perp-sweep"
require,digest,blob,put=ax.require,ax.digest,ax.blob,ax.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ax.TARGET,"node #115")
av,sz=ax.av,ax.sz
STATE,MAX,LIMIT=ax.STATE,ax.MAX,ax.LIMIT
MAIN=0x23ebea0
START=0x23ece68
MATCH=0x23f5460
REAL={ax.MAIN,MATCH,0x25da3e0}
SLOTS={0x64e5a70:0x4488e00,0x64e5ab0:ax.MAIN}
DIFF,SLAB,BOOK,LEVEL,KEY,STATUS,CANCEL,LIST,IDS,FILLED=[STATE+i for i in (
    0x2100,0x3500,0x3c00,0x4000,0x4400,0x4500,0x4700,0x4900,0x4a00,0x8400)]


@dataclass(frozen=True)
class Fixture:
    side:int=0
    depth:int=3
    limit:int=52000
    band:int=3
    lots:int=80
    self_mask:int=0
    reduce_mask:int=0
    cash:int=10000000
    balance:int=10000000
    immediate:int=0
    position:int=0
    other:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))

    def price(self,i):
        return 50000+(1-2*self.side)*1000*i


class End(Exception):
    pass


class Replay(ax.Replay):
    def __init__(self,image,patches=None):
        self.running=False
        super().__init__(image,patches)
        self.real=self.real|REAL
        self.memory.statics.update(SLOTS)
        self.calls.update({0x262dea0:self.level,0x276d060:self.house,0x2b6e390:self.zero,
                           0x2db9060:self.lookup_ids,0x2421970:self.list_ids,0x4717860:self.zero,
                           0x44e0810:lambda c:None})
        self.slots[0x4488e00]=self.band
        self.step_limit=800000

    def level(self,c):
        i=self.cursor
        if i==self.task.depth:
            c.regs[x.RAX]=0
            return
        self.cursor+=1
        c.regs[x.RAX]=KEY+8*i
        c.regs[x.RDX]=LEVEL+128*i
        c.keep_rdx=True

    def band(self,c):
        require(c.regs[x.R8]==self.task.price(self.cursor-1),"band price")
        require(c.regs[x.RCX]==self.task.side,"band side")
        self.gates.append(self.cursor-1)
        c.regs[x.RAX]=int(self.cursor<=self.task.band)

    def house(self,c):
        c.regs[x.RAX]=ax.CH

    def zero(self,c):
        c.regs[x.RAX]=0

    def lookup_ids(self,c):
        self.list_index=av.USERS.index(c.memory.bytes_at(c.regs[x.RDX],20))

    def list_ids(self,c):
        c.regs[x.RAX]=LIST+32*self.list_index

    def copy(self,c):
        if not self.running:
            return super().copy(c)
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def step(self,row):
        if not self.running:
            return super().step(row)
        pc=row.va
        r,m=self.regs,self.memory
        if pc==START and not self.base:
            self.base=r[x.RSP]-0x1100
            r[x.RSP]=s=self.base
            f=self.task
            put(m,s+0x18,BOOK)
            put(m,s+0x28,STATE)
            put(m,s+0x40,0)
            put(m,s+0x58,f.limit)
            put(m,s+0x70,f.immediate,LIMIT+27)
            put(m,s+0x90,f.side)
            put(m,s+0xd0,LIMIT+27,0)
            put(m,s+0xe8,BOOK+0x118)
            put(m,s+0x108,STATE+0x60)
            put(m,s+0x170,12,STATUS,0,6,FILLED,0,6,CANCEL,0)
            put(m,s+0x1d8,f.lots,0)
            put(m,s+0x200,1-f.immediate)
            put(m,s+0x308,STATE+0x7c0)
            put(m,s+0x338,STATE+0x80)
            put(m,s+0x868,STATE+0x968,STATE+0x7d8)
            put(m,s+0xf80,DIFF)
            m.copy(s+0xb80,av.TAKER,0x90)
        if pc==MATCH:
            self.visited.append(m.read(r[x.RDX]+0xf0,8))
        if pc==0x4485b20:
            self.user=m.bytes_at(self.base+0x410+0x120*(r[x.RCX]&1)+0xf8,20)
        if pc==0x23ed27a:
            r[x.R12]=m.read(self.base+0x48,8)
            r[x.R15]=BOOK
            return 0x23ed5d3
        if pc in (0x23eda9b,0x23ee523):
            self.error=m.read(self.base+0x118,8) if pc==0x23ee523 else 0
            raise End
        if pc in (0x23f047c,0x23f046d):
            self.error=MAX
            raise End
        return x.Machine.step(self,row)

    def sweep(self,f):
        self.running=False
        self.probe(MATCH,ax.Fixture(side=f.side,position=f.position,other=f.other,cash=f.cash,
                                   balance=f.balance,maker_fee=0,taker_fee=0,remaining=f.lots,cap=-1))
        self.running=True
        self.task=f
        self.base=0
        self.cursor=0
        self.gates=[]
        self.visited=[]
        self.rows={av.USERS[i]:ax.ACCOUNT+i*0x98 for i in range(2)}
        self.touched=set()
        self.active=set()
        self.amounts=[]
        m=self.memory
        for i,v in enumerate([f.position,f.other]):
            put(m,ax.ACCOUNT+0x98*i+0x20,int(v!=0))
            put(m,LIST+32*i,6,IDS+64*i,0)
        put(m,ax.ABSOLUTE,abs(f.position)+abs(f.other))
        put(m,BOOK+0x88,SLAB,2*f.depth)
        put(m,BOOK+0x108,0,0,f.depth*30)
        put(m,DIFF,6,STATE+0x1000,0)
        for i in range(f.depth):
            put(m,KEY+i*8,f.price(i)*(1-2*f.side))
            put(m,LEVEL+128*i,1,2*i)
            put(m,LEVEL+128*i+0x70,30)
            for j in range(2):
                n=2*i+j
                a=SLAB+0x110*n
                put(m,a+0x10,1-j,n+1)
                put(m,a+0x78,LIMIT)
                put(m,a+0xb0,f.price(i))
                m.write(a+0xc0,1,(f.reduce_mask>>n)&1)
                m.write(a+0xd2,1,1-f.side)
                put(m,a+0xe0,10+10*j)
                put(m,a+0xf0,111-n)
                m.put_bytes(a+0xf8,av.USERS[(f.self_mask>>n)&1])
        try:
            self.run(START,{x.RBP:STATE,x.R15:BOOK,x.R14:0})
        except End:
            pass
        s=self.base
        if self.error:
            row=[self.error]
        else:
            row=[0,m.read(s+0x200,1),m.read(s+0x1d8,8),m.read(s+0x1e0,8),
                 m.read(BOOK+0x108,8),m.read(BOOK+0x118,8),m.read(s+0x198,8)]
            for i in range(2):
                row.extend([m.read(ax.ACCOUNT+0x98*i+0x48,8),m.read(ax.POSITIONS+0x100*i+24,8)])
            for i in range(f.depth*2):
                row.append(m.read(SLAB+i*0x110+0xe0,8))
            for at,size,count,off in [(STATUS,32,0x180,28),(CANCEL,40,0x1b0,32)]:
                n=m.read(s+count,8)
                row.append(n)
                for i in range(n):
                    row.extend([m.read(at+size*i,8),m.read(at+size*i+off,1)])
        return " ".join(map(str,[len(self.gates),len(self.visited),*self.visited,*row]))


def cases():
    yield Fixture()
    yield Fixture(side=1,limit=48000)
    yield Fixture(lots=30)
    yield Fixture(lots=23)
    yield Fixture(lots=100)
    yield Fixture(lots=100,immediate=1)
    yield Fixture(band=0)
    yield Fixture(band=1)
    yield Fixture(limit=50000)
    yield Fixture(limit=49999)
    yield Fixture(reduce_mask=63)
    yield Fixture(self_mask=63)
    yield Fixture(balance=0)
    yield Fixture(cash=0)
    yield Fixture(self_mask=5,reduce_mask=2)
    rng=random.Random(START)
    pick=rng.choice
    for _ in range(432):
        side=pick([0,1])
        yield Fixture(side=side,depth=pick([0,1,2,3,3,3]),limit=50000+(1-2*side)*pick([-1,0,500,1000,1500,2000,3000]),
                      band=pick([0,1,2,3,3,3]),lots=pick([1,5,10,11,20,30,31,57,70,90,120]),
                      self_mask=pick([0,0,0,rng.randrange(64)]),reduce_mask=pick([0,0,rng.randrange(64)]),
                      cash=pick([0,1,100000,200000,10000000,10000000]),
                      balance=pick([0,50000,100000,200000,10000000,10000000]),
                      immediate=pick([0,1]),position=pick([-20,0,0,20,70]),other=pick([-5,0,0,10]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    traces=[]
    counts=Counter()
    for i,f in enumerate(tasks):
        try:
            trace=cpu.sweep(f)
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
        traces.append(trace)
        replies.append(" ".join(trace.split()[2+len(cpu.visited):]))
        counts["visits"]+=len(cpu.visited)
        counts["gates"]+=len(cpu.gates)
        if cpu.error:
            counts[hex(cpu.error)]+=1
        else:
            counts["success"]+=1
            counts["fills"]+=int(replies[-1].split()[6])
    raw="".join(line+"\n" for line in replies).encode()
    traced="".join(line+"\n" for line in traces).encode()
    (OUT/"perp.trace").write_bytes(traced)
    (OUT/"perp.target").write_bytes(raw)
    functions={}
    for addr in sorted({MAIN}|(set(cpu.real)&set(cpu.cache))):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),dict(counts),flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                counts=dict(counts),cases=len(tasks),outputs=digest(raw),trace=digest(traced)),{"perp":replies}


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
    result=ax.bindings(image)
    rel=image.relative()
    require(all(rel[k]==v for k,v in SLOTS.items()),"sweep slots")
    for pc,dest in [(0x23ece70,0x262dea0),(0x23ecebb,0x276d060),(0x23ecefd,0x64e5a70),
                    (0x23ecf75,MATCH),(0x23ecf9e,0x2b6e390),(0x23ed07b,MATCH),(0x23ed233,0x25da3e0)]:
        n=6 if dest in rel else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==MAIN and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"sweep edge {pc:#x}")
        result["edges"].append([hex(MAIN),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=(OUT/"perp.trace").read_text().splitlines()
    records=[]
    edits=[
        (0x23ece79,0,0x84,0x85),(0x23ece91,8,0x95,0x94),(0x23ece94,0,0x93,0x92),
        (0x23ecea0,0,0x85,0x84),(0x23ecf06,0,0x84,0x85),(0x23ed8f6,0,0x75,0x74),
        (0x23ed907,0,0x84,0x85),(0x23ed918,3,0x85,0x84),(0x23ed985,12,0x84,0x85),
        (0x23ed9b5,2,0,1),(0x23ee37c,7,0x84,0x85),(0x23ee388,7,0,1),
        (0x23ee4f7,6,19,18),(0x23ed26a,0,1,0x29),(0x23ed1ed,0,0x29,1),
    ]
    for pc,i,old,new in edits:
        fields=outputs[i].split()
        require(" ".join(fields[2+int(fields[1]):])==expected["perp"][i],"trace")
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).sweep(tasks[i])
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
    print(TARGET,len(expected["perp"]),"perpetual sweeps,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
