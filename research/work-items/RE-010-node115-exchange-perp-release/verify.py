"""RE-010. Removal of perpetual margin reservations on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-rest-risk"/"verify.py"
spec=importlib.util.spec_from_file_location("rest",SOURCE)
ar=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ar
spec.loader.exec_module(ar)
p,x,ROOT,WORK,OUT=ar.p,ar.x,ar.ROOT,ar.WORK,ar.WORK/"perp-release"
require,digest,blob,put=ar.require,ar.digest,ar.blob,ar.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ar.TARGET,"node #115")
STATE,MAX,LIMIT,HI=ar.STATE,ar.MAX,ar.LIMIT,ar.HI
USER,CH,INDEX=ar.USER,ar.CH,ar.INDEX
MAIN,START,END=0x23ce3e0,0x23cfe95,0x23d02a2
RELEASE,COUNT=0x4487db0,0x23f6680
REAL=ar.REAL|{RELEASE,COUNT,0x4718140,0x4718230,0x3ec9970,0x3ec9730}
BOOK,OPEN,TREE,ROWS,OTHER=[STATE+i for i in (0x4000,0x4400,0x4600,0x4800,0x4a00)]
SLOTS={0x64e5a48:RELEASE,0x64df508:0x64df508,0x64df4a0:0x64df4a0}


@dataclass(frozen=True)
class Fixture:
    asset:int=0
    side:int=0
    quantity:int=7
    requested:int=20
    price:int=50000
    oracle:int=50000
    pos:int=-20
    leverage:int=10
    tier:int=25
    old_mark:int=48000
    bid:int=1200000
    ask:int=1800000
    bids:int=25
    asks:int=40
    old_pos:int=5
    old_lev:int=15
    aggregate:int=300000
    present:int=1
    opened:int=10
    listed:int=1
    reduce:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))


class End(Exception):
    pass


class Replay(ar.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.slots.update({0x64df508:self.copy,0x64df4a0:lambda c:None})
        self.calls={0x2dbb380:self.orders,0x26e02a0:self.erase,0x2a8b370:self.house,
                    0x2b6e540:lambda c:None,0x26fe6d0:lambda c:None,0x26f6bd0:self.account,
                    0x2db7db0:lambda c:None,0x2423be0:self.other,0x26d4e50:lambda c:None}

    def orders(self,c):
        put(c.memory,c.regs[x.RDI],1,ROWS,0,0)

    def erase(self,c):
        self.erased+=1

    def house(self,c):
        require(c.regs[x.RDI]==STATE and c.regs[x.RSI]==self.f.asset,"dex")
        c.regs[x.RAX]=CH

    def account(self,c):
        c.regs[x.RAX]=OPEN

    def other(self,c):
        c.regs[x.RAX]=OTHER

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def run(self,entry,args,stack=()):
        if entry==ar.MAIN:
            return super().run(START,{x.RBP:BOOK+0xe8,x.R14:0,x.R15:0x64df508})
        return super().run(entry,args,stack)

    def step(self,row):
        pc=row.va
        m,r=self.memory,self.regs
        if pc==START:
            f=self.f
            s=r[x.RSP]-0x800
            r[x.RSP]=s
            r[x.R14]=s+0x570
            m.put_bytes(USER,ar.ADDRESS)
            put(m,s+0x8,BOOK,12)
            put(m,s+0x30,STATE,USER,f.side)
            put(m,s+0x58,1)
            put(m,s+0x600,f.price)
            put(m,s+0x630,f.quantity,f.requested)
            m.write(s+0x610,1,f.reduce)
            put(m,BOOK+0x110,f.asset)
            put(m,OPEN+0x20,f.opened)
            put(m,ROWS+8+0x40,TREE,0,2)
            put(m,TREE+8,10,12 if f.listed else 13)
            m.write(TREE+0x62,2,2)
        if pc==END:
            raise End
        return super().step(row)

    def probe(self,f):
        self.erased=0
        try:
            super().probe(f)
        except End:
            pass
        else:
            raise ValueError("missing release")
        m=self.memory
        holders=m.read(CH+0xb8,8)
        count=m.read(INDEX+16,8) if holders else 0
        ptr=m.read(INDEX+8,8)
        if count:
            require(m.read(ptr+64,8)==f.asset and count==1,"index key")
        fields=[m.read(ptr+i,8) for i in range(0,48,8)]+[m.read(ptr+48,4)] if count else [0]*7
        return " ".join(map(str,[m.read(OPEN+0x20,8),holders,m.read(INDEX+0x48,8) if holders else 0,
                                count,*fields,*self.logs]))


def cases():
    yield Fixture()
    yield Fixture(bid=1000000,bids=20,ask=0,asks=0,aggregate=0)
    yield Fixture(bid=1000000,bids=20,ask=0,asks=0,aggregate=1000000)
    yield Fixture(asset=10001,leverage=-1,tier=15,side=1)
    yield Fixture(asset=1,leverage=-2,tier=-1,listed=0)
    yield Fixture(asset=10000,requested=26,price=1,opened=0)
    yield Fixture(asset=10000,requested=25,price=49000,opened=MAX)
    yield Fixture(present=-1)
    yield Fixture(present=0,requested=HI,price=2)
    yield Fixture(side=1,requested=2,price=LIMIT//2,ask=HI)
    yield Fixture(aggregate=MAX)
    yield Fixture(aggregate=0,old_lev=1,old_pos=0)
    yield Fixture(listed=0,bid=1500000,bids=25)
    yield Fixture(side=1,requested=1,price=HI,ask=HI,asks=1,bid=0,bids=0)
    rng=random.Random(START)
    pick=rng.choice
    for i in range(2800):
        price=pick([1,2,50000,1000000,HI//2,HI,rng.randrange(1,50001)])
        qty=pick([1,10,10000,HI//2,HI,rng.randrange(1,1001)])
        if i%3==0:
            price=rng.randrange(1,100001)
            qty=rng.randrange(1,501)
        remaining=rng.randint(0,qty)
        side=pick([0,1])
        old=rng.randint(-100,100)
        lev=pick([1,5,20,50])
        exact=price*qty<=HI
        if i%3==0:
            bid,ask=(price*qty,0) if side==0 else (0,price*qty)
            bids,asks=(qty,0) if side==0 else (0,qty)
            old=0
            total=pick([0,price*qty//lev,price*qty//lev+1])
        else:
            def number():
                return pick([0,1,HI,HI-1,rng.randrange(1000000),rng.randrange(1000000000)])
            bid,ask,bids,asks=number(),number(),number(),number()
            total=pick([0,1,MAX,MAX-1,rng.randrange(10000000)])
            if exact and i%2:
                if side:
                    ask,asks=price*qty,qty
                else:
                    bid,bids=price*qty,qty
        yield Fixture(asset=pick([0,1,10000,10001]),side=side,quantity=remaining,requested=qty,price=price,
                      oracle=pick([1,50000,HI,rng.randrange(1,100000)]),
                      pos=pick([-1000,0,100,HI,-HI,rng.randint(-100,100)]),
                      leverage=pick([-2,-1,1,3,20,100]),tier=pick([-1,1,5,25,100]),
                      old_mark=pick([1,40000,HI]),bid=bid,ask=ask,bids=bids,asks=asks,
                      old_pos=old,old_lev=lev,aggregate=total,present=pick([-1,0,1,1,1]) if i%3 else 1,
                      opened=pick([0,1,MAX,20]),listed=pick([0,1]),reduce=pick([0,1]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    for i,f in enumerate(tasks):
        try:
            replies.append(cpu.probe(f))
            require(cpu.erased==f.listed,"user set hit")
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-9:]])
            raise
    raw="".join(row+"\n" for row in replies).encode()
    (OUT/"perp.target").write_bytes(raw)
    counts=Counter("".join(row.split()[i] for i in (1,3)) for row in replies)
    logs=Counter(hex(int(pc)) for row in replies for pc in row.split()[11:])
    print(hex(MAIN),len(tasks),dict(counts),dict(logs),flush=True)
    seen=set(cpu.cache)
    require({RELEASE,COUNT,0x4718140,0x4718230}<=seen,"missing release")
    functions={}
    for addr in sorted((REAL&seen)|{MAIN}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    stats=dict(index_presence=dict(counts),logs=dict(logs),sha256=digest(raw),steps=cpu.steps,fixtures=len(tasks))
    return dict(sha256=TARGET,inputs=digest(inputs),paths={hex(MAIN):stats},functions=functions),{"perp":replies}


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
    result=ar.bindings(image)
    relative=image.relative()
    require(relative[0x64e5a48]==RELEASE,"release slot")
    sites=[
        (MAIN,0x23d0221,0x26e02a0),(MAIN,0x23d025e,COUNT),(MAIN,0x23d0274,0x2a8b370),
        (MAIN,0x23d029c,0x64e5a48),(COUNT,0x23f673a,0x26f6bd0),
        (RELEASE,0x4487deb,0x4716be0),(RELEASE,0x4487e33,0x35be560),
        (RELEASE,0x4487e55,0x455cb20),(RELEASE,0x4487e98,0x420adb0),(RELEASE,0x4487f3c,0x4483bb0),
        (0x4483bb0,0x4484289,0x4718140),(0x4483bb0,0x44842bc,0x4718230),
        (0x4718140,0x47181f6,0x3ec9970),(0x4718230,0x47182e6,0x3ec9730),
    ]
    edges=[]
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(SLOTS.get(dest,dest))])
    result.update(release_edges=edges)
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23cfeac,0,0x38,0x30),(0x23d01e5,0,0x75,0x74),(0x23d0289,0,0xb0,0xe0),
        (0x23f6746,0,0x74,0x75),(0x23f674a,0,0xc9,0xc1),
        (0x4487e8a,0,16,24),(0x4487eef,0,32,40),
        (0x4487f0c,3,0x48,0x49),(0x4487f33,0,0,1),
        (0x4483c12,0,0x45,0x44),(0x4483fe9,5,9,0x21),(0x4483fec,0,0x88,0x89),
        (0x4484004,0,15,23),(0x4484008,0,23,15),
        (0x44840f9,0,1,0x29),(0x4484102,0,0x29,1),
        (0x448412e,1,0x85,0x84),(0x448426d,2,0x75,0x74),(0x4484277,2,0x75,0x74),
        (0x4484297,2,0x85,0x84),(0x44842a7,1,0x85,0x84),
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
    print(TARGET,len(expected["perp"]),"margin releases,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
