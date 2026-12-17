"""RE-010. Spot cancellation on a collateral shortfall on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-placement-accounts"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"spot-preprocess"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,1<<63
MAIN=0x2bb33a0
USER,ROWS,ADDRESS=av.USER,av.ROWS,av.ADDRESS
MAP,PAIRS,COINS,MODE,EXTRA=av.SPOT,av.PAIRS,av.COINS,av.MODE,av.EXTRA
META,BOOK,IDS,QUOTE,DATA,ALLOC=[STATE+i for i in (0xa000,0xb000,0xc000,0xc100,0xd000,0x20000)]
SLOTS={0x64e4ef8:0x3c479c0,0x64e64a0:0x3bf4fa0,0x64e7818:0x3c4a8c0,
       0x64df480:0x6355830,0x64df4a0:0x635de30,0x64df508:0x64df508,0x64dfb50:0x64dfb50,
       0x64df568:0x64df568,0x64e71a8:0x64fd9b0}
VARIANTS={MAIN:0,0x547e210:0,0x547ddf0:0xb70}
REAL={0x5b85800,0x5b840b0,0x5b838c0,0x55e8cb0,0x55e8c30,0x4ef4480,0x5acf660,
      0x5b1b100,0x5b293d0,0x58ef290,0x51e1590,0x5346be0,0x4ef4010,0x57f7bd0,
      0x5b84420,0x51d18c0,0x51343f0,0x4ceb710,0x3c479c0,0x3bf4fa0,0x3c4a8c0,0x45584b0,0x4556d70,0x2a8a770,
      0x234c8e0,0x2360700,0x2359710,0x22b3d40,0x2315e80,0x2313440,0x2444c50,
      0x26f5c10,0x23e0c90,0x24c6ea0,0x22bb2f0,0x243c310,0x1d324d0}
# Pair 0 trades 1 against 0. 1 and 0 are also used on the other side.
PAIRS_LIST=[(1,0),(2,0),(0,2),(2,1),(1,2)]
BOOK_IDS=(0,1,2,3,4)
ORDERS=((39,0,0,0),(11,1,0,0),(15,0,0,0),(13,0,1,0),(9,0,0,1))


@dataclass(frozen=True)
class Fixture:
    enabled:int=1
    present:int=1
    limit:int=1
    tif:int=2
    sized:int=1
    side:int=0
    qty:int=20
    price:int=1000
    decimals:int=3
    total:int=20000
    hold:int=1
    mode:int=1
    flags:int=0
    kind:int=0
    count:int=123
    now:int=25
    fail:int=2
    indices:tuple=(2,1,0)
    books:tuple=tuple(tuple((n+100*i,s,r,u) for n,s,r,u in ORDERS) for i in BOOK_IDS)

    def line(self):
        prefix=[v for v in vars(self).values() if type(v)==int]
        prefix.extend([len(self.indices),*self.indices])
        for book in self.books:
            prefix.append(len(book))
            for row in book:
                prefix.extend(row)
        return " ".join(map(str,prefix))


class Replay:
    def __init__(self,image,patches=None):
        self.cpu=c=x.Machine(image,patches)
        self.mem=m=c.memory
        m.statics.update(SLOTS)
        m.statics.update({0x64fd9a8:0,0x64fd9f0:0,0x64fdaf8:0})
        c.real=REAL
        def copy(cpu):
            dst,src,n=(cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX))
            m.copy(dst,src,n)
            cpu.regs[x.RAX]=dst
        def compare(cpu):
            a,b,n=(cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX))
            lhs,rhs=m.bytes_at(a,n),m.bytes_at(b,n)
            cpu.regs[x.RAX]=((lhs>rhs)-(lhs<rhs))&MAX
        def alloc(n):
            require(0<n<0x10000,"allocation")
            addr=self.top
            self.top+=(n+15)&-16
            return addr
        def malloc(cpu):
            cpu.regs[x.RAX]=alloc(cpu.regs[x.RDI])
        def grow(cpu):
            ptr,n,width=(cpu.regs[i] for i in (x.RDI,x.RSI,x.R8))
            require(m.read(ptr,8)==n and width in (8,16),"growth")
            dst=alloc(n*2*width)
            m.copy(dst,m.read(ptr+8,8),n*width)
            put(m,ptr,2*n,dst)
        def write(cpu):
            ptr,idx,key=(cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX))
            require(idx==self.core+0x968 and m.bytes_at(key,20)==ADDRESS,"owner index")
            put(m,ptr,0,idx)
        def entry(cpu):
            require(m.read(cpu.regs[x.RDI]+8,8)==self.core+0x968,"counter")
            cpu.regs[x.RAX]=MODE+8
            self.updated+=1
        def lookup(cpu):
            require(cpu.regs[x.RDI]==STATE+0x3f0 and m.bytes_at(cpu.regs[x.RSI],20)==ADDRESS,"spot owner")
            cpu.regs[x.RAX]=MAP
        def cancel(cpu):
            result,state,pair,oid,user,tag=(cpu.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9))
            require(state==STATE and m.bytes_at(user,20)==ADDRESS and self.updated==1,"cancel owner")
            self.calls.append(f"{pair}.{oid}.{tag}.{m.read(MODE+16,8)}")
            m.write(result,2,0xc9 if self.f.fail==len(self.calls) else av.OK)
        c.slots={0x64df508:copy,0x64df568:copy,0x64dfb50:compare,0x6355830:malloc,0x635de30:lambda c:None}
        c.calls={0x4ef49e0:write,0x582c250:entry,0x5573bb0:cancel,0x5573680:cancel,
                 0x5630000:lambda c:None,0x5963a10:grow,0x2b6e6b0:write,0x26f6bd0:entry,0x4716cc0:lookup,
                 0x2c31ae0:cancel,0x2c94f00:lambda c:None,0x231e050:grow}

    def book(self,i,rows):
        m=self.mem
        b=BOOK+0x120*i
        data=DATA+0x2000*i
        user,tree,entries,ctrl,slab=[data+v for v in (0,0x100,0x200,0x400,0x500)]
        put(m,b+0x110,i)
        put(m,b+0x80,len(rows),slab,len(rows))
        put(m,b+0xe8,1,user,0,1)
        m.put_bytes(user,ADDRESS)
        slots=[j for j,(_,_,_,other) in enumerate(rows) if not other]
        put(m,user+0x58,tree,0,len(slots))
        put(m,tree+8,*slots)
        m.write(tree+0x62,2,len(slots))
        put(m,b,len(rows),entries,len(rows),ctrl,15,14-len(rows),len(rows))
        tags=bytearray([255])*16
        for j,(oid,side,reduce,other) in enumerate(rows):
            h=oid*0xf1357aea2e62a9c5 & MAX
            h=(h<<20 | h>>44)&MAX
            bucket=h&15
            while tags[bucket]!=255:
                bucket=(bucket+1)&15
            tags[bucket]=h>>57
            put(m,ctrl-8*(bucket+1),j)
            put(m,entries+24*j,h,oid,j)
            at=slab+0x110*j
            m.write(at+0xd2,1,side)
            m.write(at+0xc0,1,reduce)
            put(m,at+0xf0,oid)
            m.put_bytes(at+0xf8,ADDRESS if not other else bytes([255])*20)
        m.put_bytes(ctrl,tags+tags)

    def probe(self,f,entry=MAIN):
        self.core=STATE+VARIANTS[entry]
        m=self.mem
        self.top,self.updated,self.calls,self.f=ALLOC,0,[],f
        m.reset(0x30000)
        m.put_bytes(STATE,bytes(0x30000))
        m.put_bytes(USER,ADDRESS)
        put(m,STATE+0x60,0xf6401a|(f.now<<32),456)
        put(m,self.core+0x968,1,MODE,1)
        m.put_bytes(MODE+0x48,ADDRESS)
        m.write(MODE+8+0x3c,1,f.mode)
        put(m,MODE+16,f.count)
        m.write(self.core+0xa72,1,f.enabled)
        m.write(STATE+0x7b8,2,(f.flags&1)|((f.flags&2)<<7))
        put(m,ROWS,f.sized,f.qty,f.tif,2<<8 if f.limit else 0,f.price,0,f.side)
        put(m,EXTRA,0 if f.present else LIMIT)
        put(m,STATE+0x90,5,PAIRS,5)
        for i,(base,quote) in enumerate(PAIRS_LIST):
            put(m,PAIRS+i*32,base,quote)
        put(m,STATE+0xa8,3,META,3)
        m.write(META+0x158+0x49,1,f.decimals)
        put(m,IDS,*f.indices)
        for i in (0,1):
            put(m,META+i*0x158+0x58,IDS,len(f.indices))
        token=f.side
        put(m,STATE+0x378,1,QUOTE,0,int(f.kind!=0))
        put(m,QUOTE,token,int(f.kind==2))
        put(m,MAP,1,COINS,0,1)
        put(m,COINS,token,f.total,f.hold)
        put(m,self.core+0x3ad8,5,BOOK,5)
        for i,rows in enumerate(f.books):
            self.book(i,rows)
        self.cpu.run(entry,{x.RDI:USER,x.RSI:ROWS,x.RDX:EXTRA,x.RCX:STATE})
        return " ".join(map(str,[self.updated,m.read(MODE+16,8),m.read(MODE+8+0x30,8),m.read(MODE+8+0x38,4),*self.calls]))


def cases():
    yield Fixture()
    yield Fixture(kind=1)
    yield Fixture(side=1,kind=2,indices=(4,3,0))
    yield Fixture(total=20001)
    yield Fixture(mode=4)
    yield Fixture(mode=4,flags=1)
    yield Fixture(mode=3)
    yield Fixture(mode=3,flags=2)
    yield Fixture(qty=MAX)
    yield Fixture(side=1,qty=MAX,decimals=1)
    yield Fixture(sized=0)
    yield Fixture(limit=0)
    yield Fixture(tif=0)
    yield Fixture(tif=4)
    yield Fixture(tif=3)
    yield Fixture(tif=1)
    yield Fixture(present=0)
    yield Fixture(enabled=0)
    yield Fixture(count=MAX-1)
    yield Fixture(indices=())
    yield Fixture(total=MAX,hold=MAX)
    yield Fixture(kind=1,books=((),)*5)
    yield Fixture(kind=1,side=1,count=MAX)
    yield Fixture(kind=2,indices=(2,1,0,0))
    yield Fixture(side=1,indices=(0,),books=(((19,1,0,0),),(),(),(),()))
    rng=random.Random(MAIN)
    pick=rng.choice
    for i in range(1090):
        books=[]
        for j in BOOK_IDS:
            rows=[]
            for k in range(rng.randrange(8)):
                rows.append((k+1+100*j+(rng.randrange(1<<52)<<10),rng.randrange(2),
                             pick([0,0,0,1]),pick([0,0,0,1])))
            books.append(tuple(rows))
        side=rng.randrange(2)
        indices=[k for k,pair in enumerate(PAIRS_LIST) if side in pair]
        rng.shuffle(indices)
        yield Fixture(side=side,mode=pick([0,1,1,2,3,4]),flags=rng.randrange(4),
                      qty=pick([1,3,20,201,10000,1<<40]),price=pick([1,1000,1000000,MAX]),
                      decimals=pick([0,1,3,6,8,12,19]),kind=rng.randrange(3),tif=pick([1,2,3]),
                      total=pick([0,20,300,10000,20000,20001,MAX]),hold=pick([0,1,5,100,MAX]),
                      count=pick([0,100,MAX-5,MAX]),now=rng.randrange(86400),
                      fail=rng.randrange(8),books=tuple(books),indices=tuple(indices))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    replay=Replay(image)
    expected=[]
    variants={}
    for i,f in enumerate(tasks):
        try:
            expected.append(replay.probe(f))
        except Exception:
            print(i,f,[hex(k) for k in list(replay.cpu.cache)[-6:]])
            raise
    raw="".join(row+"\n" for row in expected).encode()
    for entry in VARIANTS:
        rows=expected if entry==MAIN else [replay.probe(f,entry) for f in tasks]
        projected="".join(row+"\n" for row in rows).encode()
        (OUT/f"spot-{entry:x}.target").write_bytes(projected)
        variants[hex(entry)]=digest(projected)
        for i,row in enumerate(rows):
            require(row==expected[i],f"{entry:#x} {i}: {row} vs {expected[i]}")
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted((replay.cpu.real & replay.cpu.cache.keys())|set(VARIANTS)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    counts=Counter(len(row.split())-4 for row in expected)
    print(hex(MAIN),len(tasks),"cancellations",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.cpu.steps,
                cases=len(tasks),variants=variants,cancellations=counts,outputs=digest(raw)),{"spot":expected}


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
        (0x2703da0,0x27040d3,0x2c6b3b0),(0x2c6b3b0,0x2c6b675,0x22e7ad0),
        (0x22e7ad0,0x22e7b0d,MAIN),(0x5af0be0,0x5af0c1d,0x547e210),(0x5af0760,0x5af079d,0x547ddf0),
        (0x2359710,0x235972c,0x22b3d40),(0x22b3d40,0x22b3e0e,0x23e0c90),
        (0x23e0c90,0x23e0e61,0x22bb2f0),(0x22bb2f0,0x22bb76e,0x243c310),
        (0x22b3d40,0x22b3e79,0x2315e80),(0x2315e80,0x2316168,0x26f5c10),
        (0x2c31ae0,0x2c31b5f,0x23cdf70),(0x2c31ae0,0x2c31bd0,0x241a3c0)]
    for entry,account,cancel in [(MAIN,0x2a8a770,0x2c31ae0),(0x547e210,0x55e8c30,0x5573bb0),
                                 (0x547ddf0,0x55e8cb0,0x5573680)]:
        for off,dest in [(0x8a,0x64e4ef8),(0xd7,0x64e64a0),(0xed,account),(0x124,0x64e7818),
                         (0x16a,0x234c8e0 if entry==MAIN else 0x5b85800),
                         (0x1ba,0x2360700 if entry==MAIN else 0x5b840b0),
                         (0x237,0x2359710 if entry==MAIN else 0x5b838c0),(0x312,cancel)]:
            sites.append((entry,entry+off,dest))
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"spot edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    require(blob(image,0x270403f,12)==bytes.fromhex("48c784242801000000000000"),"ordinary empty vector")
    return dict(edges=edges,slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x2bb33c9,0,1,0),(0x2bb33d7,16,0x80,0x81),(0x2bb33df,0,2,1),
        (0x2bb33ed,14,2,1),(0x2bb33f6,10,1,0),(0x2bb341b,1,1,0),
        (0x2bb3439,0,0x84,0x85),(0x2bb3480,0,0x85,0x84),
        (0x2bb3497,5,4,5),(0x2bb34b2,0,1,0),(0x2bb34cc,0,0x74,0x75),
        (0x2bb3620,0,1,0x29),(0x2bb3634,0,8,0),(0x2bb3642,0,0x30,0x28),
        (0x2bb36ae,0,0x27,0x26),(0x3bf50bd,3,0x96,0x92),
        (0x3c47a3f,2,10,1),(0x3c4a99b,1,1,0),(0x22bb4d7,0,1,0),
        (0x22bb6bc,0,1,0),(0x23161ef,0,1,0),(0x2315fef,0,1,0),
        (0x23163b1,0,0xf0,0xe8),
    ]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}: {blob(image,pc,1).hex()}")
        for entry in (VARIANTS if MAIN<=pc<0x2bb37be else [MAIN]):
            address=pc-MAIN+entry if entry!=MAIN else pc
            require(blob(image,address,1)[0]==old,f"variant source {address:#x}")
            changed=Replay(image,{address:new}).probe(tasks[i],entry)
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
    print(TARGET,len(expected["spot"]),"spot shortfall cases per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
