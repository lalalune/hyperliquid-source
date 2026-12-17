"""RE-010. Spot limit entry and ID allocation in the three #115 layouts."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-routing"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"spot-book-entry"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,1<<63
MAIN=0x23e88a0
VARIANTS={MAIN:(0x23e8e90,0x23f0a80,0x23f13be),
    0x58fe4d0:(0x58feaec,0x5905cf0,0x59066eb),
    0x58fabd0:(0x58fb1ec,0x590da50,0x590e44b)}
SLOTS={0x64e4ec0:0x3c11a70,0x64e4ee0:0x3c0f670,0x64e4f78:0x3c0f570,
    0x64e4f80:0x3d1a070,0x64e4ef0:0x434f580,0x64e6a78:0x3d1a200,
    0x64df508:0x64df508,0x64df480:0x6355830,0x64df4a0:0x635de30}
REAL={0x4716cc0,0x46de680,0x45584b0,0x4556d70,0x22f6600,0x50eb430,0x22f5de0,0x50e9d40,
      0x22f0470,0x5b01050,0x2389af0,0x5138500,0x2892150,0x5a01310,0x43bd910,
      *(v[1] for v in VARIANTS.values()),*(v for v in SLOTS.values() if v<0x6000000)}
ROWS,USER,EXTRA,RESULT=p.ROWS,p.USER,p.ARG,p.RESULT
PAIRS,META,BOOK,LVLS,EVENTS,HALT,ACCOUNT,COINS,NAME,COPY,FIXED,ROW,MAP=[STATE+i for i in
    (0x6000,0x6100,0x6800,0x7000,0x8000,0x8100,0x8300,0x8500,0x8700,0x8800,0x8900,0x8a00,0x8c00)]


@dataclass(frozen=True)
class Fixture:
    side:int=0
    tif:int=2
    price:int=50000
    lots:int=20000
    bid:int=0
    ask:int=0
    priority:int=0
    alo:int=0
    reduce:int=0
    sz:int=2
    wei:int=8
    quote:int=8
    total:int=10**12
    tag:int=7
    halted:int=0
    index:int=0
    client:int=1
    now:int=25
    nanos:int=123456789
    counter:int=777
    tree:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Boundary(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.memory.statics.update(SLOTS)
        self.memory.statics.update({0x64fd9a8:0,0x64fd9f0:0,0x64fdaf8:0})
        self.real=REAL
        self.slots={0x6355830:self.alloc,
            0x64df508:lambda c:c.memory.copy(c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RDX])}

    def alloc(self,c):
        require(c.regs[x.RDI]==4,"quote name")
        c.regs[x.RAX]=COPY

    def step(self,row):
        m=self.memory
        if row.va==self.insert:
            self.out=self.regs[x.RDI]
            at=self.regs[x.RDX]
            require(self.regs[x.RSI]==BOOK and self.regs[x.R9]==STATE and
                m.bytes_at(at+0xc8,20)==self.user,"insert arguments")
            self.trace=[m.read(at+0x98,8),m.read(at+0x48,8),self.regs[x.RCX]&0xffffffff,
                self.regs[x.R8]&0xffffffff,m.read(at+0xdc,1),
                m.bytes_at(at+0xa2,16).hex() if m.read(at+0xa1,1) else "-"]
        elif row.va==self.success:
            self.reply=[0,self.regs[x.RSI]]
            raise Boundary
        elif row.va==self.after:
            at=self.out
            require(m.read(at,8)==LIMIT,"unexpected success")
            tag=m.read(at+8,8)
            self.reply=[tag]
            if tag==LIMIT+6:
                self.reply.extend([m.read(at+16,8),m.read(at+24,8)])
            elif tag==4:
                require(m.read(at+24,8)==4 and m.bytes_at(m.read(at+16,8),4)==b"USDC","minimum")
                self.reply.append(m.read(at+32,8))
            raise Boundary
        return super().step(row)

    def probe(self,f,entry=MAIN):
        self.trace=self.reply=None
        m=self.memory
        pc,self.insert,self.success=VARIANTS[entry]
        self.after=pc+5
        core=STATE+(0xb70 if entry==0x58fabd0 else 0)
        self.user=bytes([f.tag])*20
        m.reset(0x10000)
        m.put_bytes(STATE,bytes(0xf000))
        m.put_bytes(USER,self.user)
        put(m,STATE+0x38,f.counter)
        put(m,STATE+0x60,0xf6401a|(f.now<<32),f.nanos)
        put(m,STATE+0x90,1,PAIRS,1,2,META,2)
        put(m,PAIRS,1,0)
        put(m,META+0x38,NAME,4)
        m.put_bytes(NAME,b"USDC")
        m.put_bytes(META+0x48,bytes((f.quote,f.quote)))
        m.put_bytes(META+0x158+0x48,bytes((f.sz,f.wei)))
        put(m,STATE+0x378,1,HALT,0,int(f.halted!=2))
        put(m,HALT,0,f.halted)
        put(m,STATE+0x3f0,1,ACCOUNT,1)
        m.put_bytes(ACCOUNT+0x58,self.user)
        put(m,ACCOUNT,1,COINS,0,1)
        put(m,COINS,1,f.total,0,0)
        m.write(core+0xa70,1,f.alo)
        if f.index==1:
            put(m,STATE+0x290,FIXED,0,1)
            m.write(FIXED+0x62,2,1)
            put(m,FIXED+8,1)
        if f.index in (2,3):
            put(m,STATE+0xd8,1,MAP,1)
            put(m,MAP,0,1,41)
            put(m,STATE+0x168,1,ROW,int(f.index==2))
            put(m,ROW+0x98,41)
        for i,v in enumerate((f.bid,f.ask)):
            at=LVLS+i*0x700
            if f.tree:
                put(m,BOOK+0xa8+32*i,LIMIT,at if v else 0,0,int(bool(v)))
                m.write(at+0x5e2,2,int(bool(v)))
                at+=0x588
            else:
                put(m,BOOK+0xa8+32*i,2,at,0,int(bool(v)))
            put(m,at,v if i else -v)
        put(m,ROWS,1,f.lots,f.tif,0x200,f.price,0,f.side|(f.reduce<<8)|(f.client<<16))
        m.put_bytes(ROWS+51,bytes(range(16)))
        put(m,EXTRA,0,8,0,LIMIT)
        put(m,EXTRA+0x50,(f.priority<<32)|int(bool(f.priority)))
        put(m,EVENTS,0,8,0)
        try:
            self.run(entry,{x.RDI:RESULT,x.RSI:BOOK,x.RDX:ROWS,x.RCX:USER,x.R8:EXTRA,x.R9:STATE},(EVENTS,))
        except Boundary:
            require(self.trace and self.reply,"full entry")
            return " ".join(map(str,[*self.reply,m.read(STATE+0x38,8),*self.trace]))
        raise AssertionError("missed allocation")


def cases():
    yield Fixture()
    yield Fixture(halted=1)
    yield Fixture(tif=0,bid=30000,ask=50000)
    yield Fixture(tif=1)
    yield Fixture(tif=1,ask=50000)
    yield Fixture(lots=19999)
    yield Fixture(side=1,total=0,lots=1)
    yield Fixture(side=1,reduce=1)
    yield Fixture(priority=1)
    yield Fixture(tif=0,priority=1,alo=1)
    yield Fixture(tif=0,priority=1,alo=1,reduce=1)
    yield Fixture(price=100001)
    yield Fixture(price=10**15+1)
    yield Fixture(index=1)
    yield Fixture(index=2,lots=1)
    yield Fixture(index=3)
    yield Fixture(tree=1,side=1,bid=50000,ask=55000,tif=0)
    yield Fixture(tree=1,side=1,bid=50000,ask=55000,tif=1)
    yield Fixture(priority=101,client=0,tif=1,ask=50000)
    yield Fixture(price=10**15,lots=20000)
    yield Fixture(tif=3,ask=50000)
    yield Fixture(tif=4,ask=50000)
    yield Fixture(halted=2)
    yield Fixture(side=1,total=10**6,lots=1)
    yield Fixture(tag=0xff,lots=1)
    yield Fixture(tag=0xee,lots=1)
    yield Fixture(counter=MAX)
    yield Fixture(ask=50001,tif=1)
    yield Fixture(side=1,total=MAX,price=1,lots=1,bid=50000)
    yield Fixture(tif=0,priority=1)
    yield Fixture(side=1,price=1,bid=50000,lots=20000,total=MAX)
    yield Fixture(ask=49999)
    yield Fixture(price=1,lots=LIMIT-2)
    yield Fixture(price=1,lots=LIMIT-1)
    for side in range(2):
        for price in (1,1000,99999,100000,100001,100010,99999000,10**15,10**15+1,MAX):
            for lots in (1,19999,20000,(LIMIT-2)//price or 1,(LIMIT-2)//price+1,MAX):
                for total in (0,MAX):
                    yield Fixture(price=price,lots=lots,side=side,total=total,tree=side)
        for tif in range(5):
            for bid,ask in ((0,0),(0,50000),(50000,0),(49999,50001),(49999,50000),(50000,50001)):
                for priority in (0,1,2**32-1):
                    for mode in range(4):
                        yield Fixture(tif=tif,side=side,priority=priority,alo=mode&1,reduce=mode>>1,
                            bid=bid,ask=ask,tree=mode&1,client=mode>>1)
    for size in (1,10,19999):
        for delta in (-1,0,1,999999,1000000):
            for price in (1,50000,10**15):
                yield Fixture(side=1,total=size*10**6+delta,lots=size,price=price)
    rng=random.Random(0x23f0a80)
    pick=rng.choice
    for i in range(2160):
        sz=rng.randrange(9)
        quote=rng.randint(sz,8)
        wei=rng.randint(sz,10)
        p=pick((1,50000,100001,10**15,10**15+1,rng.randrange(1,10**8),rng.randrange(1,100001)*1000))
        lots=pick((1,19999,20000,MAX,10**9//p or 1,(LIMIT-1)//p+1,rng.randrange(1,10**9)))
        lo,hi=sorted(rng.sample([max(1,p-1),p,p+1,rng.randrange(1,10**8)],2))
        yield Fixture(side=i%2,tif=pick((0,1,2,2,2,3,4)),price=p,lots=lots,
            bid=pick((lo,lo,0)),ask=pick((max(hi,lo+1),0)),priority=pick((0,0,0,0,0xffffffff)),
            alo=i//2%2,reduce=int(i%17==0),sz=sz,wei=wei,quote=quote,total=pick((0,10**12,MAX)),
            tag=pick((7,7,7,0xff,0xee)),halted=pick((1,2)) if i%29==0 else 0,index=pick((0,0,0,0,1,2,3)),
            client=i//3%2,now=rng.randrange(86400),nanos=rng.randrange(10**9),
            counter=pick((0,MAX,MAX-1,rng.getrandbits(64))),tree=i//7%2)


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
            print(i,f,[hex(k) for k in list(replay.cache)[-6:]])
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
    for addr in sorted((replay.real & replay.cache.keys())|set(VARIANTS)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    counts=Counter(row.split()[0] for row in expected)
    print(hex(MAIN),len(tasks),"decisions",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),variants=variants,decisions=counts,outputs=digest(raw)),{"spot":expected}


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
    tables={}
    sites=[(0x22e8390,0x22e9c23,MAIN),(0x5af3990,0x5af3f1d,0x58fe4d0),(0x5af2180,0x5af270d,0x58fabd0)]
    for entry,(pc,insert,stop) in VARIANTS.items():
        timed=entry!=MAIN
        sites.append((entry,pc,insert))
        require(image.fde(stop)[0]==insert,"allocation")
        for a,b,dest in [(0x23f0da2,0x59060c8,0x64e4ec0),
            (0x23f0fa9,0x59062ff,0x50eb430 if timed else 0x22f6600),
            (0x23f0fc6,0x590631a,0x50e9d40 if timed else 0x22f5de0),
            (0x23f106e,0x59063ba,0x5a01310 if timed else 0x2892150),
            (0x23f10d1,0x5906416,0x4716cc0),(0x23f1131,0x5906476,0x46de680),
            (0x23f1292,0x59065c0,0x64e4ee0),(0x23f12fc,0x5906628,0x50eb430 if timed else 0x22f6600),
            (0x23f1369,0x5906693,0x5b01050 if timed else 0x22f0470)]:
            sites.append((insert,insert+b-0x5905cf0 if timed else a,dest))
        lea=insert+0x59062b9-0x5905cf0 if timed else 0x23f0f68
        table=lea+7+struct.unpack("<i",blob(image,lea+3,4))[0]
        jumps=[table+n for n in struct.unpack("<5i",blob(image,table,20))]
        require(all(image.fde(t)[0]==insert for t in jumps),"TIF")
        tables[hex(table)]=list(map(hex,jumps))
    for base in (0x22f0470,0x5b01050):
        sites.extend([(base,base+0x71,0x64e4f78),(base,base+0x9d,0x64e4f80)])
    sites.extend([(a,a+14,0x64e6a78) for a in (0x2892150,0x5a01310)])
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"spot edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges,tables=tables,slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    for entry,(_,insert,_) in VARIANTS.items():
        edits=[(0x3d1a105,0,0,1)]
        base=0x22f0470 if entry==MAIN else 0x5b01050
        edits.extend([(base+0x79,6,0x74,0x75),(base+0x17d,0,0x73,0x77),(base+0xb1,32,0xfe,0xfd)])
        for a,b,i,old,new in [
            (0x23f0db9,0x59060df,1,23,22),(0x23f0f8c,0x59062e0,3,8,9),
            (0x23f0fe1,0x5906335,2,6,7),(0x23f1015,0x5906366,8,25,24),
            (0x23f1143,0x5906488,7,5,4),(0x23f1156,0x5906498,9,0x84,0x85),
            (0x23f1173,0x59064b3,10,26,27),(0x23f1195,0x59064d3,11,0x84,0x85),
            (0x23f12b5,0x59065e3,13,20,19),(0x23f13b8,0x59066e5,26,0x45,0x44)]:
            edits.append((a if entry==MAIN else insert+b-0x5905cf0,i,old,new))
        for address,i,old,new in edits:
            require(blob(image,address,1)[0]==old,f"mutation source {address:#x}: {blob(image,address,1).hex()}")
            changed=Replay(image,{address:new}).probe(tasks[i],entry)
            require(changed!=outputs[i],f"undetected {address:#x} {i} {changed}")
            records.append(dict(entry=hex(entry),at=hex(address),index=i,original=old,replacement=new,before=outputs[i],after=changed))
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
    print(TARGET,len(expected["spot"]),"spot book entries per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
