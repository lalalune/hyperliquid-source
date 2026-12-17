"""RE-010. Spot first maker price and resting hold in the three #115 layouts."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-book-entry"/"verify.py"
spec=importlib.util.spec_from_file_location("book_entry",SOURCE)
bv=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=bv
spec.loader.exec_module(bv)
p,x,ROOT,WORK,OUT=bv.p,bv.x,bv.ROOT,bv.WORK,bv.WORK/"spot-rest-risk"
require,digest,blob,put=bv.require,bv.digest,bv.blob,bv.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==bv.TARGET,"node #115")
STATE,MAX,LIMIT=bv.STATE,bv.MAX,1<<63
MAIN,VARIANTS=bv.MAIN,bv.VARIANTS
STOPS={MAIN:(0x23f1759,0x23f30b3),0x58fe4d0:(0x5906a87,0x5908004),0x58fabd0:(0x590e7e7,0x590fd64)}
SLOTS={0x64e71a8:0x64fd9b0,0x64e5ae0:0x3c0fe80,0x64e5ae8:0x421a520,0x64e5b10:0x3c0de20,0x64e7168:0x3c49360,
       0x64e4ef8:0x3c479c0,0x64e5af8:0x3bf4b00}
REAL={0x4546040,0x456e750,0x594b7c0,0x2447f90,0x51e1590,0x51dc470,0x2d55a60,0x4da39a0,0x262dea0,0x4e199f0,0x22bc320,0x2444c50,0x2a82220,0x242c100,
      0x5949730,0x5345a40,0x5242320,0x5495210,0x5495680,0x5957f70,0x2a8a770,0x4ef4480,
      0x4551d60,0x4716be0,0x4717440,0x45927a0,0x3ee69c0,0x3ccabb0,0x3f16820,0x243a3b0,
      0x242e2e0,0x58e6f10,*(v for v in SLOTS.values() if v<0x6000000)}
MODE,CONTROL,DEX,PERP=[STATE+i for i in (0x9000,0x9400,0x9600,0xa000)]
PRIVILEGED=bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a")


@dataclass(frozen=True)
class Fixture(bv.Fixture):
    count:int=0
    perp:int=0
    spot:int=0
    privileged:int=0
    tracked:int=0
    alternate:int=0
    held:int=0
    missing:int=0


class Replay(bv.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|REAL
        self.memory.statics.update(SLOTS)
        self.memory.statics.update({0x64fdad0:0,0x64fdad8:0,0x64fd9b0:0,0x64fd9b8:0,0x64f01d8:0})
        self.hashes={}

    def run(self,entry,args,stack):
        m=self.memory
        f=self.f
        core=STATE+(0xb70 if entry==0x58fabd0 else 0)
        if f.privileged:
            self.user=PRIVILEGED
            m.put_bytes(bv.USER,self.user)
        if self.user not in self.hashes:
            self.hashes[self.user]=x.Machine.run(self,0x4717440,{x.RDI:3,x.RSI:5,x.RDX:bv.USER})
        h=self.hashes[self.user]
        put(m,core+0x968,1,MODE,1)
        put(m,MODE+0x28,f.count)
        m.put_bytes(MODE+0x48,self.user)
        put(m,core+0x7c0,1,DEX,1)
        put(m,DEX+0x60,1,PERP,1)
        m.put_bytes(PERP+0x80,self.user)
        put(m,PERP+0x50,f.perp,0)
        tags=bytearray([255])*16
        if f.missing!=1:
            tags[h&15]=h>>57
        m.put_bytes(CONTROL,tags+tags)
        n=int(f.missing!=1)
        put(m,STATE+0x3f0,n,bv.ACCOUNT,n,CONTROL,15,14-n,n,3,5)
        m.put_bytes(bv.ACCOUNT+0x58,self.user)
        put(m,bv.ACCOUNT+0x40,f.spot,0)
        quote=2 if f.alternate else 0
        if quote:
            put(m,bv.PAIRS,1,quote)
            put(m,STATE+0xa8,3,bv.META,3)
            m.copy(bv.META+0x2b0,bv.META,0x158)
        rows=[(quote,0)]
        if f.tracked:
            rows.append((1,f.tracked-1))
        put(m,STATE+0x378,2,bv.HALT,0,len(rows))
        for i,(token,halt) in enumerate(sorted(rows)):
            put(m,bv.HALT+16*i,token,halt)
        put(m,bv.ACCOUNT,2,bv.COINS,0,2)
        for i,token in enumerate(sorted((quote,1))):
            at=bv.COINS+32*i
            put(m,at,token,f.total,f.held,0)
            if token==(1 if f.side else quote):
                self.balance=at+8
        if f.missing==2:
            put(m,bv.ACCOUNT,2,bv.COINS,0,0)
            m.put_bytes(bv.COINS,bytes(64))
        return super().run(entry,args,stack)

    def step(self,row):
        r,m=self.regs,self.memory
        if row.va==self.success:
            self.oid=r[x.RSI]
            return x.Machine.step(self,row)
        if row.va in (0x2a82220,0x5495210,0x5495680):
            require(m.read(r[x.RDX],1)==1,"descriptor")
            self.trace2+="c"
        if row.va==0x3c0fe80:
            self.trace2+="p"
            self.price=r[x.R8]
            require(r[x.RDX]==0 and r[x.RCX]&255==self.f.side,"price inputs")
        if row.va==0x3c0de20:
            self.trace2+="r"
            at=r[x.RCX]
            require(m.read(at,8)==m.read(at+8,8)==self.f.lots and m.read(at+16,8)==self.f.price
                    and m.bytes_at(at+24,20)==self.user,"rest row")
        if row.va in self.stops:
            self.reply=[self.stops.index(row.va)+1]
            raise bv.Boundary
        return super().step(row)

    def probe(self,f,entry=MAIN):
        self.f=f
        self.trace2=""
        self.oid=None
        self.price=0
        self.stops=STOPS[entry]
        super().probe(f,entry)
        require(self.oid is not None,f"early rejection {self.reply}")
        m=self.memory
        count=m.read(bv.ACCOUNT+24,8) if f.missing==2 else int(f.missing!=1)
        if f.missing==2 and count:
            at=bv.COINS+32*m.read(bv.ACCOUNT+16,8)
            require(count==1 and m.read(at,8)==(1 if f.side else 2*f.alternate),"new token")
            require(m.read(at+8,24)==0,"new balance")
        return " ".join(map(str,[*self.reply,self.trace2,self.price,self.oid,m.read(STATE+0x38,8),
            0 if f.missing else m.read(self.balance,8),0 if f.missing else m.read(self.balance+8,8),count]))


def cases():
    yield Fixture()
    yield Fixture(side=1)
    yield Fixture(held=1,total=10**9)
    yield Fixture(missing=1)
    yield Fixture(count=1000)
    yield Fixture(count=1000,spot=500000000)
    yield Fixture(count=1001,perp=10**9)
    yield Fixture(count=1001,privileged=1)
    yield Fixture(count=MAX,tag=0xff)
    yield Fixture(ask=50000)
    yield Fixture(side=1,bid=50000,tree=1)
    yield Fixture(side=1,tracked=1)
    yield Fixture(side=1,tracked=2,bid=50000)
    yield Fixture(price=1300000,tracked=1)
    yield Fixture(price=1300000,tracked=1,alternate=1)
    yield Fixture(price=1300000,tracked=1,ask=1200000)
    yield Fixture(price=1300000,tracked=1,ask=1210000)
    yield Fixture(side=1,price=800000,tracked=2)
    yield Fixture(side=1,price=799990,tracked=2)
    yield Fixture(side=1,total=0,lots=MAX)
    yield Fixture(held=MAX,total=MAX)
    yield Fixture(total=10**9)
    yield Fixture(count=1000,spot=499999999)
    yield Fixture(side=1,total=19999999999)
    yield Fixture(count=1000,price=1300000,tracked=1)
    yield Fixture(ask=50001,count=1000)
    yield Fixture(price=1200000,tracked=1)
    yield Fixture(missing=2)
    yield Fixture(missing=2,side=1)
    yield Fixture(missing=2,side=1,count=1000)
    yield Fixture(missing=2,side=1,tracked=1)
    for side in range(2):
        for tree in range(2):
            for move in (-1,0,1):
                for tif in (0,1,2,3,4):
                    if (tif==0 and move<=0) or (tif in (1,3,4) and move>0):
                        continue
                    yield Fixture(side=side,tree=tree,tif=tif,count=5000,bid=(50000-move if side else 0),
                        ask=(50000+move if not side else 0),lots=30000,priority=int(tif in (0,1)),alo=1)
        for c in (999,1000,1001,4999,5000,9999,10000,MAX):
            for tag,priv in ((7,0),(0xee,0),(0xff,0),(7,1)):
                for perp,spot in ((0,0),(0,499999999),(5,499999995),(MAX,0),(0,MAX)):
                    yield Fixture(side=side,count=c,tag=tag,privileged=priv,perp=perp,spot=spot)
        for sz in (0,2,5,8):
            scale=10**(8-sz)
            for price in sorted({max(1,scale*n//10+step*max(1,scale//10000)) for n in (8,12) for step in (-1,0,1)}):
                for tracked in (0,1,2):
                    for alternate in (0,1):
                        yield Fixture(side=side,sz=sz,price=price,tracked=tracked,alternate=alternate,
                            lots=10**9//price+1,total=MAX)
        for held in (0,1,10**9,MAX-1,MAX):
            for delta in (-1,0,1):
                for wei in (2,3,8,10):
                    reserve=20000*(10**(wei-2) if side else 50000)
                    yield Fixture(side=side,total=min(MAX,held+reserve+delta),wei=wei,held=held)
    rng=random.Random(0x23f308e)
    pick=rng.choice
    for i in range(1400):
        side=i%2
        sz=rng.randint(0,5)
        price=pick((50000,799990,800000,1200000,1200100,rng.randrange(1,10000)*1000))
        opposite=pick((0,0,0,price,price+1,price-1,10**(8-sz)))
        cross=opposite and (opposite>=price if side else opposite<=price)
        tif=pick((1,2,3,4)) if cross else pick((0,2))
        lots=pick((10**9//min(price,opposite or price)+1,10**9,10**10))
        total=pick((0,10**13,MAX,price*lots))
        missing=2 if i%31==0 else int(i%19==0)
        yield Fixture(side=side,price=price,lots=lots,tree=i//2%2,sz=sz,wei=rng.randint(sz,10),
            count=pick((0,999,1000,1001,2500,5000,MAX)),privileged=int(i%23==0),
            tag=pick((7,7,7,7,0xff,0xee)),tracked=pick((0,0,1,2)),alternate=int(i%11==0),
            total=total,held=pick((0,0,total//2,total)),missing=missing,perp=pick((0,500000000,10**12)),
            spot=0 if missing else pick((0,1,500000000,10**12)),tif=tif,client=i//5%2,
            bid=opposite if side else 0,ask=0 if side else opposite,alo=1,priority=42 if tif in (0,1) else 0,
            counter=pick((777,0,MAX,MAX-1)))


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
    sites=[(0x3c0fe80,0x3c0ff40,0x4556d70),(0x3c0fe80,0x3c0ff69,0x64e7168),
       (0x3c0de20,0x3c0de53,0x64e4ef8),(0x3c0de20,0x3c0de73,0x64e5af8),
       (0x3bf4b00,0x3bf4b48,0x4717440),(0x3bf4b00,0x3bf4b91,0x3ee69c0),
       (0x3bf4b00,0x3bf4bb9,0x3ccabb0),(0x3bf4b00,0x3bf4bc1,0x3f16820),
       (0x2a82220,0x2a82308,0x64e5ae8),(0x5495210,0x549532e,0x64e5ae8),(0x5495680,0x549579e,0x64e5ae8)]
    for entry,(pc,insert,_) in VARIANTS.items():
        timed=entry!=MAIN
        sites.append((entry,pc,insert))
        for a,b,dest in [(0x23f1605,0x5906934,0x4da39a0 if timed else 0x2d55a60),
            (0x23f16cc,0x59069ff,0x4e199f0 if timed else 0x262dea0),
            (0x23f174b,0x5906a79,0x64e5ae0),(0x23f2cd2,0x5907cca,0x5345a40 if timed else 0x22bc320),
            (0x23f2eb3,0x5907e19,0x5242320 if timed else 0x2444c50),
            (0x23f2f0d,0x5907e6a,0x2a82220 if not timed else 0x5495210 if entry==0x58fe4d0 else 0x5495680),
            (0x23f300f,0x5907f6c,0x64e5ae0),(0x23f308e,0x5907fed,0x64e5b10)]:
            sites.append((insert,insert+b-0x5905cf0 if timed else a,dest))
    require(struct.unpack("<d",blob(image,0x4592d8,8))[0]==0.2,"band")
    require(struct.unpack("<d",blob(image,0x458dc8,8))[0]==-1.0,"shift")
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
    for entry,(_,insert,_) in VARIANTS.items():
        edits=[(0x3c0fea5,13,0x85,0x84),(0x3c0ffc0,11,0x74,0x75),(0x3c0ffd7,18,0x93,0x92),
            (0x3c0ff59,13,0x72,0x73),(0x3c0de36,19,18,17),(0x3c0de82,2,0x45,0x44),
            (0x3c479d8,1,0x74,0x75),(0x3bf4bd4,21,0x96,0x92),(0x3bf4bd9,20,0x72,0x73),
            (0x3bf4be4,0,8,0)]
        for a,b,i,old,new in [
            (0x23f1702,0x5906a32,9,0x85,0x84),(0x23f1754,0x5906a82,16,0x84,0x85),
            (0x23f2f2c,0x5907e89,4,0x85,0x84),(0x23f3018,0x5907f75,13,0x84,0x85)]:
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
    print(TARGET,len(expected["spot"]),"spot price and hold cases per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
