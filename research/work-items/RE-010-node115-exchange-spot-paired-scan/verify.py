"""RE-010. Paired outcome scan before construction of the book operation on #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-pretrade"/"verify.py"
spec=importlib.util.spec_from_file_location("bu",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"spot-paired-scan"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT,MAIN,VARIANTS=av.STATE,av.MAX,av.LIMIT,av.MAIN,av.VARIANTS
MAP,META,VECTOR,BOOKS,USER=av.MAP,av.META,av.VECTOR,av.BOOKS,av.USER
CTRL,ACCOUNT,COINS,LEVELS,SLAB=[STATE+n for n in (0x7380,0x9500,0x9700,0x10000,0x11000)]
SLOTS={**av.SLOTS,0x64e4ef0:0x434f580,0x64e4ef8:0x3c479c0,0x64df508:0x64df508,
       0x64df4a0:0x635de30,0x64e4ea0:0x5962620,0x64e5ad0:0x5962380}
REAL={0x45927a0,0x47172c0,0x3ed2180,0x4716cc0,0x45584b0,0x434f580,0x3c479c0,0x22e6180,0x23ff510,
      0x50ea570,0x50eab10,0x50eb8f0,0x57cba00,0x57cbc20,0x518f040}
UNIT=100_000_000


@dataclass(frozen=True)
class Fixture(av.Fixture):
    mode:int=7
    ask:int=0
    price:int=50_000_000
    lots:int=9
    total:int=1_000_000_000
    hold:int=0
    decimals:int=8
    layout:int=0
    missing:int=0
    own:int=0
    first:tuple=(40_000_000,1,2)
    second:tuple=(55_000_000,3,4)

    def line(self):
        return " ".join(map(str,[self.ask,self.price,self.lots,self.tif,self.asset,self.total,self.hold,
            self.decimals,self.missing,self.own,len(self.first)//3,len(self.second)//3,*self.first,*self.second]))


class End(Exception):
    pass


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real|=REAL
        self.memory.statics.update(SLOTS)
        self.slots.update({0x64df508:self.copy,0x635de30:lambda c:None,0x4524e40:self.report,
                           0x5962620:lambda c:self.grow(c,16),0x5962380:lambda c:self.grow(c,8)})
        self.entry=MAIN
        self.hashes={k:x.Machine.run(self,0x47172c0,{x.RDI:17,x.RSI:29,x.RDX:k}) for k in (1,3)}

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        c.memory.put_bytes(dst,c.memory.bytes_at(src,n))
        c.regs[x.RAX]=dst

    def grow(self,c,size):
        vec=c.regs[x.RDI]
        require(c.memory.read(vec,8)==0,"initial vector growth")
        put(c.memory,vec,16,self.ptr)
        self.ptr+=16*size
        require(self.ptr<=STATE+0x18000,"arena")

    def report(self,c):
        require(c.regs[x.RDI]==0,"arithmetic report")
        self.reports+=1

    def setup(self,f):
        m=self.memory
        self.ptr=STATE+0x14000
        self.reports=0
        self.removed=[]
        self.choices=[]
        base=(1,3)[f.asset]
        if f.missing!=3:
            put(m,STATE+0xd8,2,MAP,2,CTRL,15,12,2,17,29)
            tags=bytearray([255]*16)
            for i,k in enumerate((1,3)):
                h=self.hashes[k]
                slot=h&15
                while tags[slot]!=255:
                    slot=(slot+1)&15
                tags[slot]=h>>57
                put(m,CTRL-8-slot*8,i)
                put(m,MAP+i*24,h,k,41+int(f.missing==4 and k!=base))
            m.put_bytes(CTRL,tags*2)
        for i,k in enumerate((1,3)):
            at=META+0x158*k
            m.put_bytes(at+0x48,bytes([0,f.decimals]))
            put(m,at+0x50,1,VECTOR+8*i,int(not(f.missing==5 and k==base)))
        put(m,VECTOR,0,1)
        put(m,STATE+0x3f0,1,ACCOUNT,int(f.missing!=1))
        m.put_bytes(ACCOUNT+0x58,self.user)
        token=(0,base)[f.ask^(f.missing==2)]
        if f.layout&1:
            put(m,ACCOUNT,LIMIT,COINS,0,1)
            m.write(COINS+0x16a,2,1)
            put(m,COINS+8,token)
            put(m,COINS+0x60,f.total,f.hold,0)
        else:
            put(m,ACCOUNT,2,COINS,1,1)
            put(m,COINS+32,token,f.total,f.hold,0)
        for j,rows in enumerate((f.first,f.second)):
            k=f.asset^f.ask^j
            book=BOOKS+k*0x120
            slab=SLAB+j*0x1000
            levels=LEVELS+j*0x800
            n=len(rows)//3
            head=n if f.layout&2 else 0
            put(m,book+0x80,2*n,slab,2*n)
            put(m,book+(0xa8 if j else 0xc8),n+1,levels,head,n)
            for i in range(n):
                px=rows[3*i]
                level=levels+((i+head)%(n+1))*0x88
                put(m,level,(-px&MAX) if j else px,1,2*i)
                for z in range(2):
                    index=2*i+z
                    key=j*8+index
                    at=slab+index*0x110
                    put(m,at+0x10,1-z,index+1)
                    put(m,at+0xe0,rows[3*i+1+z],rows[3*i+1+z],100-key)
                    m.put_bytes(at+0xf8,self.user if (f.own>>key)&1 else self.user[:19]+b"\xfe")

    def step(self,row):
        pc,r,m=row.va,self.regs,self.memory
        timed=self.entry!=MAIN
        shift=self.entry-0x5af3990
        s=r[x.RSP]
        if pc==self.entry:
            self.setup(self.f)
        if pc in (0x22e6180,0x57cba00):
            self.choices.append(r[x.RDX])
        if pc==(0x5af483d+shift if timed else 0x22e951f):
            tag=r[x.R15]
            a,b,c=(0x40,0x10,0x60) if timed else (0x60,0x40,0x80)
            ptr=m.read(s+0x68,8) if timed else r[x.RBP]
            n=m.read(s+c,8)
            require(n<=16 and tag in (0,1,2),"operation")
            self.removed=[m.read(ptr+i*8,8) for i in range(2*n)]
            self.result=[tag,m.read(s+a,8) if tag==0 else 0,m.read(s+b,8) if tag==0 else 0]
            raise End
        if pc==(0x5af4cdd+shift if timed else 0x22e9a34):
            self.result=[3,m.read(s+0x10,1) if timed else r[x.R15]&255,0]
            raise End
        return x.Machine.step(self,row)

    def probe(self,f,entry=MAIN):
        try:
            super().probe(f,entry)
        except End:
            return " ".join(map(str,[*self.result,self.reports,*self.removed]))
        raise ValueError("no stop")


def cases():
    yield Fixture()
    yield Fixture(ask=1,price=30_000_000)
    yield Fixture(own=0x201,layout=3)
    yield Fixture(total=0,own=0x103)
    yield Fixture(tif=0)
    yield Fixture(missing=3)
    yield Fixture(first=(),second=())
    yield Fixture(asset=1,own=0x301)
    yield Fixture(ask=1,price=20_000_000,own=0x201,decimals=2)
    equal=(50_000_000,2,3)
    deep=(40_000_000,1,2,41_000_000,3,4,42_000_000,5,6)
    inverse=(60_000_000,7,8,59_000_000,1,2,56_000_000,2,3)
    yield Fixture(first=equal,second=equal,lots=3,own=0x101)
    yield Fixture(first=equal,second=equal,ask=1,lots=3,own=0x101)
    yield Fixture(second=(),first=deep,own=0x1f,total=0)
    yield Fixture(first=(),second=inverse,own=0x1500,lots=63,layout=3)
    yield Fixture(first=(),second=inverse,own=0x100,total=45_000_000,layout=3)
    yield Fixture(first=(),second=inverse,total=79_999_999)
    yield Fixture(first=(),second=inverse,ask=1,own=0x1f00,total=1)
    yield Fixture(first=deep,second=inverse,own=0x3221,total=1,hold=2)
    yield Fixture(first=(),second=(50_000_000,MAX,1))
    yield Fixture(first=(),second=(50_000_000,MAX,1),own=0x300)
    yield Fixture(first=(),second=(50_000_000,5,1),own=0x100,total=MAX)
    yield Fixture(first=deep,second=inverse,own=0x2121,total=MAX,lots=100)
    yield Fixture(first=deep,second=inverse,own=0x2121,ask=1,total=MAX,lots=100,price=10_000_000)
    yield Fixture(first=deep,second=(),ask=1,total=101,price=5_000_000,decimals=1)
    yield Fixture(first=(),second=(UNIT,1,2))
    yield Fixture(first=(),second=(UNIT+1,1,2))
    yield Fixture(first=(),second=inverse,missing=4)
    yield Fixture(first=(),second=inverse,missing=5)
    yield Fixture(first=deep,second=inverse,own=0x3f3f,layout=3)
    yield Fixture(first=(),second=inverse,own=0x300,total=2)
    yield Fixture(first=(),second=inverse,own=0x100,total=1_000_000_000,lots=18)
    yield Fixture(first=deep,second=inverse,tif=0,own=0x1111,total=MAX)
    yield Fixture(ask=1,first=deep,second=(),own=1,price=30_000_000,decimals=8,total=100_000_000)
    yield Fixture(ask=1,first=deep,second=(),own=1,price=30_000_000,decimals=8,total=99_999_999)
    yield Fixture(first=(),second=(50_000_000,MAX,1),own=0x100)
    yield Fixture(first=deep,second=inverse,price=40_000_000,own=0x1111,asset=1)
    yield Fixture(first=deep,second=inverse,price=39_999_999,own=0x1111,asset=1)
    yield Fixture(first=deep,second=inverse,price=20_000_000,ask=1,own=0x3f3f,layout=3)
    yield Fixture(first=(),second=inverse,total=80_000_000,hold=40_000_000)
    rng=random.Random(0x22e8390)
    pick=rng.choice
    for _ in range(960):
        def levels(bids):
            px=sorted(rng.sample(range(1,10),rng.randrange(5)),reverse=bids)
            return tuple(v for price in px for v in (price*10_000_000,rng.randrange(1,8),rng.randrange(1,8)))
        yield Fixture(ask=rng.getrandbits(1),price=pick([rng.randrange(1,UNIT),rng.randrange(1,10)*10_000_000,UNIT-1000]),
            asset=rng.getrandbits(1),tif=rng.randrange(4),lots=rng.randrange(1,53),layout=rng.randrange(4),
            own=pick([0,65535,rng.getrandbits(16),rng.getrandbits(16)]),first=levels(False),second=levels(True),
            decimals=pick([0,2,6,8,8]),total=pick([0,1,MAX,100_000_000,rng.randrange(1,2_000_000_000)]),
            hold=pick([0,0,0,7,50_000_000]),missing=pick([0]*24+list(range(1,6))))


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
    result=av.bindings(image)
    rel=image.relative()
    require(all(rel.get(k,k)==v for k,v in SLOTS.items()),"paired slots")
    result["slots"]={hex(k):hex(v) for k,v in SLOTS.items()}
    sites=[(MAIN,k,v) for k,v in [(0x22e8972,0x4716cc0),(0x22e8a2f,0x45584b0),(0x22e8aa4,0x64e4ef0),
        (0x22e8be1,0x23ff510),(0x22e8ca8,0x64e4ee8),(0x22e8d95,0x23ff510),(0x22e8e2a,0x64e4ee8),
        (0x22e8ee8,0x22e6180),(0x22e8f5f,0x64e4ef8),(0x22e8fd5,0x64e4ef8),(0x22e9060,0x64e4ef0),
        (0x22e935f,0x23ff510),(0x22e9409,0x22e6180)]]
    sites.extend([(0x23ff510,0x23ff60a,0x64e5ad0),(0x22e6180,0x22e6314,0x64e4ea0),
        (0x50eb8f0,0x50eb99f,0x518f040),(0x50eb8f0,0x50ebb27,0x518f040),(0x57cbc20,0x57cbd78,0x57cba00),
        (0x50eb8f0,0x50eba2e,0x64e4ee8),(0x50eb8f0,0x50ebbbd,0x64e4ee8)])
    for entry in (0x5af3990,0x5af2180):
        for k,v in [(0x5af3be1,0x50eab10 if entry==0x5af3990 else 0x50ea570),(0x5af3c44,0x4716cc0),
                    (0x5af4268,0x45584b0),(0x5af42e7,0x64e4ef0),(0x5af43c2,0x50eb8f0),
                    (0x5af4485,0x57cba00),(0x5af4512,0x64e4ef8),(0x5af458c,0x64e4ef8),
                    (0x5af460b,0x64e4ef0),(0x5af476a,0x57cbc20)]:
            sites.append((entry,entry+k-0x5af3990,v))
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"paired edge {pc:#x}")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    for entry in VARIANTS:
        edits=[(0x3c06ad1,24,8,7),(0x3c06af9,23,9,8),(0x3c06a47,5,3,2),(0x3c06ad5,25,4,6)]
        edits.append((0x23ff5d2 if entry==MAIN else 0x518f102,2,0x74,0x75))
        for pc,alt,i,old,new in [
            (0x22e8a8e,0x5af42cc,37,0x29,1),(0x22e8ab4,0x5af42f2,32,0x42,0x43),
            (0x22e8e66,0x5af4402,9,0x95,0x94),(0x22e8e69,0x5af4405,0,0x93,0x92),
            (0x22e8eb3,0x5af443d,0,0x85 if entry==MAIN else 0x84,0x84 if entry==MAIN else 0x85),
            (0x22e8fdd,0x5af4593,17,10,11),(0x22e9006,0x5af45c4,0,0x29,1),
            (0x22e9014,0x5af45d2,0,0x75,0x74),(0x22e90c4,0x5af464c,0,0x72,0x73),
            (0x22e90d4,0x5af465c,4,0x85,0x84),(0x22e9175,0x5af4708,3,0x85,0x84)]:
            edits.append((pc if entry==MAIN else entry+alt-0x5af3990,i,old,new))
        edits.extend([(0x22e93df,3,0x84,0x85),(0x22e9284,11,0x85,0x84),(0x22e8f3e,13,0x74,0x75)] if entry==MAIN
                     else [(0x57cbd5d,3,0x74,0x75),(0x57cbc64,11,0x85,0x84),(entry+0x5af44d7-0x5af3990,13,0x84,0x85)])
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
    print(TARGET,len(expected["spot"]),"paired scan cases per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
