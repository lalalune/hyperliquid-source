"""RE-010. Ordinary spot order status and reply on the #115 layouts."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-rest-risk"/"verify.py"
spec=importlib.util.spec_from_file_location("hold",SOURCE)
bw=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=bw
spec.loader.exec_module(bw)
p,x,ROOT,WORK,OUT=bw.p,bw.x,bw.ROOT,bw.WORK,bw.WORK/"spot-placement-events"
require,digest,blob,put=bw.require,bw.digest,bw.blob,bw.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==bw.TARGET,"node #115")
bv=bw.bv
MAIN,STATE,MAX,LIMIT=bv.MAIN,bv.STATE,bv.MAX,bv.LIMIT
BOOK,USER,EVENTS,RESULT=bv.BOOK,bv.USER,bv.EVENTS,bv.RESULT
@dataclass(frozen=True)
class Fixture(bw.Fixture):
    asset:int=0

def load(key):
    source=HERE.parent/f"RE-010-node115-exchange-spot-{key}"/"verify.py"
    spec=importlib.util.spec_from_file_location(key,source)
    mod=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=mod
    spec.loader.exec_module(mod)
    return mod

bx,bq=load("append"),load("description")
SLAB,RECORD,LEVEL,RING,PRIORITY,USER_ROW=[STATE+i for i in (0xa200,0xa400,0xb100,0xb200,0xb400,0xb600)]
SLOTS={**bx.bd.SLOTS,**bq.SLOTS,0x64e1890:0x63efe40}
REAL={0x2516380,0x27039f0,0x231d060,0x230af10,0x23de360,0x282a400,*bx.REAL,0x23da5f0,0x23dbe90,0x3c087b0,0x4497070,0x236a2e0,0x2427470,
      0x22f09c0,0x294ba70,0x2322cb0,0x24f2b90}


class Replay(bw.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|REAL
        self.memory.statics.update(SLOTS)
        self.calls={0x2db1040:self.level,0x2db8ce0:self.user_key,0x2423360:lambda c:c.regs.__setitem__(x.RAX,USER_ROW),
            0x243d260:self.listed,0x26f6bd0:lambda c:c.regs.__setitem__(x.RAX,bw.MODE+8),0x2b6e540:lambda c:None,
            0x26fe6d0:lambda c:None,0x2a8d340:self.link}
        self.slots.update({0x64df508:self.copy,0x64df568:self.copy,0x434ddd0:self.cloid,
                           0x6355830:self.malloc,0x141e3a0:self.format,0x635de30:lambda c:None})
    copy=bx.bd.Replay.copy
    malloc=bq.Replay.malloc
    format=bq.Replay.format
    description=bq.Replay.description

    def allocate(self,n):
        a=self.heap
        self.heap+=(n+15)&-16
        require(0<n<4096 and self.heap<STATE+0xf000,"alloc")
        return a

    def level(self,c):
        require(c.regs[x.RSI]==BOOK+0xa8+self.f.side*32,"map")
        put(c.memory,c.regs[x.RDI],1,LEVEL,0,0)

    def user_key(self,c):
        require(c.regs[x.RSI]==BOOK+0xe8 and c.memory.bytes_at(c.regs[x.RDX],20)==self.user,"user")

    def listed(self,c):
        require(c.regs[x.RDI]==USER_ROW+0x40 and c.regs[x.RSI]==0,"slot")

    def link(self,c):
        require(c.regs[x.RDI]==BOOK and c.regs[x.RDX]==0,"link")
        self.linked=c.regs[x.RSI]

    def cloid(self,c):
        require(c.regs[x.RDI]==BOOK+0x38 and c.memory.bytes_at(c.regs[x.RSI],20)==self.user,"cloid")
        require(c.regs[x.RDX]==self.linked and c.memory.bytes_at(c.regs[x.RCX],16)==bytes(range(16)),"client")

    def step(self,row):
        if row.va==self.insert: put(self.memory,bv.HALT+8,self.f.halted)
        if row.va==0x3c0fe80:
            require(self.regs[x.RDX]==self.f.asset,"asset")
            return x.Machine.step(self,row)
        if row.va==self.stops[1]:
            return x.Machine.step(self,row)
        if row.va==self.after:
            self.inner=self.memory.read(STATE+0x38,8)
            return x.Machine.step(self,row)
        return super().step(row)

    def run(self,entry,args,stack):
        m=self.memory
        put(m,BOOK+0x110,self.f.asset)
        put(m,bv.ROWS+0x28,self.f.asset)
        put(m,STATE+0x90,8,bv.PAIRS,8)
        put(m,bv.PAIRS+32*self.f.asset,1,0)
        put(m,BOOK+0x80,1,SLAB,0,0,0)
        put(m,LEVEL+0x30,3,RING,0,0,3,PRIORITY,0,0)
        put(m,STATE+0xa58,x.to_bits(120.))
        put(m,EVENTS,4,RECORD,0)
        self.heap=STATE+0xc000
        self.linked=None
        self.inner=None
        super().run(entry,args,stack)
        self.reply=[1]
        raise bv.Boundary

    def probe(self,f):
        self.f=f
        self.oid=None
        self.stops=bw.STOPS[MAIN]
        self.trace2=""
        self.price=0
        bv.Replay.probe(self,f,MAIN)
        m=self.memory
        n=m.read(EVENTS+16,8)
        base=RECORD+712*int(self.linked is not None)
        tag=m.read(RESULT+8,8) if m.read(RESULT,8)==LIMIT else 0
        require(n in (2,4) and n==2+2*int(not tag),"events")
        order=[]
        if not tag:
            require(m.read(RESULT+16,8)==0 and self.linked==m.read(RESULT+56,8),"rest")
            order=[self.linked,m.read(RESULT+81,1),m.bytes_at(RESULT+65,16).hex() if m.read(RESULT+64,1) else "-",
                m.read(base+1464,8)]
        return " ".join(map(str,[tag,self.inner,m.read(STATE+0x38,8),m.read(bw.MODE+0x28,8),n,
            *(m.read(RECORD+712*i,8) for i in range(n)),*order,m.read(base+0x108,1),m.read(base+720,8),
            m.read(base+0x129,1),m.bytes_at(base+0xe8,12).hex(),m.bytes_at(base+0xf4,20).hex(),*self.description(base+8)]))


def cases():
    yield Fixture(halted=1)
    yield Fixture()
    yield Fixture(ask=50000,tif=0)
    yield Fixture(lots=1)
    yield Fixture(tif=4)
    yield Fixture(count=1000)
    yield Fixture(priority=100,tif=0,alo=1)
    yield Fixture(client=0,side=1)
    yield Fixture(client=0,tif=3)
    yield Fixture(client=0,tif=0,priority=11,alo=1)
    yield Fixture(client=0,tif=1)
    yield Fixture(reduce=1)
    yield Fixture(side=1,missing=2)
    yield Fixture(priority=11,tif=0,alo=1,reduce=1)
    yield Fixture(price=100001)
    yield Fixture(total=1)
    yield Fixture(tracked=1,side=1)
    yield Fixture(count=1000,counter=MAX)
    yield Fixture(asset=7)
    yield Fixture(asset=3,price=100001)
    yield Fixture(index=1)
    yield Fixture(priority=1)
    yield Fixture(tif=3,side=1,bid=50000,tracked=1)
    yield Fixture(tif=1,ask=1500000,tracked=1,price=1600000)
    yield Fixture(tif=0,asset=2,bid=20000,side=1,price=19000,client=0)
    yield Fixture(count=MAX,tag=0xff,counter=MAX)
    rng=random.Random(0x23e9010)
    pick=rng.choice
    for i in range(1450):
        side=i%2
        tif=pick((0,0,1,2,2,2,3,4))
        price=pick((1000,50000,100001,1000000,1200100,10**15+1,rng.randrange(1,10000)*1000))
        cross=tif==0 and i%4<2
        yield Fixture(asset=rng.randrange(8),price=price,side=side,tif=tif,sz=rng.randrange(9),
            lots=pick((1,20000,10**9//price+1,10**6)),client=(i//4)%2,reduce=int(i%13==0),
            ask=price if cross and not side else 0,bid=price if cross and side else 0,
            tag=pick((7,7,7,0xee,0xff)),index=int(i%23==0),total=pick((0,10**9,MAX)),tracked=i%3,
            count=pick((0,1,999,1000,1001,MAX)),spot=pick((0,10**9)),held=0,halted=int(i%29==0),
            priority=pick((0,0,0,0,1,42)),alo=i//7%2,counter=pick((0,MAX,MAX-1,rng.getrandbits(64))),
            now=rng.randrange(86400),nanos=rng.randrange(10**9))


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
            row=cpu.probe(f)
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
        replies.append(row)
        counts[row.split()[0]]+=1
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    visited=cpu.real & cpu.cache.keys()
    for addr in sorted({MAIN}|visited):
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
    sites=[(0x22e8390,0x22e9c23,MAIN),(MAIN,0x23e8e90,0x23f0a80),
           (MAIN,0x23e92a6,0x23da5f0),(MAIN,0x23e9520,0x22f09c0),(MAIN,0x23e98c8,0x23da5f0),
           (MAIN,0x23e9a93,0x24f2b90),(0x23da5f0,0x23daa83,0x23dbe90),
           (0x23da5f0,0x23dadd5,0x231d060),(0x231d060,0x231d13c,0x27039f0),
           (0x24f2b90,0x24f2eaf,0x2516380)]
    for pc in (0x23e93d2,0x23e9428,0x23e99d8,0x23e9a2e,0x23e9b7a):
        sites.append((MAIN,pc,0x64df508))
    edges=[]
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    slots={**bv.SLOTS,**bw.SLOTS,**SLOTS}
    require(all(rel.get(k,k)==v for k,v in slots.items()),"slots")
    return dict(edges=edges,status_table=list(blob(image,0x5ee480,27)),slots={hex(k):hex(v) for k,v in slots.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x23e9019,5,0xc0,0xc8),(0x23e9023,17,0x45,0x44),
        (0x23e92c7,3,2,0),(0x23e92cd,5,0x48,0x49),
        (0x23e9394,2,3,4),(0x23e93ed,3,2,3),(0x23e93fe,15,3,4),
        (0x23e9999,1,0,1),(0x23e99a2,7,3,4),(0x23e99f3,6,2,3),
        (0x23e9a04,9,3,4),(0x23e9b4c,1,10,9),(0x23e9b40,18,0xe8,0xe0),
        (0x23f4db5,1,0x51,0x50),(0x23f13b8,5,0x45,0x44),
        (0x23f0fe1,2,6,7),(0x23f1015,21,25,24),(0x23f1173,13,26,27),
        (0x23f12b5,20,20,19),(0x3c0de36,15,18,17)]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {pc:#x} {i}")
        records.append(dict(at=hex(pc),index=i,original=old,replacement=new,
                            before=outputs[i],after=changed))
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
    print(TARGET,len(expected["spot"]),"spot placement sequences,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body, encoding="utf-8")
    else:
        require(body==path.read_text(encoding="utf-8"),"replay drift")


if __name__=="__main__":
    main()
