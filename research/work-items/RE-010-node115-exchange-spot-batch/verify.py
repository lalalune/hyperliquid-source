"""RE-010. Ordinary spot batch submission on node #115."""
import argparse
from collections import Counter
from dataclasses import dataclass
import importlib.util
import json
import random
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-book-replies"/"verify.py"
spec=importlib.util.spec_from_file_location("book_replies",SOURCE)
ci=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ci
spec.loader.exec_module(ci)
p,x,ROOT,WORK,OUT=ci.p,ci.x,ci.ROOT,ci.WORK,ci.WORK/"spot-batch"
require,digest,blob,put=ci.require,ci.digest,ci.blob,ci.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ci.TARGET,"node #115")
by,bv=ci.by,ci.bv
STATE,BOOK,RESULT,LIMIT,MAX=ci.STATE,ci.BOOK,ci.RESULT,ci.LIMIT,ci.MAX
MAIN=0x231bad0
ROWS,USER,ARG=p.ROWS,p.USER,p.ARG
BUILDER,BID,TOTAL,KEYS,OUTBUF=[STATE+i for i in (0x5900,0x5960,0x5980,0x59a0,0x10000)]


def load(name):
    source=HERE.parent/f"RE-010-node115-exchange-{name}"/"verify.py"
    spec=importlib.util.spec_from_file_location(name,source)
    mod=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=mod
    spec.loader.exec_module(mod)
    return mod


af,ai,al,am=map(load,("spot-orders","placement-results","placement-gate","placement-accounts"))


@dataclass(frozen=True)
class Fixture(ci.Fixture):
    bid:int=49000
    ask:int=51000
    count:int=999
    attempts:int=3
    successes:int=2
    depth:int=0
    # key, lots, TIF, crossing ALO, client option
    rows:tuple=((0,19999,2,0,0),(1,20000,2,0,0),(0,20000,2,0,1),(0,20000,2,0,0))

    def line(self):
        return " ".join(map(str,[self.tag,self.side,self.total,self.held,self.count,self.counter,self.attempts,
            self.successes,self.depth,self.halted,len(self.rows),*(v for row in self.rows for v in row)]))


class Replay(ci.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|{0x2703da0,0x2d3aeb0,0x2c6b3b0,0x22e7ad0,0x2bb2ec0,ci.MAIN}|al.REAL|am.REAL
        self.memory.statics.update({**ai.SLOTS,**al.SLOTS,**am.SLOTS})
        self.slots.update({0x1562120:lambda c:c.regs.__setitem__(x.RAX,0),0x6355830:self.allocate_batch})
        self.calls.update({0x5c842e0:self.clock,0x44e0810:lambda c:None,0x27774f0:lambda c:None,
                          0x42320d0:lambda c:None,0x2aae850:lambda c:None,0x2c94f00:lambda c:None})
        self.step_limit=500000
        self.prep=af.Replay(image,patches)
        self.prep.mem.statics[0x64df588]=0x635a7a0
        self.prep.cpu.slots[0x635a7a0]=self.grow

    def grow(self,c):
        addr,size=c.regs[x.RDI],c.regs[x.RSI]
        require(addr==af.p.STORAGE and size==8*72,f"growth {addr:#x} {size}")
        c.regs[x.RAX]=addr

    def clock(self,c):
        require(c.regs[x.RDI]==1,"monotonic")
        c.regs[x.RAX],c.regs[x.RDX],c.keep_rdx=131,733,True

    def allocate_batch(self,c):
        if not self.allocated:
            require(c.regs[x.RDI]==112*len(self.f.rows),"result")
            self.allocated=True
            c.regs[x.RAX]=OUTBUF
        else:
            by.Replay.malloc(self,c)

    def consume(self,c):
        super().consume(c)
        m=c.memory
        self.events.extend((self.index,self.status,self.oid_status,m.read(STATE+0x58,8),
                            m.read(STATE+0xb60,8),m.read(STATE+0xb68,8),m.read(self.balance+8,8)))

    def step(self,row):
        m=self.memory
        if row.va==0x2c6b3b0:
            self.index=m.read(m.read(self.regs[x.RDX]+0x98,8),8)
            self.indices.append(self.index)
        if row.va==0x22e7ad0:
            self.extra.append(m.read(self.regs[x.RCX],8))
        if row.va==0x2bb2ec0:
            self.plans+=1
        if row.va==by.MAIN:
            self.linked=None
            self.trace2=""
            self.price=0
            self.f_lots=m.read(self.regs[x.RDX]+8,8)
        if row.va==0x3c0de20:
            at=self.regs[x.RCX]
            require(m.read(at,8)==m.read(at+8,8)==self.f_lots,"lots")
            return x.Machine.step(self,row)
        return super().step(row)

    def run(self,entry,args,stack):
        m,f=self.memory,self.f
        n=len(f.rows)
        put(m,STATE+0x58,f.depth)
        put(m,STATE+0xb60,f.attempts,f.successes)
        put(m,STATE+0x3fc8,4,KEYS,0,1)
        put(m,KEYS,0)
        put(m,STATE+0x3ad8,2,BOOK,2)
        put(m,bv.PAIRS+32,1,0)
        put(m,ARG,ROWS,ROWS,n,ROWS+72*n,0,STATE,USER,BUILDER,BID,TOTAL)
        put(m,BUILDER,LIMIT)
        put(m,BID,0)
        m.put_bytes(ROWS,self.prepared)
        by.Replay.run(self,MAIN,{x.RDI:RESULT,x.RSI:ARG},())

    def probe(self,f):
        self.f=f
        self.stops=by.bw.STOPS[by.MAIN]
        self.indices=[]
        self.events=[]
        self.extra=[]
        self.plans=self.consumed=0
        self.allocated=False
        self.statuses=[]
        rows=tuple(af.order(price=((f.bid if f.side else f.ask) if cross else f.price),lots=lots,tif=tif,
                    buy=1-f.side,asset=10000+key,client=bytes(range(16)) if client else None)
                   for key,lots,tif,cross,client in f.rows)
        self.prep.setup_spot(0x2d40ae0,af.Fixture(rows=rows,user=bytes([f.tag])*20,halt=f.halted,levels=(f.bid,f.ask,0)))
        c,s=self.prep.cpu,self.prep.mem
        c.run(0x2d40ae0,{x.RDI:RESULT,x.RSI:ARG,x.RDX:USER,x.RCX:STATE})
        status=s.read(RESULT,2)
        if status!=0x1a2:
            return f"batch {status}"
        require(s.read(RESULT+24,8)==len(f.rows),"prepared count")
        self.prepared=s.bytes_at(s.read(RESULT+16,8),len(f.rows)*72)
        bv.Replay.probe(self,f,by.MAIN)
        m=self.memory
        n=m.read(RESULT+16,8)
        require(n==len(f.rows),"length")
        data=[*self.indices,len(self.extra),*self.extra,self.plans,self.consumed,*self.events,
            m.read(STATE+0x38,8),m.read(STATE+0x58,8),m.read(STATE+0xb60,8),m.read(STATE+0xb68,8),
            m.read(by.bw.MODE+0x28,8),m.read(self.balance+8,8),m.read(TOTAL,8)]
        self.statuses=[]
        for j in range(n):
            a=m.read(RESULT+8,8)+j*112
            tag=m.read(a,2)
            self.statuses.append(tag)
            data.append(tag)
            if tag==0x1a2:
                data.extend((m.read(a+8,1),m.read(a+32,8),m.bytes_at(a+10,16).hex() if m.read(a+9,1) else "-"))
            elif tag==0x66:
                data.append(m.read(a+8,8))
            else:
                code=m.read(a+8,8)
                data.extend([m.read(a+4,4),code])
                if code==LIMIT+6:
                    data.extend([m.read(a+16,8),m.read(a+24,8)])
                if code==4:
                    length=m.read(a+24,8)
                    require(length<=16,"quote")
                    data.extend([m.bytes_at(m.read(a+16,8),length).hex(),m.read(a+32,8)])
        return " ".join(map(str,data))


def cases():
    yield Fixture()
    yield Fixture(side=1)
    yield Fixture(rows=((0,20000,0,1,0),(0,20000,1,0,0),(0,20000,2,0,1)))
    yield Fixture(counter=MAX,depth=MAX,attempts=MAX,successes=MAX)
    yield Fixture(total=1)
    yield Fixture(held=10,total=1000000009)
    yield Fixture(held=10,total=1000000010)
    yield Fixture(halted=1)
    yield Fixture(rows=((0,20000,2,0,0),(1,20000,0,0,1),(0,20000,3,0,1)))
    yield Fixture(side=1,total=19999999999,rows=((0,20000,0,0,1),))
    rng=random.Random(0x27040d3)
    pick=rng.choice
    for i in range(450):
        side=i%2
        count=pick((999,999,999,1000,MAX))
        spec=[]
        resting=False
        for j in range(rng.randrange(1,7)):
            key=int(j>0 and rng.randrange(4)==0)
            tif=pick((0,0,2,2,2,1,3))
            cross=int(tif==0 and not resting and not rng.randrange(2))
            lots=pick((1,19999,20000,20000,20001,50000))
            resting|=not key and not cross and tif in (0,2)
            spec.append((key,lots,tif,cross,int(not j or j==2)))
        unit=1000000 if side else 50000
        free=pick((0,1,unit*20000-1,unit*20000,unit*20000+1,10**12))
        held=pick((0,100,100000))
        yield Fixture(side=side,count=count,tag=pick((7,9,18,53)),held=held,total=free+held,halted=int(i%13==0),
                      counter=pick((0,777,rng.getrandbits(64),MAX,MAX-1)),attempts=pick((0,9,MAX-1,MAX)),
                      successes=pick((0,1,MAX-1,MAX)),depth=pick((0,1,42,MAX)),rows=tuple(spec))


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
        counts.update(str(tag) for tag in cpu.statuses)
        counts["rows"]+=len(f.rows)
        counts["prepared"]+=len(cpu.statuses)
        if row.startswith("batch "):
            counts[row]+=1
        counts["events"]+=cpu.consumed
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    visited=(cpu.real & cpu.cache.keys())|(cpu.prep.cpu.real & cpu.prep.cpu.cache.keys())|{0x2d40ae0}
    for addr in sorted({MAIN}|visited):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),dict(counts),flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps+cpu.prep.cpu.steps,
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
    target=image.relative()[0x64df588]
    require(target==0x635a7a0,"growth slot")
    return dict(realloc=hex(target),preparation=af.bindings(image),placement=ci.bindings(image),accounts=am.bindings(image),gate=al.bindings(image),
                collector=ai.bindings(image))


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x22e7fba,7,0x75,0x74),(0x2704047,0,0,1),
        (0x27042dd,0,0xa2,0xa1),(0x27043dc,0,0xc2,0xca),
        (0x2c6b4a6,3,0x45,0x44),(0x2c6b69d,3,0x45,0x44),
        (0x2c6b682,1,0xa2,0xa1),(0x2c6b822,0,0x66,0x67),
        (0x22e7b17,2,0x78,0x79),(0x2c3b6e0,1,0xc0,0xc8),
        (0x2c3b6ea,3,0x45,0x44),(0x2d3b140,2,1,2),
        (0x22e9c91,1,0x84,0x85),(0x22e9fc5,4,0xc8,0xc9),
        (0x22e9fcb,2,0x58,0x50),(0x23e9019,0,0xc0,0xc8),
        (0x23e9999,6,0,1),(0x23f4db5,0,0x51,0x50),
        (0x23f13b8,4,0x45,0x44),(0x23f0fe1,2,6,7),
        (0x3c0de36,5,18,17)]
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
    print(TARGET,len(expected["spot"]),"spot batches,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
