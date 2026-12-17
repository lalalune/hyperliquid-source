"""RE-010. Perpetual level priority expiry on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-append"/"verify.py"
spec=importlib.util.spec_from_file_location("link",SOURCE)
bd=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=bd
spec.loader.exec_module(bd)
p,x,ROOT,WORK,OUT=bd.p,bd.x,bd.ROOT,bd.WORK,bd.WORK/"perp-priority-expiry"
require,digest,blob,put=bd.require,bd.digest,bd.blob,bd.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==bd.TARGET,"node #115")
STATE,MAIN,LEVEL,SLAB=bd.STATE,bd.MAIN,bd.LEVEL,bd.SLAB
RECORD,RING,PRIORITY,CLOCK=bd.RECORD,bd.RING,bd.PRIORITY,bd.CLOCK
PREP,START=bd.PREP,bd.START
REMOVE,ROUND=0x2dcd040,0x63efe40
REAL=bd.REAL|{REMOVE,ROUND}


@dataclass(frozen=True)
class Fixture:
    seconds:float=1.
    times:tuple=(0,500,1000)
    bids:tuple=(0,7,5)
    ids:tuple=()
    side:int=0
    stale:int=0

    def book(self):
        return bd.Fixture(bids=self.bids,ids=self.ids,side=self.side,asset=0)

    def line(self):
        f=self.book()
        row=[x.to_bits(self.seconds),self.side,len(self.bids),self.stale]
        for i,(ms,bid) in enumerate(zip(self.times,self.bids,strict=True)):
            row.extend([ms,bid,f.oid(i)])
        return " ".join(map(str,row))


class Replay(bd.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        for pc,dst,src in [(0x23ff2a9,2,0),(0x23ff2b2,3,1)]:
            require(self.read_code(pc,5)==bytes([0xf2,15,0xc2,0xc0+8*dst+src,5]),"cmpnltsd")
            self.cache[pc]=x.Insn(pc,5,"cmpnltsd",("x",dst),("x",src))
        self.real=REAL
        self.memory.statics[0x64df4a0]=0x64df4a0
        self.slots[0x64df4a0]=lambda c:None
        self.events=Counter()

    def step(self,row):
        m=self.memory
        if row.va==START:
            nxt=super().step(row)
            ms=self.task.times[self.i]
            if self.i==0 and self.task.stale:
                # Already cancelled bid in the wrapped chronological deque.
                put(m,LEVEL+0x40,11,1)
                put(m,RING+11*32,9000,1,0xf6401a,0)
                if self.task.stale==2:
                    put(m,LEVEL+0x20,1,9999)
            put(m,CLOCK,0xf6401a+(ms//1000<<32),(ms%1000)*10**6+999999)
            put(m,STATE+0xa58,x.to_bits(self.task.seconds))
            put(m,self.regs[x.RSP]+0x848,ms)
            return nxt
        if row.va==0x2daee20 and m.read(LEVEL+0x50,8)==0:
            # Capacity is outside the comparison. Reuse the same flat storage.
            require(not m.read(LEVEL+0x68,8),"map clear")
            put(m,LEVEL+0x50,12,PRIORITY,0,0)
        if row.va in (PREP,0x23ff22d,0x23ff3af,0x23ff473,REMOVE,0x23fef58,0x23fef10,0x23fed7e):
            self.events[hex(row.va)]+=1
        return super().step(row)

    def probe(self,task):
        self.task=task
        f=task.book()
        super().probe(f)
        m=self.memory
        row=[m.read(LEVEL+0x28,8)+1 if m.read(LEVEL+0x20,8) else 0]
        for i in range(len(task.bids)):
            b=RECORD+696*i
            row.append(m.read(b+16,8) if m.read(b+8,8) else 0)
            a=SLAB+i*0x110
            for off in [0,16]:
                row.append(m.read(a+off+8,8)+1 if m.read(a+off,8) else 0)
        for off,width in [(0x50,24),(0x30,32)]:
            cap,ptr,head,n=(m.read(LEVEL+off+8*j,8) for j in range(4))
            require(n<=12,"level length")
            row.append(n)
            for i in range(n):
                a=ptr+width*((head+i)%cap)
                row.extend([m.read(a,8),m.read(a+8,4)])
                if width==24:
                    row.append(m.read(a+16,8))
                else:
                    require(m.read(a+16,4)==0xf6401a,"ring date")
                    row.append(m.read(a+20,4)*1000+m.read(a+24,4)//10**6)
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(times=(0,500,999))
    yield Fixture(times=(0,1,500,1000),bids=(0,0,0,9))
    yield Fixture(times=(0,0,500,1000),bids=(0,0,0,9))
    yield Fixture(bids=(3,9,7))
    yield Fixture(bids=(9,3,7))
    yield Fixture(bids=(9,9,10))
    yield Fixture(bids=(9,9,10),ids=(10,5,9))
    yield Fixture(times=(0,500,510,1000,1500),bids=(2,9,6,1,8))
    yield Fixture(times=(0,500,1000,1500),bids=(3,9,1,8))
    yield Fixture(times=(0,500,1000,1500),bids=(0,0,8,7))
    for stale in (1,2):
        yield Fixture(times=(500,600,1000),bids=(7,5,9),stale=stale)
        yield Fixture(times=(500,600,999),bids=(7,5,9),stale=stale)
    for seconds in (0.,-1.,0.00049,0.0005,0.0015,1.0005,1e20,float("nan"),float("inf"),-float("inf")):
        yield Fixture(seconds=seconds,times=(0,0,1,2,1001),bids=(0,0,10,1,2))
        yield Fixture(seconds=seconds,times=(0,0,1,2,1001),bids=(1,3,10,1,2))
    rng=random.Random(PREP)
    pick=rng.choice
    for _ in range(780):
        n=rng.randint(2,10)
        t=rng.randint(0,2000)
        times=[]
        for i in range(n):
            t+=pick([0,0,1,2,20,499,500,501,999,1000,rng.randrange(5000)])
            times.append(t)
        yield Fixture(seconds=pick([0.,0.0005,0.001,0.5,1.,1.0005,2.,10.,rng.random()*4]),
                      times=tuple(times),side=rng.randrange(2),
                      bids=tuple(pick([0,0,1,2,3,9,2**32-1]) for i in times),
                      ids=tuple(rng.sample(range(1,10000),n)))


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
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"perp.target").write_bytes(raw)
    print(hex(PREP),len(tasks),cpu.events)
    require(REAL<=cpu.seen,"missing helper")
    return dict(target=TARGET,cases=len(tasks),events=cpu.events,inputs=digest(inputs),
                output=digest(raw)),{"perp":replies}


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
    result=bd.bindings(image)
    rel=image.relative()
    functions={}
    for addr in sorted({MAIN,0x23ce3e0}|REAL):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    result["functions"]=functions
    for parent,pc,dest in [(0x23ce3e0,0x23cf954,PREP),(PREP,0x23feaa1,0x64e1890),
                           (PREP,0x23ff101,0x64e1890),(PREP,0x23fed75,REMOVE),
                           (PREP,0x23ff039,0x24dfc10),(REMOVE,0x2dcd0eb,0x24cacc0),
                           (REMOVE,0x2dcd26c,0x24dfc10)]:
        n=6 if dest in rel else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23fea40,0,1,3),(0x23fea4a,1,0x73,0x72),(0x23ff210,0,1,0x29),
        (0x23ff228,0,0x82,0x86),(0x23ff240,3,1,2),(0x23ff3ad,3,0x72,0x76),
        (0x23ff3ad,2,0x72,0x73),(0x23ff497,0,0,1),
        (0x23fed47,4,0x82,0x86),(0x23fed47,5,0x82,0x86),
        (0x23fed2e,4,0x20,0x28),(0x23fed7f,4,0x85,0x84),
        (0x23feefb,4,0x76,0x77),(0x23feefb,5,0x76,0x77),
        (0x23fef53,6,0x87,0x82),(0x23fef53,7,0x87,0x82),
        (0x2dcd27a,4,1,0),(0x23fed7f,11,0x85,0x84),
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
    print(TARGET,len(expected["perp"]),"timed priority sequences,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
