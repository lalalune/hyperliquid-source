"""RE-010. Maker retry inside the perpetual sweep on node #115."""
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
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-retry"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,1<<63
MAIN=0x23ebea0
START,END=0x23ecf54,0x23ed0b4
SOURCE_ENTRY=0x2c3a010
MATCH,LOOKUP,PREPARE,DEX=0x23f5460,0x2b6e390,0x2a88af0,0x446b2f0
MAKER=STATE+0xf400


@dataclass(frozen=True)
class Fixture(av.Fixture):
    mode:int=3
    initial:int=0
    second_result:int=3
    lookup:int=1
    remaining:int=87


class End(Exception):
    pass


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        c=self.cpu
        c.real=c.real|{LOOKUP,DEX}
        c.memory.statics[0x64e5aa8]=DEX
        c.calls[MATCH]=self.match
        c.calls[0x242ab30]=self.dispose
        run=c.run
        step=c.step

        def enter(entry,args,stack=()):
            if entry!=SOURCE_ENTRY:
                return run(entry,args,stack)
            self.n=0
            self.disposed=0
            self.prepared=0
            f=self.f
            m=c.memory
            m.put_bytes(MAKER,bytes(0x110))
            m.put_bytes(MAKER+0xf8,av.ADDRESS)
            if f.lookup==0:
                put(m,STATE+0x978,0)
            if f.lookup==2:
                m.write(av.MODE+0x48+19,1,254)
            return run(START,{x.RBP:STATE,x.R12:MAKER,x.R14:f.slot*10000+7})

        def advance(row):
            s=c.regs[x.RSP]
            if row.va==START:
                c.regs[x.RSP]=self.s=s=s-0x1100
                for off,v in [(0x1d8,self.f.remaining),(0x28,STATE),(0x868,STATE+0x968),
                              (0x308,STATE+0x7c0),(0x340,self.f.slot)]:
                    put(self.mem,s+off,v)
            if row.va==PREPARE:
                r=c.regs
                f=self.f
                require(c.memory.bytes_at(r[x.RSI],20)==av.ADDRESS and r[x.RDI]==STATE
                        and r[x.RCX]==1 and r[x.R8]==f.slot and c.memory.read(r[x.R9],8)==2,
                        "maker preparation arguments")
                self.prepared+=1
                require(r[x.RDX]==(f.quote if f.slot else 0) and c.memory.read(s+8,1)==int(f.mode==4),"quote and class")
            if row.va==END:
                raise End
            return step(row)

        c.step=advance
        c.run=enter

    def match(self,c):
        dest,asset,slot,state,taker,remaining=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9))
        require((asset,slot,state,taker,remaining)==(self.f.slot*10000+7,MAKER,STATE,self.s+0xb80,self.f.remaining),
                "retry preserves original quantity and order")
        self.n+=1
        require(self.n<=2,"unbounded retry")
        self.trace.append(f"m{self.n}")
        code=self.f.initial if self.n==1 else self.f.second_result
        self.result=bytearray([self.n]*0x2a8)
        self.result[0x2a0]=code
        c.memory.put_bytes(dest,self.result)

    def dispose(self,c):
        self.disposed+=1
        require(c.regs[x.RDI]==self.s+0x8d0,"discard first result")

    def probe(self,f):
        try:
            self.run(SOURCE_ENTRY,f)
        except End:
            pass
        else:
            raise ValueError("missing retry join")
        c=self.cpu
        actual=c.memory.bytes_at(self.s+0x8d0,0x2a8)
        require(actual==self.result and self.n-1==self.prepared==self.disposed,"result replacement")
        return " ".join(map(str,[c.regs[x.RDI]&255,self.n,c.memory.read(STATE+0xab0,8),c.memory.read(av.WIN+56,8),c.memory.read(av.WIN+48,8),*self.trace]))


def cases():
    yield Fixture()
    yield Fixture(mode=4)
    yield Fixture(mode=3,flags=2)
    yield Fixture(mode=4,flags=1)
    yield Fixture(mode=2)
    yield Fixture(mode=3,initial=1)
    yield Fixture(mode=4,initial=2)
    yield Fixture(mode=3,initial=3)
    yield Fixture(mode=4,second_result=0,fail=1,quote=1)
    yield Fixture(mode=3,lookup=0)
    yield Fixture(mode=4,lookup=2)
    yield Fixture(mode=4,slot=0,quote=1,main=-3)
    rng=random.Random(START)
    pick=rng.choice
    for _ in range(1810):
        yield Fixture(mode=pick([0,1,2,3,3,3,4,4,4,5]),slot=rng.randrange(2),
                      quote=rng.randrange(2),flags=pick([0,4,4,rng.randrange(8)]),
                      depth=pick([0,1,MAX]),first=0,second=0,
                      free=pick([0,99,100,101,1700]),cap=pick([-1,0,2,5,100]),
                      used=rng.randint(-2,8),main=pick([-2,0,3,10]),named=pick([-3,0,5,100]),
                      fail=rng.randrange(6),initial=pick([0,0,0,0,1,2,3]),
                      second_result=rng.randrange(4),lookup=pick([0,1,1,1,1,1,2]),
                      remaining=pick([1,10,MAX,LIMIT-1]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    replay=Replay(image)
    expected=[]
    for i,f in enumerate(tasks):
        try:
            expected.append(replay.probe(f))
        except Exception:
            print(i,f,[hex(k) for k in list(replay.cpu.cache)[-6:]])
            raise
    raw="".join(row+"\n" for row in expected).encode()
    (OUT/"perp.target").write_bytes(raw)
    functions={}
    for addr in sorted((replay.cpu.real & replay.cpu.cache.keys())|{MAIN}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    retry=Counter(f.mode for f,row in zip(tasks,expected) if row.split()[1]=="2")
    print(hex(START),len(tasks),"makers",retry,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.cpu.steps,
                cases=len(tasks),retries=retry,outputs=digest(raw)),{"perp":expected}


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
    require(rel.get(0x64e5aa8)==DEX and all(rel.get(s)==a for s,a in av.SLOTS.items()),"slots")
    edges=[]
    for parent,pc,dest in [
        (MAIN,0x23ecf75,MATCH),(MAIN,0x23ecf9e,LOOKUP),(MAIN,0x23ecff5,0x64e5aa8),
        (MAIN,0x23ed053,PREPARE),(MAIN,0x23ed07b,MATCH),(MAIN,0x23ed08e,0x242ab30),
        (MAIN,0x23ed0a6,0x64df508),(PREPARE,0x2a88b92,0x2a84e60),
        (PREPARE,0x2a88bcf,0x2a84990),(PREPARE,0x2a88bfa,0x2a83ef0)
    ]:
        n=6 if dest in (0x64e5aa8,0x64df508) else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"maker edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges,slots={hex(k):hex(v) for k,v in av.SLOTS.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23ecf86,5,0x85,0x84),(0x23ecf86,0,0x85,0x84),(0x23ecfa6,0,0x74,0x75),
        (0x23ecfaf,1,4,5),(0x23ecfb0,1,0x75,0x74),(0x23ecfb9,3,0xb8,0xb9),
        (0x23ecfbe,1,0x74,0x75),(0x23ecfcc,0,3,2),(0x23ecfce,0,0x85,0x84),
        (0x23ecfda,2,0xb9,0xb8),(0x23ecfe0,0,0x85,0x84),(0x2b6e3dd,0,255,254),
        (0x2b6e3e1,10,0x75,0x74),(0x23ed0b0,0,0x70,0x71)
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
    print(TARGET,len(expected["perp"]),"maker retries,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
