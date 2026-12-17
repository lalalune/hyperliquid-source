"""RE-010. Account and position changes after a perpetual fill on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-fill-margin"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-fill-positions"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
sz=av.sz
STATE,MAX,LIMIT=av.STATE,av.MAX,av.LIMIT
CH,ACCOUNT,POSITIONS,RESULT=av.CH,av.ACCOUNT,av.POSITIONS,av.RESULT
VOLUME,ABSOLUTE=STATE+0x3f00,STATE+0x3f08
MAIN=0x44859a0
REAL={MAIN,0x42020f0,0x4472010,0x42040f0,0x3cd25c0,0x4206f70,0x448bc30,0x4483500,0x44831a0,0x4546900}
SLOTS={0x64e7918:0x4479590}


@dataclass(frozen=True)
class Fixture(av.Fixture):
    absolute:int=800
    notional:int=123000000
    missing:int=0
    aggregate:int=1000000
    old_size:int=17
    old_leverage:int=9


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|REAL
        self.memory.statics.update(SLOTS)
        self.slots[0x4479590]=self.distribute
        self.calls.update({0x4717ed0:self.account,0x3708fc0:self.insert,0x3903190:self.remove,
                           0x3ccaf90:self.index,0x3f15db0:self.absolute,0x3cd1d80:self.index,
                           0x3f15ff0:self.volume,0x4717860:self.leverage,0x45729b0:self.shift_empty})

    def distribute(self,c):
        self.amounts=[c.regs[x.RSI],c.regs[x.RDX]]

    def account(self,c):
        c.regs[x.RAX]=self.rows[self.user]

    def insert(self,c):
        ptr=c.regs[x.RSI]
        dest=c.memory.read(ptr,8)
        if dest==CH+0x128:
            self.touched.add(self.user)
        else:
            require(dest==CH+0x110,"active set")
            self.active.add(self.user)

    def remove(self,c):
        require(c.regs[x.RDI]==CH+0x110,"remove")
        self.active.discard(self.user)

    def index(self,c):
        require(c.regs[x.RDX]==self.f.asset and c.regs[x.RSI] in (CH+0xf0,CH+0x380),"asset map")

    def absolute(self,c):
        c.regs[x.RAX]=ABSOLUTE

    def volume(self,c):
        c.regs[x.RAX]=VOLUME

    def shift_empty(self,c):
        require(c.regs[x.RDX]==0,"nonempty insert")

    def leverage(self,c):
        require(c.regs[x.RDI]==CH+0xa8,"leverage row")
        who=c.memory.bytes_at(c.regs[x.RSI],20)
        require(who==self.user,"leverage user")
        c.regs[x.RAX]=self.indices[who]

    def step(self,row):
        if row.va==0x23f5460:
            for i in range(2):
                if (self.f.missing>>i)&1:
                    put(self.memory,ACCOUNT+0x98*i+0x18,0)
                    self.memory.write(av.sz.META+32*(self.f.asset%10000)+0x1c,1,(self.f.isolated>>i)&1)
        if row.va==0x4483500:
            require(self.regs[x.RDX]==self.f.asset,"changed asset")
            self.notifications[self.user]=self.regs[x.RCX]
        if row.va==0x4485b20:
            self.user=self.memory.bytes_at(RESULT+0x120*(self.regs[x.RCX]&1)+0xf8,20)
        if row.va==0x4472010:
            self.charges.append(self.memory.read(self.regs[x.RSP]+8,8))
        return super().step(row)

    def settle(self,f):
        decision=self.probe(0x23f5460,f)
        if decision.split()[3]=="0":
            return "-"
        self.touched=set()
        self.active=set()
        self.rows={}
        self.indices={}
        self.notifications={}
        self.charges=[]
        self.amounts=[]
        m=self.memory
        for i,u in enumerate((f.maker,f.taker)):
            who=av.USERS[u]
            addr=ACCOUNT+0x98*i
            self.rows[who]=addr
            position=POSITIONS+0x100*i
            put(m,position+0x20,71+i,81+i,91+i,101+i)
            self.indices[who]=index=STATE+0x4100+0x200*i
            put(m,index,1,index+0x80,1)
            put(m,index+0x48,f.aggregate)
            put(m,index+0x80,48000,10203040,4000123,175,80,f.old_size*(1-2*i),f.old_leverage,0,f.asset)
            count=int(m.read(position+24,8)!=0 and not ((f.missing>>i)&1))
            put(m,addr+0x20,count)
            if count:
                self.active.add(who)
        put(m,VOLUME,f.notional,f.absolute)
        self.run(MAIN,{x.RDI:CH,x.RSI:f.mode,x.RDX:RESULT,x.RCX:STATE+0x7d8})
        require(len(self.charges)==len(self.amounts)==2,"settlement")
        row=[m.read(RESULT+0x250,8),*self.charges,*self.amounts,m.read(CH+0x4a8,8),
             m.read(CH+0x4e8,8),m.read(ABSOLUTE,8),m.read(VOLUME,8)]
        for i,(who,addr) in enumerate(self.rows.items()):
            position=m.read(addr+8,8)+72*m.read(addr+16,8)
            row.extend([m.read(addr+0x48,8),m.read(addr+0x20,8),int(who in self.active),int(who in self.touched),
                        self.notifications.get(who,"-")])
            index=self.indices[who]
            row.extend([m.read(index+0x48,8),m.read(index+0xa8,8),m.read(index+0xb0,4)])
            require(m.read(addr+0x18,8)==1 and m.read(position,8)==f.asset,"stored key")
            expected=0 if (f.missing>>i)&1 else 101+i
            require(m.read(position+0x38,8)==expected,"unused position word +0x30")
            for off in (8,16,24,32,40,48,64):
                unused=off==16 and m.read(position+8,1)==0
                row.append("-" if unused else m.read(position+off,4 if off==64 else 8))
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(side=1,isolated=3)
    yield Fixture(lots=20)
    yield Fixture(lots=10,isolated=3)
    yield Fixture(position=0,other=0)
    yield Fixture(position=0,other=0,builder=3,isolated=3)
    yield Fixture(maker=2,position=0,other=0)
    yield Fixture(taker=3,side=1)
    yield Fixture(absolute=LIMIT-1,notional=LIMIT-1)
    yield Fixture(absolute=-LIMIT,notional=-LIMIT,lots=20)
    yield Fixture(maker_fee=-100000,taker_fee=100000)
    yield Fixture(maker_fee=-100000,taker_fee=100000,isolated=3)
    yield Fixture(position=0,other=0,missing=3)
    yield Fixture(position=0,other=0,missing=3,isolated=3)
    yield Fixture(position=0,other=0,missing=1,isolated=1,maker=2)
    yield Fixture(position=0,other=0,missing=2,isolated=2,taker=3)
    yield Fixture(aggregate=MAX-2)
    yield Fixture(aggregate=3)
    rng=random.Random(0x4472010)
    pick=rng.choice
    for _ in range(700):
        scale=pick([0,0,1,2])
        missing=pick([0,0,1,2,3])
        mode=pick([0,3]) if missing==3 else pick([0,1,2,3])
        yield Fixture(asset=(10000 if scale else 0)+pick([0,1]),scale=scale,
                      position=0 if missing&1 else pick([-50,-20,0,20,50]),
                      other=0 if missing&2 else pick([-50,-20,0,20,50]),
                      maker=pick([0,0,0,2]),taker=pick([1,1,1,3]),side=pick([0,1]),
                      builder=pick([0,1,2,3]),isolated=mode,missing=missing,
                      cash=10000000,balance=10000000,price=pick([40000,50000,65000]),
                      maker_raw=5000000,taker_raw=5000000,leverage=pick([1,5,10,20]),
                      lots=pick([5,20,50,100,150]),cap=-1,maker_fee=pick([-1000000,0,500000]),
                      taker_fee=pick([0,500000,1000000]),aggregate=pick([0,500000,MAX-1]),
                      old_leverage=pick([1,5,20,25]),old_size=pick([-50,-17,0,34,50]))
    for f in av.cases():
        yield Fixture(**vars(f))
def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    expected=[cpu.settle(f) for f in tasks]
    raw="".join(row+"\n" for row in expected).encode()
    (OUT/"perp.target").write_bytes(raw)
    functions={}
    for addr in sorted(REAL&set(cpu.cache)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),"pairs,",expected.count("-"),"no fill",flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                cases=len(tasks),skipped=expected.count("-"),outputs=digest(raw)),{"perp":expected}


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
    relative=image.relative()
    require(relative[0x64e5ab0]==MAIN and relative[0x64e7918]==0x4479590,"fill slots")
    for parent,pc,dest in [
        (0x23ebea0,0x23ed1bb,0x64e5ab0),(MAIN,0x4485d69,0x3c15ba0),
        (MAIN,0x4486085,0x42020f0),(MAIN,0x448637d,0x4472010),(MAIN,0x4486584,0x64e7918),
        (0x4472010,0x44720f6,0x64e6d20),(0x4472010,0x447255b,0x42040f0),
        (0x42020f0,0x4202384,0x4206f70),(0x42020f0,0x42023c0,0x44831a0),
        (0x42040f0,0x42043b1,0x448bc30),(0x42040f0,0x420442c,0x4206f70),
        (0x42040f0,0x4204469,0x44831a0),(0x4206f70,0x4207061,0x4483500),
        (0x42020f0,0x42022fc,0x4546900),(0x42040f0,0x420430d,0x4546900),
    ]:
        n=6 if dest in relative else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"position edge {pc:#x}")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(relative.get(dest,dest))])
    for pc,off in [(0x420579c,0x18),(0x42057b2,0x20),(0x42057cb,0x28)]:
        require(image.fde(pc)[0]==0x4205370 and blob(image,pc,4)==bytes([0x4c,0x89,0x63,off]),"funding store")
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x420234c,0,0x45,0x44),(0x4202359,1,0x29,0x01),(0x4472166,1,0x29,0x01),
        (0x4206f98,0,0x75,0x74),(0x4206fb7,0,0x74,0x75),
        (0x420700c,0,0x29,0x01),(0x420702a,0,0x01,0x29),
        (0x44725db,0,0x75,0x74),(0x44725bb,0,0x29,0x01),(0x447260b,0,0x01,0x29),
        (0x448bc4b,0,0,1),(0x448bc89,0,0,1),(0x448bc83,1,0x74,0x75),
        (0x4483768,0,0x29,0x01),(0x44837a1,0,0x01,0x09),(0x4483552,0,0x75,0x74),
        (0x448635a,0,0x45,0x44),(0x4472814,0,0x85,0x84),
    ]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).settle(tasks[i])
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
    print(TARGET,len(expected["perp"]),"position decisions,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
