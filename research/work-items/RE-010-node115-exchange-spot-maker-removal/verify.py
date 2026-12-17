"""RE-010. Deferred spot maker removal and hold release on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-removal"/"verify.py"
spec=importlib.util.spec_from_file_location("spot_cancel",SOURCE)
bp=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=bp
spec.loader.exec_module(bp)
p,x,ROOT,WORK,OUT=bp.p,bp.x,bp.ROOT,bp.WORK,bp.WORK/"spot-maker-removal"
require,digest,blob,put=bp.require,bp.digest,bp.blob,bp.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==bp.TARGET,"node #115")
MAIN,START,END=0x23f0a80,0x23f2caa,0x23f2e20
STATE,BOOK,LEVEL,SLAB,USERS=bp.STATE,bp.BOOK,bp.LEVEL,bp.SLAB,bp.USERS
STATUS,CANCEL,DIFF=bp.av.STATUS,bp.av.CANCEL,bp.av.DIFF
RECORD,CHILDREN,STAMP,oid=bp.RECORD,bp.CHILDREN,bp.STAMP,bp.oid
BALANCE,OPEN,MAX,LIMIT=bp.BALANCE,bp.OPEN,bp.MAX,bp.LIMIT
PROTECTED=STATE+0x7000


@dataclass(frozen=True)
class Fixture(bp.Fixture):
    statuses:tuple=()
    cancels:tuple=()

    def line(self):
        row=[self.side,self.asset,self.decimals,self.hold,self.count,self.index,self.size]
        for pairs in (self.peers,self.parents,self.statuses,self.cancels):
            row.append(len(pairs))
            for pair in pairs:
                row.extend(pair)
        return " ".join(map(str,row))


class End(Exception):
    pass


class Replay(bp.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real.update({0x22bc320,0x23e47e0})
        self.step_limit=500000

    def tree(self,c):
        # Slot ownership uses a separate leaf in the spot account model.
        m=c.memory
        ptr=c.regs[x.RSI]
        data,n=m.read(ptr+8,8),m.read(ptr+16,8)
        require(n<=8,"status length")
        put(m,PROTECTED+8,*[m.read(data+8*i,8) for i in range(n)])
        m.write(PROTECTED+0x62,2,n)
        put(m,c.regs[x.RDI],PROTECTED,0,n)

    def step(self,row):
        if row.va==START:
            self.regs[x.RSP]=s=self.regs[x.RSP]-0x1600
            put(self.memory,s+0x38,STATE)
            put(self.memory,s+0x610,STATUS,len(self.f.statuses))
            put(self.memory,s+0x640,CANCEL,len(self.f.cancels))
            put(self.memory,s+0x1530,DIFF)
        if row.va==END:
            raise End
        return super().step(row)

    def run(self,entry,args,stack=()):
        require(entry==bp.MAIN,"spot fixture")
        m=self.memory
        put(m,DIFF,16,RECORD,0)
        for ptr,width,pairs in [(STATUS,32,self.f.statuses),(CANCEL,40,self.f.cancels)]:
            for j,(i,code) in enumerate(pairs):
                at=ptr+width*j
                put(m,at,oid(i))
                m.put_bytes(at+8,USERS[0])
                m.write(at+(28 if width==32 else 32),4,code)
        x.Machine.run(self,START,{x.R13:BOOK})
        raise ValueError("stop")

    def probe(self,f):
        try:
            super().probe(f)
        except End:
            pass
        m=self.memory
        self.n=m.read(DIFF+16,8)
        require(self.n%2==0 and self.n<=16,"event count")
        row=[m.read(BOOK+0x118,8),m.read(BALANCE,8),m.read(BALANCE+8,8),
             m.read(OPEN+0x20,8),sum(1<<i for i in self.credits),self.n//2,self.warnings]
        for j in range(self.n//2):
            a=RECORD+j*1424
            b=a+712
            require(m.read(b,8)==3 and m.read(b+8,8)==LIMIT and m.read(b+16,8)==m.read(a+48,8),"status")
            require(m.bytes_at(b+0xfc,20)==USERS[0] and m.read(b+0xf0,8)==STAMP and m.read(b+0xf8,4)==456,"time")
            row.extend([m.read(b+0x110,1),m.bytes_at(a,16).hex(),m.bytes_at(a+32,45).hex()])
        for j,key in enumerate(self.keys):
            a=LEVEL+136*j+8
            row.extend([int(key not in self.dropped),m.read(a+0x70,8),m.read(a+0x78,8)])
        for i in range(8):
            a=SLAB+i*0x110
            if m.read(a,8)==2:
                row.append(0)
                continue
            row.append(1)
            for offset in [0,16,0x30,0x40]:
                row.append(m.read(a+offset+8,8)+int(offset<32) if m.read(a+offset,8) else 0)
            count=m.read(a+0x60,8)
            row.append(count)
            row.extend(m.read(CHILDREN+i*0x80+8*k,8) for k in range(count))
        return " ".join(map(str,row))


def cases():
    rng=random.Random(START)
    for j,group in enumerate(bp.av.cases()):
        yield Fixture(side=group.side,asset=j%6,decimals=3 if j<13 else rng.randrange(16),
            hold=9000000 if j<13 else rng.choice([0,1000,MAX,rng.randrange(10**9)]),
            count=8 if j<13 else rng.choice([0,1,4,8,MAX]),
            index=0 if j<13 else rng.randrange(8),size=0 if j<13 else rng.choice([0,1,11,MAX//50000+1]),
            peers=group.peers,parents=group.parents,statuses=group.statuses,cancels=group.cancels)
    yield Fixture(statuses=((0,0),(0,0)),cancels=((1,9),(1,10)))
    yield Fixture(statuses=((1,0),),cancels=((4,9),),peers=((1,4),))
    yield Fixture(statuses=((0,0),),cancels=((1,9),),parents=((1,0),(2,1)))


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
            replies.append(cpu.probe(f))
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
        counts.update([int(replies[-1].split()[5])])
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted({MAIN}|(cpu.real&cpu.cache.keys())):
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
    result=bp.bindings(image)
    for parent,pc,dest in [(MAIN,0x23f2cd2,0x22bc320),(MAIN,0x23f2d92,0x23e47e0),
        (MAIN,0x23f2d2a,0x23d0600),(MAIN,0x23f2e16,0x23cdf70),
        (0x23e47e0,0x23e4c2d,0x23d3af0),(0x23e47e0,0x23e4c49,0x23cdf70)]:
        raw=blob(image,pc,5)
        require(image.fde(pc)[0]==parent and raw[0]==0xe8 and
                pc+5+struct.unpack("<i",raw[1:])[0]==dest,f"removal call {pc:#x}")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(dest)])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x23f2ce3,0,0x84,0x85),(0x23f2d0a,0,5,6),(0x23f2d9b,0,28,24),
        (0x23f2d9e,0,2,0),(0x23f2da7,6,1,2),(0x23f2dab,0,1,2),
        (0x23f2de1,0,0x74,0x75),(0x23f2e09,0,32,24),
        (0x23e4b4e,1,1,2),(0x23e4b58,1,40,48),(0x23e4ba5,2,0x74,0x75),
        (0x23e4c45,1,11,10),(0x23d10f6,4,0,1),(0x23d1bfb,0,3,4),
        (0x23d1c89,0,0x29,1),(0x23d2036,0,0xb0,0xb8),(0x23f6afa,0,0xc9,0xc1),
        (0x3c0dc04,0,0x29,1),(0x3c0dc1d,0,8,0),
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
    print(TARGET,len(expected["spot"]),"spot maker removal passes,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
