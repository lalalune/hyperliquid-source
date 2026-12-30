"""RE-010. Perpetual fill priority on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-fill-margin"/"verify.py"
spec=importlib.util.spec_from_file_location("margin",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-fill-priority"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,av.LIMIT
MAIN,CHARGE,ONE=0x23f5460,0x2bc0050,0x22efec0
SLOTS={0x64e7810:0x3c49220,0x64e7168:0x3c49360,0x64e7858:0x63f08e0,0x64dfaf8:0x63efec0}
REAL={CHARGE,0x434f660,0x4ef4010,0x26f5c10,0x3c4b280,0x45547e0,0x4217e60}|set(SLOTS.values())
TOKENS,PRICES=STATE+0x8500,STATE+0x9000


@dataclass(frozen=True)
class Fixture:
    side:int=0
    asset:int=0
    priority:int=5000000
    price:int=50000
    lots:int=100
    remaining:int=150
    quote:int=1
    hype:int=2
    quote_price:int=350
    hype_price:int=100
    scale:int=3
    hype_scale:int=2
    layout:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        self.task=Fixture()
        super().__init__(image,patches)
        self.real=self.real|REAL
        self.memory.statics.update(SLOTS)
        self.calls[0x2c94f00]=lambda c:None
        self.calls[0x2308120]=lambda c:None

    def step(self,row):
        f,m,r=self.task,self.memory,self.regs
        if row.va==MAIN:
            put(m,av.TAKER+0x48,int(bool(f.priority))+(f.priority<<32))
            put(m,STATE+0x80,int(f.hype>=0),f.hype)
            put(m,STATE+0x90,0,8,0,3,TOKENS,3)
            put(m,av.CH+0x58,f.quote)
            for i,delta in enumerate([0,f.scale,f.hype_scale]):
                m.write(TOKENS+i*0x158+0x48,1,8 if i==0 else 2)
                m.write(TOKENS+i*0x158+0x49,1,8 if i==0 else 2+delta)
            rows=[(k,v) for k,v in enumerate((1,f.quote_price,f.hype_price)) if v>=0]
            if f.layout==1:
                put(m,STATE+0x318,LIMIT,PRICES,0,len(rows))
                m.write(PRICES+0xba,2,len(rows))
                for i,(k,v) in enumerate(rows):
                    put(m,PRICES+8+i*8,k)
                    put(m,PRICES+0x60+i*8,v)
            else:
                start=3 if f.layout==2 else 0
                put(m,STATE+0x318,4,PRICES,start,len(rows))
                for i,pair in enumerate(rows):
                    put(m,PRICES+16*((i+start)%4),*pair)
        if row.va==CHARGE:
            self.calc=[r[j] for j in (x.RSI,x.RDX,x.RCX,x.R8)]
            require(r[x.R9]==STATE,"exchange")
        if row.va==0x22effa8:
            self.status=m.read(r[x.RSP]+0x110,2)
        return super().step(row)

    def probe(self,f):
        self.task=f
        self.calc=[]
        self.status=None
        row=super().probe(MAIN,av.Fixture(side=f.side,asset=f.asset,price=f.price,oracle=f.price,
            lots=f.lots,remaining=f.remaining,supplied=1,cash=10**16,balance=10**16,position=0,other=0))
        require(row.split()[3]=="1","no fill "+row)
        out=av.RESULT
        m=self.memory
        base=[m.read(out+off,8) for off in (0x248,0x250,0x258)]
        base.append(m.read(out+0x274,1))
        amounts=[]
        for a in (out,out+0x120):
            tag=m.read(a+0x20,8)
            amounts.extend([tag,m.read(a+0x28,8) if tag else 0])
        return " ".join(map(str,base+amounts))


def cases():
    yield Fixture()
    yield Fixture(side=1,remaining=1,quote=0,asset=10000)
    yield Fixture(priority=0)
    yield Fixture(priority=101000000)
    yield Fixture(priority=101000001)
    yield Fixture(hype=-1)
    yield Fixture(quote_price=-1)
    yield Fixture(hype_price=-1)
    yield Fixture(priority=1,quote=0,hype=0,lots=1,price=1)
    yield Fixture(price=10**14,lots=30,remaining=40)
    for side in range(2):
        for layout in range(3):
            for priority in (0,1,99_999_999,100_000_000,100_000_001,101_000_000,101_000_001,2**32-1):
                yield Fixture(side=side,priority=priority,layout=layout)
    rng=random.Random(ONE)
    pick=rng.choice
    for _ in range(1250):
        price=pick([1,50_000,10**6,10**10,10**12,rng.randint(1,10**7)])
        yield Fixture(side=rng.randrange(2),asset=pick([0,1,10000,10001]),
                      priority=pick([0,1,5,1000,100_000_000,101_000_001,rng.randint(1,2**32-1)]),
                      price=price,lots=rng.randint(1,5000),remaining=rng.randint(1,5000),
                      quote=pick([0,1,2]),hype=pick([-1,0,1,2,2]),layout=rng.randrange(3),
                      quote_price=pick([-1,1,350,10**9,MAX]),hype_price=pick([-1,1,33,10**9,MAX]),
                      scale=pick([0,2,5,10,18]),hype_scale=pick([0,1,2,5,10,18]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    codes=Counter()
    for i,f in enumerate(tasks):
        try:
            line=cpu.probe(f)
            size=min(f.lots,f.remaining)
            require(cpu.calc==([f.priority,f.asset,f.price,size] if f.priority else []),"charge inputs")
            codes[str(cpu.status)]+=1
            replies.append(line)
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"perp.target").write_bytes(raw)
    print(hex(ONE),len(tasks),codes)
    return dict(target=TARGET,cases=len(tasks),inputs=digest(inputs),outputs=digest(raw),
                statuses=codes),{"perp":replies}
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
    require(all(relative[k]==v for k,v in SLOTS.items()),"charge slots")
    result["charge_helpers"]={}
    for addr in sorted({ONE,MAIN,CHARGE,0x4217e60}|set(SLOTS.values())):
        start,end=image.exact_fde(addr)
        result["charge_helpers"][hex(start)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    for parent,pc,dest in [
        (ONE,0x22effa3,CHARGE),(ONE,0x22f00c9,0x2308120),
        (CHARGE,0x2bc0166,0x45547e0),(CHARGE,0x2bc01a9,0x64e7168),
        (CHARGE,0x2bc0270,0x64e7810),(CHARGE,0x2bc0287,0x4217e60),(CHARGE,0x2bc02e0,0x64e7858),
        (0x2c2e060,0x2c2e18b,CHARGE),
    ]:
        n=6 if dest in relative else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"charge edge {pc:#x}")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(relative.get(dest,dest))])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23f58eb,0,0x48,0),(0x22eff7c,1,0,1),(0x22eff91,0,4,0),
        (0x22effb0,0,0xa2,0xa1),(0x22effbc,0,0x18,0x10),
        (0x22f00d2,4,1,0),(0x22f0250,0,0x20,0x28),(0x22f0254,1,0x28,0x20),
        (0x2bc007b,0,1,2),(0x2bc0255,0,100,99),(0x2bc024d,9,0x83,0x82),
        (0x2bc02b6,3,0x82,0x86),(0x2bc02a3,8,0x5e,0x59),(0x2bc02de,0,0x59,0x5e)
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
    print(TARGET,len(expected["perp"]),"fill priority records,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body, encoding="utf-8")
    else:
        require(body==path.read_text(encoding="utf-8"),"replay drift")


if __name__=="__main__":
    main()
