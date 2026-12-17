"""RE-010. Live DEX and spot balances around perpetual placement on node #115."""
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
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"perp-ledgers"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,1<<63
ENTRY,OPERATION,LEG=0x2c3a010,0x23ea310,0x2a82ea0
DEX,SPOT,COINS=av.DEX,av.SPOT,av.COINS
ACCOUNT,POSITION,INDEX,PRICE,META,BUCKET=[STATE+i for i in (0xb000,0xb400,0xb800,0xbc00,0xbe00,0xbff0)]
SLOTS={**av.SLOTS,0x64e5078:0x446bdd0,0x64e64a0:0x3bf4fa0,0x64e5af8:0x3bf4b00,
       0x64e7170:0x447db40,0x64e7168:0x3c49360,0x64e6d20:0x3beb980,0x64e5ae8:0x421a520,
       0x64e95d8:0x448b800}


@dataclass(frozen=True)
class Fixture(av.Fixture):
    mode:int=3
    free:int=1709
    main:int=450
    named:int=321
    reserve:int=100
    change:int=-70
    size:int=15
    isolated:int=0
    divisor:int=10
    oracle:int=5
    ceiling:int=4
    revised:int=101
    initial:int=0
    existing:int=0


def signed(m,a):
    return struct.unpack("<q",m.bytes_at(a,8))[0]


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        c,m=self.cpu,self.mem
        c.real=c.real|{LEG,0x447c3b0,0x3beb980,0x2a83960,0x446bdd0,0x421a520,0x3bf4fa0,
                       0x45547e0,0x3bf4b00,0x3bfa910,0x4472ea0,0x447db40,0x448b800,0x4716be0}
        m.statics.update(SLOTS)
        del c.slots[0x447c3b0]
        step=c.step

        def observe(row):
            f=self.f
            if row.va==ENTRY:
                self.start=None
                self.legs=0
                put(m,STATE+0xb0,META,1)
                put(m,STATE+0x3f0,1,SPOT,1)
                put(m,SPOT,1,COINS,0,1)
                for i,base in enumerate((f.main,f.named)):
                    dex=DEX+i*0x510
                    account=ACCOUNT+i*0x100
                    put(m,dex+0x60,1,account,1)
                    put(m,dex+0x148,1,PRICE,1)
                    put(m,PRICE+32,f.oracle)
                    put(m,dex+0x4e0,x.to_bits(1.))
                    m.write(dex+0x509,1,f.ceiling)
                    put(m,account,1,POSITION+i*0x100,0,0)
                    if i==f.slot and f.existing:
                        put(m,account+0x18,1,int(f.initial!=0))
                        put(m,POSITION+i*0x100,i*10000,(f.divisor<<32)|f.isolated,0,f.initial,0,0,0,0,50)
                    put(m,account+0x48,base)
                    m.put_bytes(account+0x80,av.ADDRESS)
                    put(m,INDEX+i*0x100+0x48,f.reserve)
            if row.va==LEG:
                self.legs+=1
                require(m.bytes_at(c.regs[x.RCX],20)==av.ADDRESS,"leg address")
            return step(row)

        c.step=observe
        execute=c.calls[OPERATION]

        def operation(cpu):
            f=self.f
            self.start=self.snapshot()
            execute(cpu)
            if not f.error:
                addr=ACCOUNT+f.slot*0x100
                put(m,addr+0x48,signed(m,addr+0x48)+f.change)
                put(m,addr+0x18,1,int(f.size!=0))
                put(m,POSITION+f.slot*0x100,f.slot*10000,(f.divisor<<32)|f.isolated,0,f.size,0,0,0,0,50)
                put(m,INDEX+f.slot*0x100+0x48,f.revised)

        def dex_index(addr,off):
            index,rem=divmod(addr-DEX-off,0x510)
            require(not rem and index in (0,1),"dex row")
            return index

        def lookup(cpu):
            index=dex_index(cpu.regs[x.RDI],0xa8)
            require(m.bytes_at(cpu.regs[x.RSI],20)==av.ADDRESS,"reserve key")
            cpu.regs[x.RAX]=INDEX+0x100*index

        def find(cpu):
            self.index=dex_index(cpu.regs[x.RDI],0x78)
            cpu.regs[x.RAX]=BUCKET

        def member(cpu):
            a=cpu.regs[x.RSI]
            require(m.read(a,8)==DEX+0x510*self.index+0x128 and m.bytes_at(a+32,20)==av.ADDRESS,"touch")

        def ret(v):
            return lambda cpu:cpu.regs.__setitem__(x.RAX,v)

        def drop(cpu):
            pass

        c.calls.update({OPERATION:operation,0x47171f0:lookup,0x4717440:ret(0),0x3ee6740:find,
                        0x4717ed0:lambda cpu:ret(ACCOUNT+0x100*self.index)(cpu),0x3708fc0:member,
                        0x3ee69c0:ret(BUCKET),0x4717fb0:ret(SPOT),0x3ccabb0:drop,0x3f16820:ret(COINS+8),
                        0x3c003c0:drop,0x3d08df0:drop,0x26fe6d0:ret(BUCKET),0x26f6bd0:ret(av.MODE+8)})

    def snapshot(self):
        m=self.mem
        return [signed(m,ACCOUNT+0x48+i*0x100) for i in range(2)]+[
            signed(m,DEX+0x4a8+i*0x510) for i in range(2)]+[m.read(COINS+8,8),m.read(COINS+16,8)]

    def probe(self,f):
        line=self.run(ENTRY,f)
        start=self.start or ["-"]*6
        return " ".join(map(str,[*line.split()[:5],*start,*self.snapshot()]))


def cases():
    yield Fixture()
    yield Fixture(slot=0,mode=4)
    yield Fixture(slot=0,mode=3,error=1)
    yield Fixture(mode=2)
    yield Fixture(mode=2,enabled_after=0)
    yield Fixture(mode=4,change=-30,size=-40,divisor=3,ceiling=10,oracle=8)
    yield Fixture(mode=4,size=0,change=250,revised=0)
    yield Fixture(mode=3,isolated=1)
    yield Fixture(mode=3,cap=400,used=100)
    yield Fixture(mode=4,first=0,second=0)
    yield Fixture(mode=0)
    yield Fixture(slot=0,existing=1,initial=0,size=-30)
    yield Fixture(slot=0,existing=1,initial=-12,size=0)
    yield Fixture(slot=1,existing=1,initial=35,size=-20)
    yield Fixture(slot=1,mode=2,existing=1,initial=-9,isolated=1)
    rng=random.Random(ENTRY+LEG)
    pick=rng.choice
    for _ in range(1210):
        yield Fixture(mode=pick([0,2,2,3,3,4,4]),slot=pick([0,1,1]),flags=pick([0,4,4,4,5,6]),
                      enabled_after=rng.randrange(2),first=pick([0,10]),second=pick([0,10]),
                      free=pick([0,1,99,100,101,1000000]),main=rng.randint(-200,3000),
                      named=rng.randint(-200,3000),reserve=pick([0,1,99,100,101,1200]),
                      cap=pick([-1,-1,0,100,10000]),used=rng.randint(-100,5000),
                      error=pick([0,0,0,1]),change=rng.randint(-500,500),
                      size=pick([-210,0,20,33]),isolated=pick([0,0,0,1]),divisor=pick([1,3,5,20]),
                      ceiling=pick([1,3,4,50]),oracle=pick([1,3,25,210]),revised=pick([0,10,100,101,1000]),
                      existing=pick([0,1,1]),initial=pick([-15,0,13,115]))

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
    for addr in sorted((replay.cpu.real & replay.cpu.cache.keys())|{ENTRY}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    admitted=Counter(f.mode for f,row in zip(tasks,expected) if row.split()[5]!="-")
    print(hex(ENTRY),len(tasks),"admitted",admitted,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.cpu.steps,
                cases=len(tasks),admitted=admitted,outputs=digest(raw)),{"perp":expected}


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
    slots={**SLOTS,0x64e5ab0:0x44859a0}
    require(all(rel.get(s)==a for s,a in slots.items()),"slots")
    edges=[]
    for parent,pc,dest in [
        (ENTRY,0x2c3a11d,0x2a88af0),(ENTRY,0x2c3a132,0x2c3cb80),(ENTRY,0x2c3a15b,0x2a88380),
        (ENTRY,0x2c3a2bd,0x2a83ef0),(ENTRY,0x2c3a349,0x2c3cb80),(ENTRY,0x2c3a39d,0x2a83ef0),
        (0x2c3cb80,0x2c3cd21,OPERATION),(0x2a88380,0x2a883bc,0x2a83ef0),
        (0x2a83ef0,0x2a841df,0x64e7178),(0x2a83ef0,0x2a8447d,LEG),
        (0x2a83ef0,0x2a84500,LEG),(LEG,0x2a83171,0x64e5078),(LEG,0x2a8342d,0x64e5078),
        (LEG,0x2a834f8,0x4472ea0),(LEG,0x2a835fd,0x64e7170),(LEG,0x2a83696,0x64e7170),
        (0x447c3b0,0x447c421,0x64e6d20),(0x446bdd0,0x446be39,0x64e6d20),
        (0x3beb980,0x3bebbaf,0x64e95d8),(0x23ebea0,0x23ed1bb,0x64e5ab0)
    ]:
        n=6 if dest in slots else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"leg edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges,slots={hex(k):hex(v) for k,v in slots.items()},
                constants={hex(a):blob(image,a,n).hex() for a,n in [(0x4590b8,8),(0x7cf4cc,20)]})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x2c3a356,3,1,0),(0x2c3a059,15,4,3),(0x2c3a173,3,2,3),
        (0x2a8312e,0,100,99),(0x2a8350b,0,1,0x29),(0x2a836a7,0,0x29,1),
        (0x44730c0,0,1,0x29),(0x447dd60,0,0x29,1),
        (0x447c477,0,0x48,0x40),(0x447c43e,0,0x29,1),(0x447c57f,0,0x29,1),
        (0x447c586,11,0x20,0x18),(0x447c589,11,0x95,0x94),
        (0x3beba26,0,0x48,0x40),(0x448b820,0,0x10,0x18),(0x448b874,0,0x42,0x43),
    ]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}: {blob(image,pc,1).hex()}")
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
    print(TARGET,len(expected["perp"]),"ledger cases,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
