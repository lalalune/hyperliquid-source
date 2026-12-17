"""RE-010. Spot sell adjustment before account admission on node #115."""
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
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"spot-borrow"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,1<<63
MAIN=0x2bb2ec0
USER,ROWS,ADDRESS=av.USER,av.ROWS,av.ADDRESS
MAP,PAIRS,COINS,MODE,EXTRA=av.SPOT,av.PAIRS,av.COINS,av.MODE,av.EXTRA
META,RESERVES,USERDATA,PRICES,RESULT=(STATE+i for i in (0xa000,0xb000,0xc000,0xd000,0xe000))
VARIANTS={MAIN:(0,0x2a8a770,0x2bbbb40,0x2bba100),0x547d910:(0,0x55fea90,0x5493020,0x548f430),
          0x547d430:(0xb70,0x55feb10,0x5493020,0x548f430)}
SLOTS={0x64e71a8:0x64fd9b0,0x64e6498:0x369a210,0x64e77f8:0x3bf4c30,0x64e7800:0x3c00800,
       0x64e4ea8:0x4524e40,0x64e4ed8:0x3c4b1a0,0x64e7808:0x3693bd0,0x64e7810:0x3c49220}
REAL={0x2a8a770,0x55fea90,0x55feb10,0x4ef4480,0x4556410,0x2bbbb40,0x5493020,
      0x3bf4c30,0x3c00800,0x45584b0,0x3c4b1a0,0x3c49220,0x45547e0,0x434f660}
CLIENT=bytes(range(16,32))


@dataclass(frozen=True)
class Fixture:
    enabled:int=1
    block:int=0
    sized:int=1
    ask:int=1
    reduce:int=0
    limit:int=1
    tif:int=1
    client:int=1
    reserves:int=3
    mode:int=4
    bypass:int=0
    fail:int=0
    exposure:int=100
    lower:int=90
    middle:int=100
    upper:int=110
    settings:int=5
    amount:int=100
    total:int=200
    hold:int=100
    decimals:int=1
    lots:int=100
    price:int=10000000
    tag:int=1
    cap:int=49
    floor:int=10000001
    ceiling:int=20000000
    needed:int=101
    quote:int=0
    scale:int=0
    rate:int=1

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        m=self.memory
        m.statics.update(SLOTS)
        m.statics.update({0x64fd9a8:0,0x64fd9f0:0})
        self.real=REAL
        self.slots={0x369a210:self.account,0x4524e40:self.report,0x3693bd0:self.terms}
        self.calls={0x2bbc750:self.health,0x5494720:self.health,0x2bba100:self.amount,0x548f430:self.amount,
                    0x4716cc0:self.lookup}
        # Register-indexed BT is not a member of the shared immediate-only
        # decoder. Bind its three actual bytes and implement just this form.
        for entry in VARIANTS:
            pc=entry+(0x2bb32b4-MAIN)
            require(self.read_code(pc,3)==bytes.fromhex("0fa3d6"),"bt esi,edx")
            self.cache[pc]=x.Insn(pc,3,"bt_esi_edx")

    def step(self,row):
        if row.op=="bt_esi_edx":
            self.cf=bool(self.regs[x.RSI]>>(self.regs[x.RDX]&31)&1)
            self.unsupported_flags.discard("cf")
            self.unsupported_flags.update(("of","zf","sf","pf"))
            return row.next
        return super().step(row)

    def account(self,c):
        require(c.regs[x.RDI]==STATE+0x670 and c.memory.bytes_at(c.regs[x.RSI],20)==ADDRESS,"position")
        c.regs[x.RAX]=USERDATA

    def health(self,c):
        f=self.f
        require([c.regs[i] for i in (x.RSI,x.RDX,x.RCX,x.R8)]==[USERDATA,STATE+0x6c8,STATE+0x90,0],"health")
        self.trace+="h"
        put(c.memory,c.regs[x.RDI],1+256*17 if f.fail==1 else 0,f.exposure,0,f.lower,f.middle,f.upper)

    def amount(self,c):
        f,m=self.f,c.memory
        require([c.regs[i] for i in (x.RSI,x.RDX,x.RCX)]==[USERDATA,1,3],"amount")
        require([m.read(c.regs[x.RSP]+i,8) for i in (8,16)]==[STATE+0x90,STATE+0x6c8],"amount stack")
        ptr=c.regs[x.R9]
        require((m.read(ptr,8),m.read(ptr+8,8),m.read(ptr+16,2))==(f.settings,0x51dac207a000,0x300),"settings")
        self.trace+="a"
        put(m,c.regs[x.RDI],1+256*19 if f.fail==2 else 0,f.amount)

    def lookup(self,c):
        require(c.regs[x.RDI]==STATE+0x3f0 and c.memory.bytes_at(c.regs[x.RSI],20)==ADDRESS,"spot user")
        self.trace+="s"
        c.regs[x.RAX]=MAP

    def report(self,c):
        self.trace+="!"

    def terms(self,c):
        f=self.f
        require([c.regs[i] for i in (x.RSI,x.RDX,x.RCX,x.R8,x.R9)]==[USERDATA,0,1,f.quote,STATE+0x6c8],"terms")
        require(c.memory.read(c.regs[x.RSP],8)==STATE+0x90,"terms stack")
        self.trace+="t"
        put(c.memory,c.regs[x.RDI],f.tag,21 if f.tag==3 else f.cap,f.floor,f.ceiling,f.needed)

    def probe(self,f,entry=MAIN):
        self.f=f
        self.trace="-"
        m=self.memory
        m.reset(0x20000)
        m.put_bytes(STATE,bytes(0x18000))
        m.put_bytes(USER,ADDRESS)
        put(m,STATE+0x90,1,PAIRS,1)
        put(m,PAIRS,1,f.quote)
        put(m,STATE+0xa8,3,META,3)
        m.write(META+0x158+0x49,1,f.decimals)
        m.write(META+2*0x158+0x49,1,f.scale)
        put(m,STATE+0x318,1,PRICES,0,1)
        put(m,PRICES,f.quote,f.rate)
        put(m,STATE+0x968+VARIANTS[entry][0],1,MODE,1)
        m.put_bytes(MODE+0x48,ADDRESS)
        m.write(MODE+8+0x3c,1,f.mode)
        m.write(STATE+0x7bc,2,f.enabled+(f.block<<8))
        m.write(STATE+0x7b8,1,f.bypass)
        m.write(STATE+0x6f0,1,f.settings)
        keys=sorted(([1] if f.reserves&1 else [])+([f.quote] if f.reserves&2 else []))
        put(m,STATE+0x6c8,2,RESERVES,0,len(keys))
        for i,key in enumerate(keys):
            put(m,RESERVES+i*0xb8,key)
        put(m,MAP,1,COINS,0,1)
        put(m,COINS,1,f.total,f.hold,0)
        put(m,ROWS,f.sized,f.lots,f.tif,2<<8 if f.limit else 0,f.price,0,f.ask+(f.reduce<<8)+(f.client<<16))
        m.put_bytes(ROWS+0x33,CLIENT)
        self.run(entry,{x.RDI:RESULT,x.RSI:ROWS,x.RDX:USER,x.RCX:STATE})
        tag=m.read(RESULT,8)
        require(tag in (1,2,3),f"tag {tag}")
        row=[self.trace,tag]
        if tag==1:
            row.extend([m.read(RESULT+8,8),m.read(RESULT+16,1),m.read(RESULT+25,1),m.read(RESULT+32,8),
                        m.read(RESULT+40,8),m.read(RESULT+48,2),m.read(RESULT+50,1),
                        m.bytes_at(RESULT+51,16).hex() if m.read(RESULT+50,1) else "-",
                        m.read(RESULT+72,8),m.read(RESULT+80,8),m.read(RESULT+88,8)])
        else:
            row.append(m.read(RESULT+8,1))
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    for key,value in (("enabled",0),("block",1),("sized",0),("ask",0),("reduce",1),("limit",0),
                     ("reserves",1),("reserves",2),("mode",3),("bypass",1),("fail",1),("fail",2),
                     ("exposure",101),("exposure",111),("exposure",90),("amount",400),("total",500),
                     ("hold",300),("tag",2),("tag",3),("tag",0),("cap",100),("cap",99),("cap",0),
                     ("needed",100),("floor",1),("ceiling",10000000),("price",9999999),("price",MAX),
                     ("lots",MAX),("client",0),("tif",0),("tif",2),("tif",3),("tif",4),("amount",MAX)):
        yield replace(Fixture(),**{key:value})
    yield Fixture(quote=2,scale=3,rate=1000)
    yield Fixture(quote=2,scale=3,rate=999)
    yield Fixture(total=499,hold=100)
    yield Fixture(total=500,hold=100)
    yield Fixture(lots=101,decimals=0,amount=49,total=0,hold=0)
    yield Fixture(lots=101,decimals=0,amount=50,total=0,hold=0)
    yield Fixture(lots=1,decimals=1,amount=0,total=0,hold=0,price=LIMIT-2,floor=0,ceiling=MAX)
    yield Fixture(lots=1,decimals=1,amount=0,total=0,hold=0,price=LIMIT-1,floor=0,ceiling=MAX)
    yield Fixture(upper=99)
    yield Fixture(ceiling=10000001)
    rng=random.Random(MAIN)
    for _ in range(768):
        lots=rng.randrange(10,1000000)
        cap=rng.choice([0,lots-1,lots,rng.randrange(lots),MAX])
        price=10**9//lots+1
        floor=rng.choice([0,price-1,price,price+1,rng.randrange(1<<40)])
        amount=rng.randrange(lots)
        yield Fixture(lots=lots,decimals=2,price=price,floor=floor,ceiling=max(floor,price)+rng.choice([-1,0,0,1,10]),
                      cap=cap,tif=rng.choice([1,3,1,3,2]),client=rng.randrange(2),tag=rng.choice([0,1,1]),
                      amount=amount,needed=amount+1,exposure=rng.randrange(100))
    for _ in range(2048):
        pick=rng.choice
        base=Fixture(tif=rng.randrange(5),client=rng.randrange(2),mode=pick([4,4,4,4,4,2,4,4]),
                     exposure=pick([0,90,99,100,101,110,111]),settings=rng.randrange(256),
                     amount=pick([0,100,MAX,rng.randrange(500)]),total=pick([0,MAX,200,rng.randrange(500)]),
                     hold=pick([0,1,MAX,rng.randrange(500)]),decimals=pick([0,1,2,4,10,18]),lots=pick([1,100,101,MAX,rng.randrange(10**10)]),
                     price=pick([1,10**7,10**9,MAX,rng.randrange(10**10)]),tag=pick([0,1,1,1,2,3]),
                     cap=pick([0,MAX,rng.randrange(150)]),floor=pick([1,10**7,rng.randrange(10**10)]),
                     ceiling=pick([MAX,10**7,rng.randrange(10**10)]),needed=pick([MAX,101,rng.randrange(500)]),
                     quote=pick([0,2]),scale=rng.randrange(8),rate=pick([0,1,MAX,rng.randrange(10**8)]))
        yield base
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
    counts=Counter(row.split()[1] for row in expected)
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
    require(all(rel.get(s)==a for s,a in SLOTS.items()),"slots")
    edges=[]
    sites=[
        (0x22e7ad0,0x22e7b43,MAIN),(0x5af0be0,0x5af0c53,0x547d910),(0x5af0760,0x5af07d3,0x547d430),
        (0x22e7ad0,0x22e7c63,0x2c3b470),(0x22e7ad0,0x22e7e42,0x2c31c70),
        (0x22e7ad0,0x22e7e80,0x2c74c60),(0x2bbbb40,0x2bbbb53,0x2bbc750),(0x5493020,0x5493033,0x5494720)]
    for entry,(_,account,health,amount) in VARIANTS.items():
        for pc,dest in [(0x2bb2fce,0x4556410),(0x2bb303f,0x4556410),(0x2bb3070,account),
                        (0x2bb30ab,0x64e6498),(0x2bb30bf,health),(0x2bb3140,amount),
                        (0x2bb317a,0x64e77f8),(0x2bb318b,0x64e7800),(0x2bb31c8,0x64e4ed8),
                        (0x2bb3202,0x64e7808),(0x2bb3288,0x64e7810)]:
            sites.append((entry,pc-MAIN+entry,dest))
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
    edits=[
        (0x2bb2ed7,0,1,2),(0x2bb2ee7,2,1,2),(0x2bb2f05,0,0,1),
        (0x2bb2f0f,0,0,1),(0x2bb2f19,0,0,1),(0x2bb2f23,0,2,1),
        (0x2bb2fda,0,0x85,0x84),(0x2bb304b,0,0x85,0x84),(0x2bb3078,0,4,3),
        (0x2bb3082,10,1,2),(0x2bb30db,0,2,3),(0x2bb314d,0,0,1),
        (0x2bb319a,18,0x48,0x40),(0x2bb319b,0,0x73,0x72),(0x2bb31b3,40,3,0x2b),
        (0x2bb31da,40,0xea,0xe2),(0x2bb31df,40,0x83,0x87),(0x2bb3214,20,3,2),
        (0x2bb3224,0,2,1),(0x2bb3236,25,0x83,0x87),(0x2bb3255,44,0xfe,0xff),
        (0x2bb3290,28,0xff,0),(0x2bb3295,0,0x86,0x87),(0x2bb32b0,32,0x15,0x14),
        (0x2bb32c8,0,0x47,0x42),(0x2bb32cf,46,0x76,0x72),(0x2bb32f8,0,1,2),
        (0x2bb3303,0,0,1),(0x2bb3343,0,2,1),(0x2bb3350,0,1,0),
        (0x2bb335e,37,0x50,0x58),(0x2bb3362,0,0x58,0x50),
    ]
    for pc,i,old,new in edits:
        for entry in VARIANTS:
            address=pc-MAIN+entry
            require(blob(image,address,1)[0]==old,f"mutation source {address:#x}: {blob(image,address,1).hex()}")
            changed=Replay(image,{address:new}).probe(tasks[i],entry)
            require(changed!=outputs[i],f"undetected {address:#x} {i} {changed}")
            records.append(dict(at=hex(address),index=i,original=old,replacement=new,before=outputs[i],after=changed))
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
    print(TARGET,len(expected["spot"]),"spot sell decisions per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
