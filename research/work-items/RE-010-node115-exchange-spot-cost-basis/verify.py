"""RE-010. Spot participant entry notional on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-settlement"/"verify.py"
spec=importlib.util.spec_from_file_location("spot_accounts",SOURCE)
cb=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=cb
spec.loader.exec_module(cb)
p,x,ROOT,WORK,OUT=cb.p,cb.x,cb.ROOT,cb.WORK,cb.WORK/"spot-cost-basis"
require,digest,blob,put=cb.require,cb.digest,cb.blob,cb.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==cb.TARGET,"node #115")
STATE,MAX,LIMIT,CH,PAIRS=cb.STATE,cb.MAX,cb.LIMIT,cb.CH,cb.PAIRS
PAIR,META,ROWS,BALANCES,USERS=cb.PAIR,cb.META,cb.ROWS,cb.BALANCES,cb.USERS
MAIN,SNAPSHOT=0x3c0dea0,0x3c118e0
SLOTS={0x64e4ed8:0x3c4b1a0,0x64e7ae8:0x3c4a040,0x64e7168:0x3c49360,
       0x64e5b68:SNAPSHOT,0x64e5b70:MAIN}
PRICES,TREE=STATE+0x5800,STATE+0x5b00
GUARD=MAX//100


@dataclass(frozen=True)
class Fixture:
    side:int=0
    price:int=50000
    lots:int=10
    base:int=1
    quote:int=2
    base_decimals:int=3
    quote_decimals:int=2
    rate:int=750
    start:int=25001
    cash:int=1000010
    basis:int=900000
    cost:int=200000
    mask:int=3
    tree:int=0
    notional:int=500000
    asset:int=0
    missing:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Replay(cb.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real={0x3c4b1a0,0x3c4a040,0x3c49360,0x3c201e0,0x45584b0,0x45547e0,0x46a6aa0,0x434f660}
        self.memory.statics.update(SLOTS)

    def token(self,c):
        require(c.regs[x.RSI]==ROWS+0x80*self.index and self.index==self.f.side,"selected user")
        token=c.regs[x.RDX]
        require(token!=0 and token in (self.f.base,self.f.quote),"selected token")
        j=int(token==self.f.quote)
        self.mask|=1<<j
        self.cell=BALANCES+32*j+8

    def probe(self,f):
        self.f=f
        self.mask=f.mask
        m=self.memory
        m.reset(0x7000)
        m.put_bytes(STATE,bytes(0x6000))
        put(m,CH+0x10,4,PAIRS,4,3,META,3)
        put(m,PAIRS+32*f.asset,f.base,f.quote)
        for i,(sz,wei) in enumerate([(8,8),(2,2+f.base_decimals),(2,2+f.quote_decimals)]):
            m.put_bytes(META+0x158*i+0x48,bytes((sz,wei)))
        n=int(f.rate>=0)
        if f.tree:
            put(m,CH+0x298,LIMIT,PRICES if n else 0,0,n)
            m.write(PRICES+0xba,2,n)
            put(m,PRICES+8,f.quote)
            put(m,PRICES+0x60,f.rate)
        else:
            put(m,CH+0x298,2,PRICES,1,n)
            put(m,PRICES+16,f.quote,f.rate)
        for i in range(2):
            at=PAIR+0x128*i
            put(m,at,1,f.start if i==f.side else 91,f.cash if i==f.side else 93)
            m.put_bytes(at+0x100,USERS[i])
        put(m,PAIR+0x250,f.asset,f.price,f.lots,f.notional)
        user=ROWS+0x80*f.side
        put(m,user,2,TREE,0,int(bool(f.mask&1)))
        put(m,TREE,f.base,700,100,f.basis)
        for j,old in enumerate((f.basis,f.cost)):
            if f.mask&(1<<j):
                put(m,BALANCES+32*j+8,700+j,100+j,old)
        self.run(SNAPSHOT,{x.RDI:CH,x.RSI:f.asset,x.RDX:PAIR+0x128*f.side+0x100})
        prior=[self.regs[x.RAX],self.regs[x.RDX]]
        self.run(MAIN,{x.RDI:CH,x.RSI:f.side,x.RDX:PAIR})
        fields=[self.mask,*prior]
        for j in range(2):
            fields.extend(m.read(BALANCES+32*j+8+off,8) for off in (0,8,16))
        return " ".join(map(str,fields))


def cases():
    yield Fixture()
    yield Fixture(side=1)
    yield Fixture(basis=0,cost=0)
    yield Fixture(side=1,basis=0,cost=0)
    yield Fixture(tree=1,quote=0)
    yield Fixture(tree=1,side=1)
    yield Fixture(rate=-1)
    yield Fixture(rate=0)
    yield Fixture(mask=0,missing=1)
    yield Fixture(mask=0,side=1,missing=2)
    yield Fixture(base=0)
    yield Fixture(rate=0,side=1)
    yield Fixture(price=0,side=1,basis=120000)
    yield Fixture(price=0,cost=0)
    yield Fixture(price=1,rate=1,mask=0,quote_decimals=4)
    yield Fixture(start=0,side=1)
    yield Fixture(cash=0,side=0)
    yield Fixture(start=123,side=1,basis=GUARD-1)
    yield Fixture(start=123,side=1,basis=GUARD)
    yield Fixture(cash=125,side=0,cost=GUARD-1)
    yield Fixture(cash=125,side=0,cost=GUARD)
    yield Fixture(start=MAX,basis=0)
    yield Fixture(side=1,cash=MAX,cost=0)
    yield Fixture(basis=MAX-5)
    yield Fixture(side=1,cost=MAX-5)
    yield Fixture(price=MAX,rate=99,quote_decimals=2,base_decimals=0,lots=1,basis=0,start=0)
    yield Fixture(price=99,rate=MAX,quote_decimals=2,base_decimals=0,lots=1,basis=0,start=0)
    yield Fixture(price=MAX,rate=MAX,mask=0)
    yield Fixture(asset=3,side=1,tree=1,quote_decimals=0)
    yield Fixture(side=1,lots=MAX,base_decimals=6)
    yield Fixture(price=MAX,rate=100,quote_decimals=2,lots=1)
    yield Fixture(price=100,rate=MAX,quote_decimals=2,lots=1)
    yield Fixture(side=1,quote=0,rate=-1)
    rng=random.Random(MAIN)
    pick=rng.choice
    for i in range(2300):
        side=i%2
        base,quote=pick(((1,0),(1,2),(1,2),(1,2),(0,2)))
        bd=pick((0,2,3,6,9,15,19))
        qd=pick((0,2,4,6,10,15,19))
        rate=pick((-1,-1,0,1,10,10**6,10**qd,MAX,rng.randrange(10**14)))
        price=pick((0,1,50000,10**qd,MAX-1,MAX,rng.randrange(10**15)))
        lots=pick((0,1,100,MAX,MAX//10**bd,MAX//10**bd+1 if bd else MAX,rng.randrange(10**9)))
        notional=pick((price*lots&MAX,0,MAX,MAX//2,rng.randrange(10**18)))
        amount=lambda:pick((0,1,5000,10**11,MAX,MAX-5,rng.getrandbits(64)))
        entry=lambda:pick((0,0,1,24,GUARD-1,GUARD,GUARD+1,MAX,900000,rng.randrange(GUARD)))
        mask=pick((0,1,2,3,3,3))
        yield Fixture(side=side,asset=i%4,base=base,quote=quote,base_decimals=bd,quote_decimals=qd,
            rate=rate,price=price,lots=lots,notional=notional,start=amount(),cash=amount(),
            basis=entry(),cost=entry(),mask=mask,tree=i//2%2,missing=side+1 if not mask else 0)


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    replay=Replay(image)
    expected=[]
    for i,f in enumerate(tasks):
        try:
            expected.append(replay.probe(f))
        except Exception:
            print(i,f,[hex(k) for k in list(replay.cache)[-6:]])
            raise
    raw="".join(row+"\n" for row in expected).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted((replay.real & replay.cache.keys())|{MAIN,SNAPSHOT}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    counts=Counter(row.split()[0] for row in expected)
    print(hex(MAIN),len(tasks),"updates",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),balance_masks=counts,outputs=digest(raw)),{"spot":expected}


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
    require(all(rel.get(k)==v for k,v in SLOTS.items()),"slots")
    require(0x5ec9d0+struct.unpack("<i",blob(image,0x5ec9d0+24,4))[0]==0x241a8ea,"tag 8")
    edges=[]
    sites=[(0x241a3c0,0x241acaf,0x64e5b68),(0x241a3c0,0x241accf,0x64e5b70),
           (SNAPSHOT,0x3c1190c,0x4716cc0),(SNAPSHOT,0x3c119b9,0x45584b0),
           (0x3c4a040,0x3c4a10f,0x45547e0),(0x3c4a040,0x3c4a14e,0x64e7168),
           (0x3c4a040,0x3c4a168,0x3c201e0)]
    sites.extend((MAIN,pc,dest) for pc,dest in [
        (0x3c0df44,0x64e4ed8),(0x3c0df66,0x64e7ae8),(0x3c0dfbe,0x4717440),
        (0x3c0e070,0x3f16820),(0x3c0e137,0x434f660),(0x3c0e161,0x434f660),
        (0x3c0e178,0x46a6aa0),(0x3c0e226,0x45547e0),(0x3c0e273,0x64e7168),
        (0x3c0e2b7,0x4717440),(0x3c0e36f,0x3f16820),(0x3c0e3af,0x434f660),
        (0x3c0e4c8,0x434f660)])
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
        (0x3c119f8,0,16,8),(0x3c0df2a,0,0x84,0x85),(0x3c0df4f,0,0x85,0x84),
        (0x3c0df57,0,0x74,0x75),(0x3c0df73,0,0x84,0x85),(0x3c0df7d,1,0x74,0x75),
        (0x3c0df8c,12,0x85,0x84),(0x3c0df9f,1,8,16),
        (0x3c0e07e,0,0x84,0x85),(0x3c0e08e,1,0x2b,3),(0x3c0e0a5,18,0x5c,0x5d),
        (0x3c0e103,1,0x5e,0x59),(0x3c0e119,0,0x74,0x75),(0x3c0e123,21,0x46,0x47),
        (0x3c0e12e,0,0x45,0x44),(0x3c0e145,23,0x72,0x73),(0x3c0e180,1,16,8),
        (0x3c0e185,1,0x84,0x85),(0x3c0e29d,0,16,8),
        (0x3c0e37c,0,0x74,0x75),(0x3c0e394,22,0x46,0x47),(0x3c0e39f,1,0x45,0x44),
        (0x3c0e3c2,24,0x82,0x83),(0x3c0e3d6,0,0x2b,3),(0x3c0e3ed,20,0x5c,0x5d),
        (0x3c0e44f,0,0x5e,0x59),(0x3c0e45b,0,0x59,0x5e),
        (0x3c202dc,0,0x84,0x85),(0x3c2030f,25,0x74,0x75),
        (0x3c20330,26,0x74,0x75),(0x3c2033a,26,0x47,0x42)]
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
    print(TARGET,len(expected["spot"]),"spot cost basis updates,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
