"""RE-010. Perpetual maker and taker capacity on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-trade-limits"/"verify.py"
spec=importlib.util.spec_from_file_location("capacity",SOURCE)
cap=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=cap
spec.loader.exec_module(cap)
p,x,ROOT,WORK,OUT=cap.p,cap.x,cap.ROOT,cap.WORK,cap.WORK/"perp-match-size"
require,digest,blob,put=cap.require,cap.digest,cap.blob,cap.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==cap.TARGET,"node #115")
STATE,ARG,USER=cap.STATE,cap.ARG,cap.USER
LIMIT,MAX,HI=cap.LIMIT,cap.MAX,cap.HI
PATHS={0x23f5460:(0x23f5875,0x890,x.RCX),0x5911dd0:(0x5912201,0x3b0,x.R15),
       0x5912740:(0x5912b71,0x3b0,x.R15)}
SLOTS={0x64e5ae8:0x421a520,0x64e4e80:0x44895f0,0x64e5b18:0x4487fa0,0x64e5b20:cap.MAIN}
REAL={0x44895f0,0x4487fa0,0x3ee6740,cap.MAIN}|cap.REAL
CH,META,PRICES,ACCOUNT,POSITIONS,TABLES,TIERS=cap.CH,cap.META,cap.PRICES,cap.ACCOUNT,cap.POSITIONS,cap.TABLES,cap.TIERS
MAKER,TAKER,RESULT,CTRL=[STATE+i for i in (0x2200,0x2600,0x2a00,0x3200)]
USERS=[bytes(range(20)),bytes(range(1,21)),
       bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a"),
       bytes.fromhex("31ca8395cf837de08b24da3f660e77761dfb974b")]


@dataclass(frozen=True)
class Fixture:
    asset:int=0
    side:int=0
    maker:int=0
    taker:int=1
    lots:int=100
    remaining:int=150
    reduce:int=0
    price:int=50000
    oracle:int=50000
    position:int=20
    other:int=-20
    cash:int=3000000
    balance:int=3000000
    leverage:int=10
    cap:int=10000000
    maker_fee:int=100000
    taker_fee:int=300000
    mode:int=0
    builder:int=0
    scale:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Fill(Exception):
    pass


class Replay(cap.Replay):
    def __init__(self,image,patches=None):
        self.boundary=0
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        self.memory.statics.update({0x64f01d8:0,0x64df508:0x64df508})
        self.calls={0x44e0810:self.drop,0x3c15ba0:self.quote}
        self.slots[0x64df508]=self.copy
        self.hashes=[]
        for user in USERS:
            self.memory.put_bytes(USER,user)
            self.hashes.append(self.run(0x4717440,{x.RDI:cap.ar.SEEDS[0],x.RSI:cap.ar.SEEDS[1],x.RDX:USER}))

    def copy(self,c):
        out,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(out==RESULT and n==0x2a8,"early return")
        c.memory.copy(out,src,n)
        c.regs[x.RAX]=out

    def drop(self,c):
        require(c.memory.read(c.regs[x.RDI],2) in (0x156,0xc3),"diagnostic")

    def quote(self,c):
        m,f=c.memory,self.f
        out,tracker,arg=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        role=len(self.fees)
        user=USERS[f.taker if role else f.maker]
        require(tracker==STATE+self.shift+0x7d8 and m.bytes_at(arg+40,20)==user,"fee user")
        require(m.read(arg+24,8)==10**9 and m.read(arg+60,2)==role+(f.mode<<8),"fee flags")
        builder=TAKER+0x10 if role else MAKER+0x78
        require(m.read(arg+32,8)==(builder if f.builder&(1<<role) else 0),"fee builder")
        charge=f.taker_fee if role else f.maker_fee
        require(m.read(arg,8)==int(f.scale!=0),"multiplier tag")
        if f.scale:
            require(m.read(arg+8,8)==x.to_bits(1. if f.scale==1 else 5.) and m.read(arg+16,1)==int(f.scale==2),"multiplier value")
        self.fees.append((charge,m.read(arg,8),m.read(arg+8,8),m.read(arg+16,1)))
        m.put_bytes(out,bytes(0x80))
        put(m,out+0x60,charge)
        c.regs[x.RAX]=out

    def step(self,row):
        r,m=self.regs,self.memory
        if row.va==0x4487fa0:
            role=len(self.fees)
            require(r[x.RDI]==CH and m.read(r[x.RSI]+8,8)==self.f.asset,"fee asset")
            require(m.read(r[x.RSI]+46,1)==(self.f.side^(1-role)),"fee side")
        if row.va==cap.MAIN:
            f=self.f
            role=len(self.fees)-1
            require(r[x.RDI]==CH and r[x.RSI]==f.asset and r[x.RCX]==(f.side^(1-role)),"capacity")
            require(r[x.R8]==f.price and r[x.R9]==0x4553c0 and m.read(r[x.RSP]+8,8)==0,"terms")
            require(m.bytes_at(r[x.RDX],20)==USERS[f.taker if role else f.maker],"capacity user")
            require(self.xmm[0]&MAX==x.to_bits(float(self.fees[role][0])/1e9),"rate")
        if row.va==self.boundary:
            self.done=self.read(r[x.RSP]+self.base,r[self.size])
            raise Fill
        if row.va==0x44808ad:
            return super().step(row)
        return x.Machine.step(self,row)

    def read(self,base,quantity):
        m=self.memory
        return [m.read(base+0x2a0,1),m.read(base+0x278,8),m.read(base+0x298,8),quantity,len(self.fees)]

    def probe(self,entry,f):
        m=self.memory
        self.f=f
        self.logs=[]
        self.fees=[]
        self.boundary,self.base,self.size=PATHS[entry]
        m.reset(0xa000)
        m.put_bytes(STATE,bytes(0x8400))
        dex,local=divmod(f.asset,10000)
        self.shift=0xb70 if entry==0x5912740 else 0
        put(m,STATE+self.shift+0x7c8,CH-0x510*dex,2)
        m.write(STATE+self.shift+0xb9a,1,f.mode)
        put(m,CH,2,META,2)
        put(m,CH+0x50,dex)
        put(m,CH+0x148,2,PRICES,2)
        put(m,PRICES+96*local+32,f.oracle)
        m.write(META+32*local+0x18,4,50)
        put(m,CH+0x30,LIMIT,TABLES,0,1)
        m.write(TABLES+0x2f6,2,1)
        m.write(TABLES+0x2c8,4,50)
        put(m,TABLES+0x18,1,TIERS,0,1)
        put(m,TIERS,0,int(f.cap>=0),max(f.cap,0),0,25)
        put(m,CH+0x378,LIMIT if f.scale==0 else 0)
        put(m,CH+0x408,LIMIT+1 if f.scale==1 else 0)
        put(m,CH+0x60,2,ACCOUNT,2,CTRL,15,12,2,*cap.ar.SEEDS)
        tags=bytearray([255]*16)
        for i,(u,pos,cash) in enumerate(((f.maker,f.position,f.cash),(f.taker,f.other,f.balance))):
            account=ACCOUNT+0x98*i
            hashed=self.hashes[u]
            slot=hashed&15
            while tags[slot]!=255:
                slot=(slot+1)&15
            tags[slot]=hashed>>57
            put(m,CTRL-8*(slot+1),i)
            m.put_bytes(account+0x80,USERS[u])
            addr=POSITIONS+0x100*i
            put(m,account,2,addr,0,1)
            put(m,addr,f.asset,f.leverage<<32,0,pos,0,0,0,0,50)
            put(m,account+0x48,cash)
        m.put_bytes(CTRL,tags*2)
        put(m,MAKER+0x78,0 if f.builder&1 else LIMIT)
        m.write(MAKER+0xc0,1,f.reduce)
        put(m,MAKER+0xe0,f.lots)
        m.put_bytes(MAKER+0xf8,USERS[f.maker])
        put(m,TAKER+0x10,0 if f.builder&2 else LIMIT)
        put(m,TAKER+0x50,f.price)
        m.put_bytes(TAKER+0x60,USERS[f.taker]+bytes([f.side]))
        try:
            self.run(entry,{x.RDI:RESULT,x.RSI:f.asset,x.RDX:MAKER,x.RCX:STATE,x.R8:TAKER,x.R9:f.remaining})
            require(m.read(RESULT,8)==2,"no fill")
            row=self.read(RESULT,0)
        except Fill:
            row=self.done
        return " ".join(map(str,row))


def cases():
    yield Fixture()
    yield Fixture(taker=0)
    yield Fixture(maker=2,taker=3)
    yield Fixture(maker=0,taker=3,scale=1)
    yield Fixture(maker=2,taker=0,scale=2)
    yield Fixture(lots=0)
    yield Fixture(remaining=0)
    yield Fixture(reduce=1)
    yield Fixture(reduce=1,side=1)
    yield Fixture(reduce=1,remaining=20)
    yield Fixture(reduce=1,remaining=21)
    yield Fixture(reduce=1,remaining=19)
    yield Fixture(reduce=1,position=0)
    yield Fixture(reduce=1,position=-5,side=1,balance=10000000)
    yield Fixture(cash=-1000001)
    yield Fixture(cash=0,position=0)
    yield Fixture(cash=400000,position=0)
    yield Fixture(cash=500000,position=0)
    yield Fixture(balance=1000000,other=0)
    yield Fixture(balance=400000,other=0)
    yield Fixture(balance=0,other=0)
    yield Fixture(other=120)
    yield Fixture(other=200)
    yield Fixture(other=100)
    yield Fixture(other=120,position=-110,cash=10000000)
    yield Fixture(other=120,position=-150,cash=10000000)
    yield Fixture(remaining=90,other=120,asset=10001)
    yield Fixture(lots=500,remaining=300,price=60000,maker_fee=10000000)
    yield Fixture(lots=500,remaining=300,price=60000,taker_fee=10000000)
    yield Fixture(lots=500,remaining=300,price=40000,maker_fee=50000000)
    for asset in (0,1,10000,10001):
        for side in (0,1):
            for reduce in (0,1):
                for pos in (-101,-100,-99,-1,0,1,99,100,101):
                    for left in (99,100,101):
                        yield Fixture(asset=asset,side=side,reduce=reduce,position=pos,remaining=left,
                                      builder=left%4,mode=side,scale=left%3,cash=10000000,balance=10000000)
    for p in (0,1,2,3):
        for q in (0,1,2,3):
            for remaining in (0,1,51):
                yield Fixture(maker=p,taker=q,remaining=remaining)
    rng=random.Random(0x23f5460)
    pick=rng.choice
    for _ in range(940):
        position=lambda:pick([0,1,-1,20,-20,-250,700,-900,rng.randint(-100,100)])
        cash=lambda:pick([0,10**10,-LIMIT,HI,rng.randint(0,20000000)])
        yield Fixture(asset=pick([0,1,10000,10001]),side=pick([0,1]),maker=pick([0,0,0,2]),taker=pick([1,1,1,3]),
                      lots=pick([1,50,100,10000,HI]),remaining=pick([1,100,1000,HI]),reduce=pick([0,0,1]),
                      price=pick([1,10000,50000,50100,10**8]),oracle=pick([1,100,50000,10**6]),
                      position=position(),other=position(),cash=cash(),balance=cash(),leverage=pick([1,5,10,30]),
                      cap=pick([-1,0,1000000,10000000,HI]),maker_fee=pick([0,12000,100000,9000000]),
                      taker_fee=pick([0,10000,700000,10000000]),mode=pick([0,1]),builder=pick([0,1,2,3]),scale=pick([0,1,2]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    paths={}
    expected=None
    reached=set()
    for entry in PATHS:
        cpu=Replay(image)
        replies=[]
        for i,f in enumerate(tasks):
            try:
                replies.append(cpu.probe(entry,f))
            except Exception:
                print(i,f,[hex(a) for a in list(cpu.cache)[-9:]])
                raise
        raw="".join(row+"\n" for row in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(raw)
        if expected is None:
            expected=replies
        require(replies==expected,"path difference")
        counts=Counter(v.split()[0] for v in replies)
        statuses=Counter(hex(int(v.split()[1])) for v in replies)
        print(hex(entry),len(tasks),dict(counts),dict(statuses),flush=True)
        reached.update(cpu.cache)
        paths[hex(entry)]=dict(maker=dict(counts),statuses=dict(statuses),sha256=digest(raw),steps=cpu.steps,fixtures=len(tasks))
    functions={}
    for addr in sorted((REAL&reached)|set(PATHS)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    return dict(sha256=TARGET,inputs=digest(inputs),paths=paths,functions=functions),{"perp":expected}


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
    relative=image.relative()
    require(all(relative[k]==v for k,v in SLOTS.items()),"match slots")
    require(0x64df508 not in relative,"memcpy")
    require(struct.unpack("<d",blob(image,0x458d50,8))[0]==1e9,"quote divisor")
    require(blob(image,0x4553c0,16)==bytes(16),"match descriptor")
    edges=[]
    for parent,pc,dest in [
        (0x23ebea0,0x23ecf75,0x23f5460),(0x5901dd0,0x5902f5b,0x5911dd0),
        (0x5909b30,0x590acbb,0x5912740),(0x4487fa0,0x4488080,0x3c15ba0),
        (0x44895f0,0x44895fe,0x4716be0),(0x44895f0,0x4489665,0x455cb20),
    ]:
        raw=blob(image,pc,5)
        require(image.fde(pc)[0]==parent and raw[0]==0xe8
                and pc+5+struct.unpack("<i",raw[1:])[0]==dest,"direct edge")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(dest)])
    for parent,sites in [
        (0x23f5460,(0x23f5558,0x23f5565,0x23f55f9,0x23f56e0,0x23f570c,0x23f57c5,0x23f57f0)),
        (0x5911dd0,(0x5911ebf,0x5911ed0,0x5911f6e,0x591209b,0x59120c8,0x591217f,0x59121aa)),
        (0x5912740,(0x591282f,0x5912840,0x59128de,0x5912a0b,0x5912a38,0x5912aef,0x5912b1a)),
    ]:
        for pc,dest in zip(sites,(0x64e5ae8,0x64e5ae8,0x64e4e80,0x64e5b18,0x64e5b20,0x64e5b18,0x64e5b20),strict=True):
            raw=blob(image,pc,6)
            require(image.fde(pc)[0]==parent and raw[:2]==b"\xff\x15"
                    and pc+6+struct.unpack("<i",raw[2:])[0]==dest,"match edge")
            edges.append([hex(parent),hex(pc),raw.hex(),hex(relative[dest])])
    return dict(edges=edges)


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    for entry in PATHS:
        if entry==0x23f5460:
            edits=[
                (0x23f5534,0,0x74,0x75),(0x23f5560,2,0x74,0x75),(0x23f556d,3,0x74,0x75),
                (0x23f55c2,0,0x74,0x75),(0x23f560f,7,0x84,0x85),(0x23f564e,0,0x42,0x43),
                (0x23f571a,17,0x73,0x77),(0x23f572b,14,0x84,0x85),
                (0x23f57fc,23,0x73,0x77),(0x23f580b,21,0,1),
                (0x23f5848,7,0x42,0x43),(0x23f584e,9,0x92,0x96),(0x23f5854,7,0x92,0x93)]
        else:
            edits=[(pc+entry-0x5911dd0,i,old,new) for pc,i,old,new in [
                (0x5911ea4,0,0x74,0x75),(0x5911ec7,2,0x74,0x75),(0x5911ed8,3,0x74,0x75),
                (0x5911f37,0,0x74,0x75),(0x5911f83,7,0x74,0x75),(0x5911fcd,7,0x42,0x43),
                (0x5911fd6,9,0x92,0x96),(0x5912005,0,0x42,0x43),
                (0x59120d6,17,0x73,0x77),(0x59120e7,14,0x84,0x85),
                (0x59121b3,23,0x73,0x77),(0x59121c2,21,0,1)]]
        for pc,i,old,new in edits:
            require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
            changed=Replay(image,{pc:new}).probe(entry,tasks[i])
            require(changed!=outputs[i],f"undetected {pc:#x} {i} {changed}")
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
    print(TARGET,len(expected["perp"])*len(PATHS),"maker/taker decisions,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
