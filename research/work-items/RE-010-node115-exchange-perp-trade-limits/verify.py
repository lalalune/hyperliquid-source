"""RE-010. Both outputs of perpetual trade capacity on Linux node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-rest-risk"/"verify.py"
spec=importlib.util.spec_from_file_location("rest_risk",SOURCE)
ar=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ar
spec.loader.exec_module(ar)
p,x,ROOT,WORK,OUT=ar.p,ar.x,ar.ROOT,ar.WORK,ar.WORK/"perp-trade-limits"
require,digest,blob,put=ar.require,ar.digest,ar.blob,ar.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ar.TARGET,"node #115")
STATE,ARG,USER=ar.STATE,ar.ARG,ar.USER
LIMIT,MAX,HI=ar.LIMIT,ar.MAX,ar.HI
MAIN=0x447fe90
SLOTS={0x64e7b48:0x42051d0,0x64e9500:0x38b4f80,0x64e94f8:0x38b4e20,0x64e6d20:0x3beb980,
       0x64e8bb0:0x3beb700,0x64e0058:0x14ca350,0x64eaac8:0x63eff80,0x64e8b38:0x4483920,
       0x64e8ba8:0x38b54b0,0x64e9508:0x38b5300,0x64e95d8:0x448b800,0x64e5ae8:0x421a520,
       0x64e6dc0:0x3c43150,0x64e4ea8:0x4524e40}
REAL={0x4716be0,0x47171f0,0x455cb20,0x420adb0,0x3cd80d0,0x4550ee0,
      0x4717440,0x45927a0,0x47172c0}|(set(SLOTS.values())-{0x4524e40})
CH,META,PRICES,ACCOUNT,POSITIONS,TABLES,TIERS,INDEX,USERS,ASSET_CTRL,ENTRY = [
    STATE+i for i in (0x6000,0x6800,0x6900,0x6a00,0x7000,0x7500,0x7900,0x7a00,0x7c00,0x7e00,0x8000)]
ADDRESS,hash_map=ar.ADDRESS,ar.hash_map


@dataclass(frozen=True)
class Fixture:
    asset:int=0
    side:int=0
    kind:int=1
    reduce:int=0
    quantity:int=1000
    price:int=50000
    oracle:int=50000
    pos:int=-20
    leverage:int=10
    isolated:int=0
    raw:int=1200000
    cash:int=3000000
    tier:int=25
    cap:int=10000000
    tier2:int=0
    threshold:int=500000
    cap2:int=-1
    deduction:int=0
    old_mark:int=48000
    bid:int=1200000
    ask:int=1800000
    bids:int=25
    asks:int=40
    old_pos:int=5
    old_lev:int=15
    aggregate:int=300000
    present:int=1
    fee:float=0.
    extra:int=0
    stale:int=0
    peer:int=0
    privileged:int=0
    max_lev:int=5

    def line(self):
        return " ".join(str(x.to_bits(float(v))) if k=="fee" else str(v) for k,v in vars(self).items())


class Replay(ar.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.memory.statics.update(SLOTS)
        del self.slots[MAIN]
        self.calls[0x44e0810]=self.note
        self.special=bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a")
        self.memory.put_bytes(USER,self.special)
        self.special_hash=self.run(0x4717440,{x.RDI:ar.SEEDS[0],x.RSI:ar.SEEDS[1],x.RDX:USER})

    def note(self,c):
        require(self.memory.read(c.regs[x.RDI],2)==0xc3,"saturation")
        self.logs.append(0xc3)

    def step_vector(self,row,op):
        if row.va in (0x448071c,0x4480853):
            r=x.RAX if row.va==0x448071c else x.RCX
            require(self.read_code(row.va,4)==bytes.fromhex("f20f2ac0" if r==x.RAX else "f20f2ac1"),"tier cast")
            self.set_low(0,x.to_bits(float(self.regs[r]&0xffffffff)))
            return
        super().step_vector(row,op)

    def step(self,row):
        if row.va==0x44808ad:
            require(self.read_code(0x44808b1,5)==bytes.fromhex("f20fc2c003"),"unordered mask")
            super().step(row)
            v=x.to_float(self.xmm[0]&MAX)
            self.set_low(0,MAX if v!=v else 0)
            return 0x44808b6
        if row.va==MAIN and self.combined:
            require(self.xmm[0]==0 and self.memory.read(self.regs[x.RSP]+8,8)==0,"caller fee")
        elif row.va==MAIN:
            self.xmm[0]=x.to_bits(float(self.f.fee))
        return super().step(row)

    def probe(self,f,combined=False):
        self.combined=combined
        m=self.memory
        self.logs=[]
        self.f=f
        m.reset(0xa000)
        m.put_bytes(STATE,bytes(0x8400))
        key=f.asset
        dex,local=divmod(key,10000)
        put(m,CH,2,META,2)
        put(m,CH+0x50,dex)
        put(m,CH+0x148,2,PRICES,2)
        user=self.special if f.privileged else ADDRESS
        put(m,PRICES+96*local+32,f.oracle)
        put(m,PRICES+96*(1-local)+32,10000)
        m.write(CH+0x509,1,f.max_lev)
        m.write(META+32*local+0x18,4,50)
        m.write(META+32*local+0x1c,1,f.isolated)
        put(m,CH+0x30,LIMIT,TABLES,0,2)
        m.write(TABLES+0x2f6,2,2)
        m.write(TABLES+0x2c8,4,50)
        m.write(TABLES+0x2cc,4,51)
        put(m,TABLES+64+0x18,1,TIERS+80,0,1)
        put(m,TIERS+80,0,1,2500000,0,7)
        n=1+int(f.tier2>0)
        put(m,TABLES+0x18,n,TIERS,0,n)
        put(m,TIERS,0,int(f.cap>=0),max(0,f.cap),0,f.tier)
        put(m,TIERS+40,f.threshold,int(f.cap2>=0),max(0,f.cap2),f.deduction,f.tier2)
        put(m,CH+0x60,1,ACCOUNT,int(f.leverage!=-2))
        m.put_bytes(ACCOUNT+0x80,user)
        found=int(f.leverage>=0)
        positions=[]
        if found:
            positions.append((key,(f.leverage<<32)|f.isolated,f.raw,f.pos,0,0,0,0,50+f.stale))
        if f.peer:
            positions.append((key^1,8<<32,0,f.peer,0,0,0,0,50))
        put(m,ACCOUNT,4,POSITIONS,0,len(positions))
        for i,row in enumerate(sorted(positions)):
            put(m,POSITIONS+72*i,*row)
        put(m,ACCOUNT+0x48,f.cash)
        hash_map(m,CH+0xa8,INDEX,USERS,(self.special_hash if f.privileged else self.user_hash) if f.present>=0 else None)
        m.put_bytes(INDEX+0x58,user)
        hash_map(m,INDEX,ENTRY,ASSET_CTRL,self.keys[key] if f.present>0 else None)
        put(m,INDEX+0x48,f.aggregate if f.present>=0 else 0)
        if f.present>0:
            put(m,ENTRY,f.old_mark,f.bid,f.ask,f.bids,f.asks,f.old_pos,f.old_lev,self.keys[key],key)
        m.put_bytes(USER,user)
        if combined:
            self.top=STATE+0x8400
            put(m,ARG,f.quantity,f.quantity,f.price)
            m.put_bytes(ARG+24,user+bytes([f.side,f.reduce]))
            result=self.run(ar.MAIN,{x.RDI:ar.RESULT,x.RSI:CH,x.RDX:key,x.RCX:ARG})
            require(result==ar.RESULT,"combined result")
            count=m.read(INDEX+16,8)
            ptr=m.read(INDEX+8,8)
            if count:
                require(count==1 and m.read(ptr+64,8)==key,"combined asset")
            fields=[m.read(ptr+i,8) for i in range(0,48,8)]+[m.read(ptr+48,4)] if count else [0]*7
            return " ".join(map(str,[m.read(ar.RESULT,8),m.read(CH+0xb8,8),m.read(INDEX+0x48,8),count,*fields]))
        put(m,ARG,f.kind|(f.reduce<<8),f.quantity)
        result=self.run(MAIN,{x.RDI:CH,x.RSI:key,x.RDX:USER,x.RCX:f.side,x.R8:f.price,x.R9:ARG},
                        (int(f.extra!=0),f.extra))
        return f"{result} {self.regs[x.RDX]}"


def cases():
    yield Fixture()
    yield Fixture(kind=0)
    yield Fixture(reduce=1)
    yield Fixture(side=1)
    yield Fixture(pos=0)
    yield Fixture(pos=20,side=1)
    yield Fixture(pos=-50,quantity=25)
    yield Fixture(pos=-50,quantity=26)
    yield Fixture(pos=-50,quantity=26,privileged=1,stale=1)
    yield Fixture(pos=-50,quantity=26,stale=1)
    yield Fixture(aggregate=MAX,bid=HI)
    yield Fixture(aggregate=MAX,price=1,oracle=1,cash=HI,pos=1)
    yield Fixture(aggregate=0,bid=0,old_pos=-2)
    yield Fixture(aggregate=0,present=-1,pos=1,cap=MAX,side=1,oracle=1)
    yield Fixture(tier2=10)
    yield Fixture(tier2=10,cap2=3000000)
    yield Fixture(tier2=10,cap2=3000000,leverage=11)
    yield Fixture(tier2=10,cap2=3000000,leverage=26)
    yield Fixture(kind=0,extra=-100000,fee=0.002,price=60000)
    yield Fixture(kind=0,price=200000,cash=1200000)
    yield Fixture(kind=0,price=52500,cash=1019000)
    yield Fixture(kind=0,price=50700,cash=1014000)
    yield Fixture(kind=0,price=50900,cash=1020001)
    yield Fixture(kind=0,price=50900,cash=1010000)
    yield Fixture(kind=0,price=60000,cash=1150000)
    yield Fixture(kind=0,price=50001,cash=1050000,fee=0.07)
    yield Fixture(isolated=1,raw=900000)
    yield Fixture(isolated=1,raw=HI,pos=1)
    yield Fixture(peer=50,isolated=1)
    yield Fixture(peer=50,isolated=1,price=90000)
    yield Fixture(peer=50,privileged=1,asset=10001)
    yield Fixture(pos=2,cash=HI,kind=0)
    yield Fixture(extra=HI,kind=0)
    yield Fixture(pos=1,side=1,cash=0,kind=0,price=1,oracle=HI)
    for key in (0,1,10000,10001):
        for side in (0,1):
            for lev in (-2,-1,1,7,10,40):
                for mode in (0,1):
                    for present in (-1,0,1):
                        for kind,reduce in ((0,0),(1,0),(1,1)):
                            yield Fixture(asset=key,side=side,leverage=lev,isolated=mode,present=present,
                                          kind=kind,reduce=reduce,stale=key%2,peer=5 if key>=10000 else 0)
    for mode in (0,1):
        for sign in (-1,1):
            for equity in (-1,0,13332,13333,13334,19999,20000,20001,99999,100000,100001,200000):
                for adverse in (0,666,667,1000,1001,4999,5000,5001,5188,10000,49999):
                    for fee in (-0.002,0.,0.00035):
                        base=equity-sign*1000000
                        yield Fixture(kind=0,pos=sign*20,side=int(sign>0),cash=base if not mode else 400000,
                                      isolated=mode,raw=base,price=50000-sign*adverse,fee=fee)
    for tier2 in (5,10):
        for mode in (0,1):
            for equity in (13333,20000,32000,45000,48000,60000):
                for deduction in (1,16000,40000):
                    for price in (51000,51700,52000,55000):
                        yield Fixture(price=price,kind=0,tier2=tier2,deduction=deduction,isolated=mode,
                                      cash=1000000+equity,raw=1000000+equity)
    rng=random.Random(0x447fe90)
    pick=rng.choice
    for _ in range(2300):
        pos=pick([-1,1])*pick([0,1,20,50,1000,50000])
        oracle=pick([1,50000,4321,10**9,rng.randint(1,1000000)])
        cash=pick([0,1,HI,-LIMIT,10**10,rng.randint(-1000,10**7)-oracle*pos])
        lev=pick([-1,1,3,5,7,10,17,20,25,50])
        yield Fixture(asset=pick([0,1,10000,10001]),side=pick([0,1]),kind=pick([0,1,1]),
                      reduce=pick([0,0,0,1]),price=pick([1,oracle,10**8,HI,rng.randint(1,oracle*2)]),
                      oracle=oracle,quantity=pick([1,25,1000,HI]),pos=pos,leverage=lev,
                      isolated=pick([0,1]),raw=pick([0,HI,-LIMIT,cash,10**8-oracle*pos]),cash=cash,
                      tier=pick([1,3,15,25,50,255]),tier2=pick([0,1,5,10]),cap=pick([-1,0,50000000,HI,MAX]),
                      threshold=pick([1,1000000,10**9]),cap2=pick([-1,0,1000000,HI]),
                      old_mark=pick([1,10000,HI]),bid=pick([0,1000000,HI]),ask=pick([0,2000000,HI]),
                      bids=pick([0,1,50,HI]),asks=pick([0,1,100,HI]),old_pos=pick([0,1,-30,pos]),
                      old_lev=pick([1,5,13]),aggregate=pick([0,100000,10**7,HI,MAX]),present=pick([-1,0,1,1,1]),
                      fee=pick([0.,-0.0002,0.0003,0.07]),extra=pick([0,-1000,500000,10**7]),
                      stale=pick([0,0,1]),privileged=pick([0,0,0,1]),peer=pick([0,0,0,-5,30]),max_lev=pick([1,4,20]))

def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    logs=Counter()
    for i,f in enumerate(tasks):
        try:
            replies.append(cpu.probe(f))
            logs.update(hex(pc) for pc in cpu.logs)
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-9:]])
            raise
    raw="".join(row+"\n" for row in replies).encode()
    (OUT/"perp.target").write_bytes(raw)
    counts=Counter("capped" if a!=b else "equal" if a!="0" else "zero" for a,b in (v.split() for v in replies))
    print(hex(MAIN),len(tasks),dict(counts),dict(logs),flush=True)
    seen=set(cpu.cache)
    require(REAL<=seen,f"unreached helpers {list(map(hex,REAL-seen))}")
    functions={}
    for addr in sorted(REAL|{MAIN}):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    stats=dict(statuses=dict(counts),logs=dict(logs),sha256=digest(raw),steps=cpu.steps,fixtures=len(tasks))
    return dict(sha256=TARGET,inputs=digest(inputs),paths={hex(MAIN):stats},functions=functions),{"perp":replies}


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



def combined(image):
    cpu=Replay(image)
    cpu.real=REAL|ar.REAL|{MAIN}
    rows=[]
    tasks=[replace(f,fee=0.,extra=0) for f in cases() if f.kind==1 and f.quantity<HI]
    for n in (1,50,196,197,362,363,420,421):
        for sign in (1,-1):
            tasks.append(Fixture(quantity=n,pos=20*sign))
    for i,f in enumerate(tasks):
        try:
            rows.append(cpu.probe(f,True))
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-9:]])
            raise
    raw="".join(v+"\n" for v in rows).encode()
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"combined.inputs").write_bytes(inputs)
    (OUT/"combined.target").write_bytes(raw)
    counts=Counter(hex(int(row.split()[0])) for row in rows)
    print(hex(ar.MAIN),len(tasks),dict(counts),flush=True)
    return dict(counts=dict(counts),sha256=digest(raw),inputs=digest(inputs),fixtures=len(tasks),steps=cpu.steps),rows


def bindings(image):
    relative=image.relative()
    require(all(relative[s]==v for s,v in SLOTS.items()),"trade slots")
    require(blob(image,0x4553c0,16)==bytes(16),"matching kind")
    require(struct.unpack("<d",blob(image,0x459ba0,8))[0]==1e-15,"unit threshold")
    sites=[
        (0x44875a0,0x4487623,0x64e5b20),
        (0x23f5460,0x23f570c,0x64e5b20),(0x23f5460,0x23f57f0,0x64e5b20),
        (0x5911dd0,0x59120c8,0x64e5b20),(0x5911dd0,0x59121aa,0x64e5b20),
        (0x5912740,0x5912a38,0x64e5b20),(0x5912740,0x5912b1a,0x64e5b20),
        (MAIN,0x447fee5,0x4716be0),(MAIN,0x447ff1a,0x64e7b48),(MAIN,0x447ff23,0x64e5ae8),
        (MAIN,0x447ff66,0x64e6dc0),(MAIN,0x447ff7b,0x64e9500),(MAIN,0x447ff91,0x64e94f8),
        (MAIN,0x4480139,0x47171f0),(MAIN,0x44802b8,0x64e94f8),(MAIN,0x4480322,0x64e6d20),
        (MAIN,0x44806ef,0x64e8bb0),(MAIN,0x4480765,0x64e8bb0),(MAIN,0x44807b9,0x64e0058),
        (MAIN,0x4480832,0x64e8bb0),(MAIN,0x4480895,0x64e0058),(MAIN,0x4480904,0x64eaac8),
        (MAIN,0x44809c2,0x4716be0),(MAIN,0x4480a5a,0x455cb20),(MAIN,0x4480aba,0x420adb0),
        (MAIN,0x4480b0a,0x47171f0),(MAIN,0x4480c14,0x64e8b38),
        (0x3beb980,0x3bebbaf,0x64e95d8),(0x3beb700,0x3beb7cf,0x64e6d20),
        (0x3beb700,0x3beb901,0x64e95d8),(0x448b800,0x448b8aa,0x64e8ba8),
        (0x448b800,0x448b8f9,0x64e9508),(0x4483920,0x4483941,0x64e5ae8),
    ]
    edges=[]
    for parent,pc,dest in sites:
        n=5 if dest in REAL else 6
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(relative[dest] if n==6 else dest)])
    return dict(edges=edges,rest=ar.bindings(image))


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    for pc,i,old,new in [
        (0x447ff43,9,0,1),(0x448006b,3,0x29,1),(0x4480074,0,1,0x29),
        (0x4480292,0,0x29,1),(0x448033b,18,1,2),
        (0x4480433,18,0x5c,0x58),(0x4480445,0,0x29,1),
        (0x4480455,18,0x5c,0x58),(0x44804a4,4,0x5e,0x59),
        (0x4480558,18,0x59,0x58),(0x44805d8,0,0x29,1),
        (0x44805e9,18,1,0x29),(0x44805f5,25,0x29,1),
        (0x448060b,0,1,0x29),(0x4480701,20,0x8e,0x8f),
        (0x448072f,24,0x58,0x5c),(0x448075c,24,1,2),
        (0x448079d,24,0x83,0x82),(0x448080c,0,0x58,0x5c),
        (0x4480829,20,3,2),(0x448084f,20,0x49,0x89),
        (0x448087c,20,0x73,0x72),(0x44808af,20,0x5d,0x5f),
        (0x4480c04,6,0x76,0x72),(0x4480c4f,0,0x29,1),
        (0x4480c62,0,0x43,0x42),(0x4480c68,0,0x44,0x45),
        (0x38b52d3,15,0x77,0x73),(0x4483a8c,0,1,0x31),(0x4483b41,0,0x29,1),
    ]:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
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
    result["combined"],expected["combined"]=combined(image)
    result["rust"]=compare(expected)
    result["mutations"]=controls(image,expected)
    print(TARGET,len(expected["perp"]),"limit pairs,",len(expected["combined"]),"resting decisions and ledgers,",
          len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
