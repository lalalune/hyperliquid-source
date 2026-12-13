"""RE-010. Resting perpetual risk and open-order margin on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-order-ids"/"verify.py"
spec=importlib.util.spec_from_file_location("allocation",SOURCE)
ap=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ap
spec.loader.exec_module(ap)
an=ap.an
p,x,ROOT,WORK,OUT=an.p,an.x,an.ROOT,an.WORK,an.WORK/"perp-rest-risk"
require,digest,blob,put=an.require,an.digest,an.blob,an.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==an.TARGET,"node #115")
STATE,ARG,USER,ROWS,RESULT,EVENTS=an.STATE,an.ARG,an.USER,an.ROWS,an.RESULT,an.EVENTS
LIMIT,MAX=ap.LIMIT,ap.MAX
MAIN=0x44875a0
SLOTS={0x64887a0:0x450150,0x64e6350:0x3edd8e0,0x64df480:0x6355830,
       0x64e5b20:0x447fe90,0x64e6dc0:0x3c43150,0x64e4ea8:0x4524e40}
REAL={0x3ddd030,0x3ec8f90,0x3edd8e0,0x43bd550,0x4716be0,0x35be560,0x455cb20,0x420adb0,0x3c43150,0x4483bb0,
      0x4717440,0x45927a0,0x3ee6af0,0x47172c0,0x3ed64a0,0x3ec5ea0}
CH,META,PRICES,ACCOUNT,POSITIONS,TABLES,TIERS,INDEX,USERS,ASSET_CTRL,ENTRY = [
    STATE+i for i in (0x6000,0x6800,0x6900,0x6a00,0x7000,0x7500,0x7900,0x7a00,0x7c00,0x7e00,0x8000)]
ADDRESS=bytes(range(20))
HI=LIMIT-1
SEEDS=(123,987)


@dataclass(frozen=True)
class Fixture:
    asset:int=0
    side:int=0
    reduce:int=0
    quantity:int=1000
    requested:int=1000
    price:int=50000
    oracle:int=50000
    first:int=1000
    second:int=2000
    pos:int=-20
    leverage:int=10
    tier:int=25
    old_mark:int=48000
    bid:int=1200000
    ask:int=1800000
    bids:int=25
    asks:int=40
    old_pos:int=5
    old_lev:int=15
    aggregate:int=300000
    present:int=1

    def line(self):
        return " ".join(map(str,vars(self).values()))


def hash_map(m,owner,values,control,hashed):
    count=int(hashed is not None)
    put(m,owner,2,values,count,control,15,14-count,count,*SEEDS)
    tags=bytearray([255]*16)
    if count:
        slot=hashed&15
        tags[slot]=hashed>>57
        m.write(control-8*(slot+1),8,0)
    m.put_bytes(control,tags*2)


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        m=self.memory
        m.statics.update(SLOTS)
        m.statics.update({0x64fdaf8:0,0x64fda80:0,0x64fda88:0,0x64df750:0x64df750})
        m.put_bytes(USER,ADDRESS)
        args={x.RDI:SEEDS[0],x.RSI:SEEDS[1]}
        self.user_hash=self.run(0x4717440,{**args,x.RDX:USER})
        self.keys={k:self.run(0x47172c0,{**args,x.RDX:k}) for k in (0,1,10000,10001)}
        self.slots={0x447fe90:self.limits,0x4524e40:self.log,0x6355830:self.alloc,0x64df750:self.fill}

    def alloc(self,c):
        c.regs[x.RAX]=self.top
        self.top+=(c.regs[x.RDI]+15)&-16
        require(self.top<=STATE+0xa000,"allocator")

    def fill(self,c):
        dst,value,n=(c.regs[k] for k in (x.RDI,x.RSI,x.RDX))
        self.memory.put_bytes(dst,bytes([value&255])*n)
        c.regs[x.RAX]=dst

    def step(self,row):
        # The only seed consumer here is the initial hash state on a new user.
        if row.va==0x4483cc6:
            require(self.read_code(0x4483ccd,11)==bytes.fromhex("64807d10000f8476060000"),"TLS guard")
            super().step(row)
            return 0x4483cd8
        if row.va==0x4483d1e:
            require(self.read_code(0x4483d26,10)==bytes.fromhex("640f1045006448ff4500"),"TLS load")
            super().step(row)
            self.xmm[0]=SEEDS[0]+(SEEDS[1]<<64)
            return 0x4483d30
        return super().step(row)

    def log(self,c):
        require(c.regs[x.RDI]==0,"overflow selector")
        self.logs.append(c.regs[x.RSI])

    def limits(self,c):
        f,m,r=self.f,self.memory,self.regs
        require(r[x.RDI]==CH and r[x.RSI]==f.asset and m.bytes_at(r[x.RDX],20)==ADDRESS,"account")
        require(r[x.RCX]==f.side and r[x.R8]==f.price,"side and limit")
        require(m.read(r[x.R9],2)==1+(f.reduce<<8) and m.read(r[x.R9]+8,8)==f.quantity,"type and lots")
        require(m.read(r[x.RSP],8)==0 and self.xmm[0]==0,"fee inputs")
        r[x.RAX]=f.first
        r[x.RDX]=f.second
        self.keep_rdx=True
        self.called+=1

    def probe(self,f):
        m=self.memory
        self.called=0
        self.logs=[]
        self.f=f
        self.top=STATE+0x8400
        m.reset(0xa000)
        m.put_bytes(STATE,bytes(0x8400))
        key=f.asset
        dex,local=divmod(key,10000)
        put(m,CH,2,META,2)
        put(m,CH+0x50,dex)
        put(m,CH+0x148,2,PRICES,2)
        put(m,PRICES+96*local+32,f.oracle)
        m.write(META+32*local+0x18,4,50)
        put(m,CH+0x30,LIMIT,TABLES,0,1)
        m.write(TABLES+0x2f6,2,1)
        m.write(TABLES+0x2c8,4,50)
        put(m,TABLES+0x18,1,TIERS,0,int(f.tier>=0))
        m.write(TIERS+8+0x18,1,f.tier)
        put(m,CH+0x60,1,ACCOUNT,int(f.leverage!=-2))
        m.put_bytes(ACCOUNT+0x80,ADDRESS)
        found=int(f.leverage>=0)
        if local:
            put(m,ACCOUNT,LIMIT,POSITIONS if found else 0,0,found)
            m.write(POSITIONS+0x322,2,found)
            put(m,POSITIONS+0x2c8,key)
            put(m,POSITIONS,(f.leverage<<32),0,f.pos)
        else:
            put(m,ACCOUNT,2,POSITIONS,1,found)
            put(m,POSITIONS+72,key,(f.leverage<<32),0,f.pos)
        hash_map(m,CH+0xa8,INDEX,USERS,self.user_hash if f.present>=0 else None)
        m.put_bytes(INDEX+0x58,ADDRESS)
        hash_map(m,INDEX,ENTRY,ASSET_CTRL,self.keys[key] if f.present>0 else None)
        put(m,INDEX+0x48,f.aggregate if f.present>0 else 0)
        if f.present>0:
            put(m,ENTRY,f.old_mark,f.bid,f.ask,f.bids,f.asks,f.old_pos,f.old_lev,self.keys[key],key)
        put(m,ARG,f.quantity,f.requested,f.price)
        m.put_bytes(ARG+24,ADDRESS+bytes([f.side,f.reduce]))
        result=self.run(MAIN,{x.RDI:RESULT,x.RSI:CH,x.RDX:key,x.RCX:ARG})
        require(result==RESULT and self.called==1,"return")
        count=m.read(INDEX+16,8)
        ptr=m.read(INDEX+8,8)
        if count:
            require(m.read(ptr+64,8)==key and count==1,"index key")
        fields=[m.read(ptr+i,8) for i in range(0,48,8)]+[m.read(ptr+48,4)] if count else [0]*7
        return " ".join(map(str,[m.read(RESULT,8),m.read(CH+0xb8,8),m.read(INDEX+0x48,8),count,*fields,*self.logs]))


def cases():
    yield Fixture()
    yield Fixture(first=999)
    yield Fixture(first=998,second=999)
    yield Fixture(reduce=1,price=51000)
    yield Fixture(reduce=1,first=999,price=51000,second=1000)
    yield Fixture(oracle=100000,first=500,side=1)
    yield Fixture(oracle=100000,first=499,second=500)
    yield Fixture(oracle=100000,first=499,second=499)
    yield Fixture(first=MAX,second=MAX)
    yield Fixture(oracle=1,price=HI-1,quantity=1,requested=1,first=HI-1)
    yield Fixture(oracle=1,price=HI,quantity=1,requested=1,first=HI)
    yield Fixture(present=0,requested=2000,reduce=1)
    yield Fixture(present=-1,leverage=-1,tier=40,asset=1)
    yield Fixture(present=-1,leverage=-2,tier=-1)
    yield Fixture(asset=10001,side=1,pos=29,leverage=13)
    yield Fixture(pos=-32,leverage=-1,tier=5,asset=10000)
    yield Fixture(aggregate=MAX,bid=HI,bids=HI)
    yield Fixture(aggregate=0,old_lev=1,old_pos=0,ask=HI,asks=1,leverage=100,price=1,oracle=1)
    yield Fixture(aggregate=MAX,bid=HI-4,bids=1,old_lev=1)
    yield Fixture(first=1,second=2,reduce=1,quantity=1,requested=HI,price=2,present=0)
    yield Fixture(aggregate=123,bid=1000,bids=100,ask=42000,asks=420,old_pos=15,
                  pos=20,old_mark=90,old_lev=2,leverage=3,price=83,oracle=90,side=1)
    yield Fixture(aggregate=1,bid=500000,bids=30,ask=1200,asks=10,
                  old_pos=-4,pos=-7,old_mark=31000,old_lev=3,leverage=10)
    for key in (0,1,10000,10001):
        for side in (0,1):
            for lev in (-2,-1,1,7,40):
                for tier in (-1,1,19,20,21,255):
                    for present in (-1,0,1):
                        yield Fixture(asset=key,side=side,tier=tier,leverage=lev,present=present)
    for reduce in (0,1):
        for price in (1,2,50000,100000,HI-1,HI):
            for oracle in (1,50000,HI):
                for qty in (1,1000):
                    for cap in (0,1,qty-1,qty,qty+1,HI//oracle,MAX):
                        yield Fixture(price=price,oracle=oracle,quantity=qty,requested=qty,
                                      first=cap,second=qty,reduce=reduce)
    rng=random.Random(0x44875a0)
    pick=rng.choice
    def number():
        return pick([0,1,42,99999,2**32-1,2**32,HI-1,HI,rng.randint(0,HI)])
    def position():
        return pick([-1,1])*pick([0,1,20,20000,2**31,HI,rng.randint(1,10000)])
    for _ in range(1750):
        qty=pick([1,2,1000,10000,10**9])
        price=pick([1,123,50000,10**9])
        oracle=pick([1,50000,price,10**8])
        first=pick([qty,qty+1,qty-1,10000,number()])
        reduce=pick([0,1])
        yield Fixture(asset=pick([0,1,10000,10001]),side=pick([0,1]),reduce=reduce,quantity=qty,
                      requested=qty if not reduce else pick([qty,qty+1,2*qty,10**12]),
                      price=price,oracle=oracle,first=first,second=pick([qty,first,first+1 if first<MAX else MAX,number()]),
                      pos=position(),leverage=pick([-2,-1,1,3,5,7,15,25,50]),
                      tier=pick([-1,1,9,25]),old_mark=pick([1,100,10000,50000,HI]),
                      bid=number(),ask=number(),bids=number(),asks=number(),old_pos=position(),
                      old_lev=pick([1,5,7,20]),aggregate=pick([MAX,0,number()]),
                      present=pick([-1,0,1,1,1,1]))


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
            print(i,f,[hex(a) for a in list(cpu.cache)[-9:]])
            raise
    raw="".join(row+"\n" for row in replies).encode()
    (OUT/"rest.target").write_bytes(raw)
    counts=Counter(hex(int(row.split()[0])) for row in replies)
    logs=Counter(hex(int(pc)) for row in replies for pc in row.split()[11:])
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


MATCH_SOURCE=HERE.parent/"RE-010-node115-exchange-perp-match-entry"/"verify.py"
match_spec=importlib.util.spec_from_file_location("match_entry",MATCH_SOURCE)
aq=importlib.util.module_from_spec(match_spec)
sys.modules[match_spec.name]=aq
match_spec.loader.exec_module(aq)


class Rejected(aq.Replay):
    def __init__(self,image):
        super().__init__(image)
        self.real=self.real|{MAIN}
        self.memory.statics.update({0x64e5ad8:MAIN,0x64e5b20:0x447fe90})
        self.slots[0x447fe90]=self.reject

    def reject(self,c):
        r=c.regs
        require(r[x.RDI]==self.ch and r[x.RSI]==self.f.asset,"rest DEX")
        require(c.memory.read(r[x.R9],2)==1 and c.memory.read(r[x.R9]+8,8)==1000,"rest amount")
        r[x.RAX]=0
        r[x.RDX]=self.second
        self.keep_rdx=True

    def step(self,row):
        if row.va==aq.PATHS[self.entry][-1]:
            return x.Machine.step(self,row)
        return super().step(row)


def callers(image):
    expected=None
    raw_inputs=[]
    rows=[]
    for entry in aq.PATHS:
        cpu=Rejected(image)
        replies=[]
        for asset in (0,1,10000,10001):
            for side in (0,1):
                for oid in (0,777,MAX-1,MAX):
                    for second in (999,1000):
                        cpu.second=second
                        f=aq.Fixture(asset=asset,side=side,oid=oid)
                        observed=cpu.probe(entry,f).split()
                        require(cpu.stage==2 and observed[2] in (str(LIMIT+3),str(LIMIT+4)),"late failure")
                        replies.append(" ".join(observed[2:6]))
                        if expected is None:
                            raw_inputs.append(f"{asset} {side} {oid} {second}")
        if expected is not None:
            require(expected==replies,"rejection layouts")
        else:
            expected=replies
        body="".join(v+"\n" for v in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(body)
        rows.append(dict(entry=hex(entry),sha256=digest(body),count=len(replies),steps=cpu.steps))
    values="".join(v+"\n" for v in raw_inputs).encode()
    (OUT/"rejected.inputs").write_bytes(values)
    return dict(paths=rows,inputs=digest(values)),expected


def bindings(image):
    result=aq.bindings(image)
    relative=image.relative()
    require(all(relative[s]==dest for s,dest in SLOTS.items()),"risk slots")
    require(blob(image,0x450150,16)==bytes([255])*16,"empty controls")
    sites=[
        (MAIN,0x4487623,0x64e5b20),(MAIN,0x44876b7,0x4716be0),
        (MAIN,0x4487708,0x35be560),(MAIN,0x4487767,0x455cb20),
        (MAIN,0x44877b9,0x420adb0),(MAIN,0x4487834,0x4483bb0),
        (0x420adb0,0x420ae0c,0x64e6dc0),
        (0x4483bb0,0x4483c1c,0x4717440),(0x4483bb0,0x4483c61,0x3ee6af0),
        (0x4483bb0,0x4483d51,0x3ec8f90),(0x4483bb0,0x4483d95,0x47172c0),
        (0x4483bb0,0x4483da8,0x3ed64a0),(0x4483bb0,0x4483e11,0x3ec5ea0),
        (0x4483bb0,0x4484118,0x64e4ea8),(0x4483bb0,0x448418a,0x64e4ea8),
        (0x4483bb0,0x44841fd,0x64e4ea8),(0x4483bb0,0x4484239,0x64e4ea8),
    ]
    edges=[]
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(SLOTS.get(dest,dest))])
    result.update(rest_edges=edges)
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    for pc,i,old,new in [
        (0x4487682,3,0x93,0x97),(0x4487746,4,0x93,0x97),
        (0x4487759,1,6,5),(0x448783c,0,29,28),(0x4487895,2,5,6),
        (0x4487738,9,0x97,0x93),(0x4487874,5,0x83,0x87),
        (0x44878ad,6,0x83,0x87),(0x420aee7,12,20,19),
        (0x420af06,13,3,4),(0x4483e87,0,0x4e,0x4f),
        (0x4483f42,20,0x42,0x43),(0x4483f49,20,0x47,0x46),
        (0x4483fae,0,0x45,0x44),(0x4484157,20,0x47,0x46),
        (0x44840f9,0,0x01,0x29),(0x4484102,0,0x29,0x01),
        (0x4484259,16,0x29,0x01),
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
    result["callers"],expected["rejected"]=callers(image)
    result["rust"]=compare(expected)
    result["mutations"]=controls(image,expected)
    n=sum(v["count"] for v in result["callers"]["paths"])
    print(TARGET,len(expected["perp"]),"risk and ledger matches,",n,"caller matches,",
          len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
