"""RE-010. Ordinary perpetual match and resting entry on node #115."""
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
p,x,ROOT,WORK,OUT=an.p,an.x,an.ROOT,an.WORK,an.WORK/"perp-match-entry"
require,digest,blob,put=an.require,an.digest,an.blob,an.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==an.TARGET,"node #115")
STATE,ARG,USER,ROWS,RESULT,EVENTS=an.STATE,an.ARG,an.USER,an.ROWS,an.RESULT,an.EVENTS
LIMIT,MAX=ap.LIMIT,ap.MAX
SLOTS={0x64e5a70:0x4488e00,0x64e78b0:0x38bb170,0x64e6dc0:0x3c43150,0x64e0f70:0x15ed960,
       0x64e0f78:0x162a9a0,0x64e0aa0:0x16290d0,0x64e71a8:0x64fd9b0,0x64e5ae8:0x421a520}
PATHS={0x23ea310:(0x23ecefd,0x23edf88,0x23ecf75,0x23ee00b),
       0x58fc770:(0x5902edc,0x5903cfb,0x5902f5b,0x5903d7b),
       0x5900070:(0x590ac3c,0x590ba5b,0x590acbb,0x590badb)}
REAL={0x51e1590,0x51dc470,0x243a3b0,0x2447f90,0x2d55a60,0x4da39a0,0x262dea0,0x4e199f0,0x276d060,0x5b00ee0,
      0x22bc320,0x2444c50,0x2a82220,0x242c100,0x5949730,0x5345a40,0x5242320,
      0x5495210,0x5495680,0x5957f70,0x2a8a770,0x4ef4480,0x4551d60,0x4716cc0,
      0x4488e00,0x38bb170,0x3c43150,0x15ed960,0x162a9a0,0x16290d0,0x421a520}
SLAB,TABLES,TIERS,MODE,SPOT,BANDS = [STATE+i for i in (0xc000,0xc500,0xc900,0xca00,0xcb00,0xcc00)]


@dataclass(frozen=True)
class Fixture(ap.Fixture):
    now:int=2100
    lots:int=1000
    mark:int=50000
    oracle:int=50000
    override:int=0
    seconds:int=1500
    ns:int=0
    flagged:int=0
    leverage:int=-1
    normal:int=-1
    primary:int=-1
    secondary:int=-1
    count:int=0
    perp:int=0
    spot:int=0
    other:int=0
    privileged:int=0


class Replay(ap.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|REAL
        self.memory.statics.update(SLOTS)
        self.memory.statics.update({0x64fd9f0:0,0x64fd9a8:0,0x64fdad0:0,0x64fdad8:0,0x64fd9b0:0,
                                    0x64fd9b8:0,0x64f01d8:0})
        self.slots[0x4524e40]=lambda c:self.logs.append(c.regs[x.RSI])

    def run(self,entry,args,stack):
        if self.f.privileged:
            self.user=bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a")
            self.memory.put_bytes(USER,self.user)
            self.memory.put_bytes(an.ACCOUNT+0x80,self.user)
        return super().run(entry,args,stack)

    def setup(self):
        m=self.memory
        f=self.f
        self.logs=[]
        self.at=None
        self.value=0
        self.stage=0
        m.put_bytes(SLAB,bytes(0x1200))
        shift=an.PATHS[self.entry][0]
        core=STATE+shift
        put(m,core+0x968,1,MODE,1)
        put(m,MODE+8+0x20,f.count)
        m.put_bytes(MODE+0x48,self.user)
        ch=self.ch
        other=an.DEX+(int(not f.asset//10000))*0x510
        put(m,other+0x60,1,an.ACCOUNT+0x100,1)
        m.put_bytes(an.ACCOUNT+0x180,self.user)
        put(m,an.ACCOUNT+0x50,f.perp,f.other)
        put(m,STATE+0x3f0,1,SPOT,1)
        m.put_bytes(SPOT+0x58,self.user)
        put(m,SPOT+0x40,f.spot,f.other)
        local=f.asset%10000
        at=an.META+local*32
        m.write(at+0x18,4,50)
        m.write(at+0x1c,1,f.flagged)
        put(m,ch+0x30,LIMIT,TABLES,0,1)
        m.write(TABLES+0x2f6,2,1)
        m.write(TABLES+0x2c8,4,50)
        put(m,TABLES+0x18,1,TIERS,0,int(f.leverage>=0))
        m.write(TIERS+8+0x18,1,f.leverage)
        row=ap.PRICES+96*local
        put(m,row,f.mark)
        put(m,row+32,f.oracle)
        put(m,row+64,f.override)
        put(m,row+80,0xf6401a|(f.seconds<<32),f.ns)
        for i,v in enumerate((f.normal,f.primary,f.secondary)):
            owner=ch+0x318+i*32
            ptr=BANDS+i*0x100
            bits=struct.unpack("<Q",struct.pack("<d",v/10000))[0]
            if local:
                put(m,owner,LIMIT,ptr if v>=0 else 0,0,int(v>=0))
                m.write(ptr+0xba,2,int(v>=0))
                put(m,ptr+8,f.asset)
                put(m,ptr+0x60,bits)
            else:
                put(m,owner,2,ptr,1,int(v>=0))
                put(m,ptr+16,f.asset,bits)
        put(m,an.BOOK+0x80,2,SLAB,2)
        for i,v in enumerate((f.bid,f.ask)):
            if v:
                level=an.LEVELS+i*0x700
                put(m,level if local else level+8,1,i)
                put(m,SLAB+i*0x110+0xe0,1)
                m.put_bytes(SLAB+i*0x110+0xf8,bytes([21])*20)

    def step_vector(self,row,op):
        if row.va==0x4489276:
            require(self.read_code(row.va,4)==bytes.fromhex("f20f2ac8"),"tier cast")
            self.set_low(1,x.to_bits(float(self.regs[x.RAX]&0xffffffff)))
            return
        super().step_vector(row,op)

    def step(self,row):
        m=self.memory
        r=self.regs
        match,rest,cross,insert=PATHS[self.entry]
        if row.va==self.ins:
            self.setup()
        if row.va==ap.PATHS[self.entry][0]:
            self.oid=m.read(r[x.RSP]+ap.PATHS[self.entry][1]+0x58,8)
            return x.Machine.step(self,row)
        if row.va in (match,rest):
            require(r[x.RDI]==self.ch and r[x.RDX]==self.f.asset and r[x.RCX]&255==self.f.side,"price gate")
            self.stage=1 if row.va==match else 2
            self.value=r[x.R8]
        if row.va in (cross,insert):
            if row.va==cross:
                require(r[x.RDX]==SLAB+(1-self.f.side)*0x110,"head")
                require(m.read(r[x.R8]+0x50,8)==self.value,"cross price")
                qty=r[x.R9]
                requested=m.read(r[x.RSP]+(0xa0 if self.entry==0x23ea310 else 0x28),8)
            else:
                require(m.read(r[x.RCX]+16,8)==self.value,"rest price")
                qty=m.read(r[x.RCX],8)
                requested=m.read(r[x.RCX]+8,8)
                require(m.bytes_at(r[x.RCX]+24,20)==self.user,"rest user")
                require(m.read(r[x.RCX]+44,2)==self.f.side+256*self.f.reduce,"rest side and reduce")
            self.reply=[0,m.read(STATE+0x38,8),self.oid,0,qty,requested]
            raise an.Boundary
        return super().step(row)

    def probe(self,entry,f):
        super().probe(entry,f)
        if self.reply[0]:
            self.reply=self.reply[:4]+[0,0]
        return " ".join(map(str,[self.stage,self.value,*self.reply]))


def cases():
    yield Fixture(ask=50000)
    yield Fixture(ask=50000,mark=35000)
    yield Fixture()
    yield Fixture(mark=35000)
    yield Fixture(count=1000,mark=35000)
    yield Fixture(count=1000,perp=500000000)
    yield Fixture(count=1000,spot=500000000)
    yield Fixture(asset=10001,count=1001,perp=500000000,spot=500000000)
    yield Fixture(count=1000,perp=1000000000,reduce=1,pos=-1500)
    yield Fixture(ask=50000,asset=1,flagged=1,secondary=50)
    yield Fixture(ask=45000,price=55000,mark=45000,normal=0,count=6000)
    yield Fixture(ask=50001,price=50000,normal=0)
    yield Fixture(ask=50000,now=1560,override=35000)
    yield Fixture(ask=50000,now=1560,nanos=1,override=35000)
    yield Fixture(asset=10000,ask=50000,now=3300,override=35000)
    yield Fixture(asset=10000,ask=50000,now=3300,nanos=1,override=35000)
    yield Fixture(asset=1,flagged=1,price=50001,mark=20000,oracle=50000)
    yield Fixture(asset=1,flagged=1,price=50001,mark=16000,oracle=50000)
    yield Fixture(normal=1,mark=49000)
    yield Fixture(mark=40000,leverage=5)
    yield Fixture(mark=45000,leverage=10)
    yield Fixture(asset=10000,mark=35000,oracle=50000)
    yield Fixture(price=60000,ask=50000,normal=0,asset=1)
    yield Fixture(count=1000,privileged=1)
    yield Fixture(count=1000,other=MAX)
    yield Fixture(ask=49000,side=1,bid=48000,price=49000)
    yield Fixture(ask=52000,side=1,bid=51000,price=48000)
    yield Fixture(ask=48000,price=48001,mark=40000,leverage=5)
    yield Fixture(ask=50000,tif=1,price=51000,mark=30000,oid=MAX-1)
    yield Fixture(tif=0,price=51000,mark=30000,oid=MAX)
    yield Fixture(count=1000,tag=255,reduce=1,pos=-1000)
    for key in (0,1,10000,10001):
        for side in (0,1):
            for lev in (-1,1,5,6,10,25,255):
                bound=1.0/max(5,lev)
                for diff in (-1,0,1):
                    price=int(50000*(1+bound*(1-2*side)))+diff
                    yield Fixture(asset=key,side=side,price=price,leverage=lev)
            for cutoff in (60 if key<10000 else 1800,):
                for delta in (-1,0,1):
                    for now_ns in (0,500,501):
                        yield Fixture(asset=key,side=side,override=15000 if side==0 else 80000,
                                      now=1500+cutoff+delta,ns=500,nanos=now_ns)
        for count,value in [(999,0),(1000,0),(1000,499999999),(1000,500000000),
                            (1001,999999999),(1001,1000000000),(4999,MAX),(5000,MAX),
                            (9999,0),(10000,MAX)]:
            for privileged in (0,1):
                yield Fixture(asset=key,privileged=privileged,count=count,perp=value//2,spot=value-value//2)
            yield Fixture(asset=key,count=count,perp=value,other=1,spot=2)
        for flag in (0,1):
            for value in (-1,0,1,1000,2000,5000):
                for side in (0,1):
                    for price in (25000,40000,45000,50000,55000,60000,75000,75001):
                        yield Fixture(asset=key,side=side,flagged=flag,normal=value,
                                      primary=value,secondary=1000,price=price)
    rng=random.Random(0x4488e00)
    pick=rng.choice
    for _ in range(950):
        side=pick([0,1])
        crosses=pick([True,False])
        price=rng.randint(36000,75000)
        diff=pick([0,1,50,2000,5000]) if crosses else -pick([1,40,10000])
        level=price+diff*(2*side-1)
        opposite=level if crosses or pick([0,1]) else 0
        reduce=pick([0,0,1])
        pos=pick([20,900,1000,1200])*(2*side-1) if reduce else 0
        qty=pick([0,1000,1100]) if reduce else 1000
        yield Fixture(asset=pick([0,1,10000,10001]),side=side,price=price,
            tif=pick([1,2,3,4]) if crosses else pick([0,2]),lots=qty,reduce=reduce,pos=pos,
            bid=opposite if side else 0,ask=0 if side else opposite,client=pick([0,1]),
            mark=pick([0,10000,50000,70000,LIMIT-1]),oracle=pick([25000,50000,75000]),
            override=pick([0,0,13000,50000,73000]),seconds=pick([250,300,2040,2100,3000]),
            nanos=pick([0,1,50000]),flagged=pick([0,1]),leverage=pick([-1,5,7,9,11,50,255]),
            normal=pick([-1,0,500,1250,1500,9000]),primary=pick([-1,0,100,2000,4000]),
            secondary=pick([-1,0,100,3000,6000]),count=pick([0,10,999,1000,1001,5000]),
            perp=pick([0,499999999,1000000000]),spot=pick([0,1,500000000]),
            oid=pick([0,123,MAX-2,MAX-1,MAX]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    result=dict(sha256=TARGET,inputs=digest(inputs),paths={})
    expected={}
    seen=set()
    for entry in PATHS:
        cpu=Replay(image)
        replies=[]
        for i,f in enumerate(tasks):
            try:
                replies.append(cpu.probe(entry,f))
            except Exception:
                print(hex(entry),i,f,[hex(a) for a in list(cpu.cache)[-6:]])
                raise
        seen.update(cpu.cache)
        raw="".join(row+"\n" for row in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(raw)
        counts=Counter((row.split()[0]+"/"+hex(int(row.split()[2]))) for row in replies)
        result["paths"][hex(entry)] = dict(statuses=dict(counts),sha256=digest(raw),
                                          steps=cpu.steps,fixtures=len(tasks))
        print(hex(entry),len(tasks),dict(counts),flush=True)
        if "perp" in expected:
            for i,(a,b) in enumerate(zip(expected["perp"],replies,strict=True)):
                require(a==b,f"case {i}: layouts differ {a} vs {b}")
        expected["perp"]=replies
    require(REAL<=seen,f"unreached helpers {list(map(hex,REAL-seen))}")
    result["functions"]={}
    for addr in sorted(seen & (cpu.real|PATHS.keys())):
        start,end=image.exact_fde(addr)
        result["functions"][hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    return result,expected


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
    checked=ap.bindings(image)
    slots=image.relative()
    require(all(slots.get(s)==d for s,d in SLOTS.items()),"entry slots")
    require(slots.get(0x64e5ad8)==0x44875a0,"resting risk")
    sites=[
        (0x4488e00,0x4488e41,0x64e78b0),(0x4488e00,0x44890a4,0x64e6dc0),
        (0x38bb170,0x38bb1de,0x64e0f70),(0x38bb170,0x38bb23b,0x64e0f78),
        (0x38bb170,0x38bb2a5,0x64e0aa0),(0x2a82220,0x2a82308,0x64e5ae8),
        (0x5495210,0x549532e,0x64e5ae8),(0x5495680,0x549579e,0x64e5ae8),
    ]
    for entry,iterator,next_level,count,gate,maker in [
        (0x23ea310,0x23ece70,0x262dea0,0x23ede73,0x2a82220,0x23f5460),
        (0x58fc770,0x5902e42,0x4e199f0,0x5903bea,0x5495210,0x5911dd0),
        (0x5900070,0x590aba2,0x4e199f0,0x590b94a,0x5495680,0x5912740),
    ]:
        parent=an.PATHS[entry][-1]
        match,rest,cross,insert=PATHS[entry]
        for pc,dest in [(iterator,next_level),(match,0x64e5a70),(rest,0x64e5a70),
                        (cross,maker),(count,gate),(insert,0x64e5ad8)]:
            sites.append((parent,pc,dest))
    edges=[]
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS or dest==0x64e5ad8 else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(slots[dest] if n==6 else dest)])
    values={hex(v):struct.unpack("<d",blob(image,v,8))[0] for v in (
        0x459718,0x4592f8,0x459490,0x4592d8,0x4592b0,0x458eb0,0x458dc8)}
    require(list(values.values())==[60,1800,0.5,0.2,1,2,-1],"time and width constants")
    checked.update(match_edges=edges,constants=values)
    return checked


def controls(image,expected):
    records=[]
    tasks=list(cases())
    outputs=expected["perp"]
    for entry,equal,match,rest,count,decision,reduce in [
        (0x23ea310,0x23ece90,0x23ecf05,0x23edf90,0x2a8227b,0x2a82523,0x2a822d7),
        (0x58fc770,0x5902e6a,0x5902ee4,0x5903d03,0x54955c1,0x5495567,0x5495301),
        (0x5900070,0x590abca,0x590ac44,0x590ba63,0x5495a31,0x54959d7,0x5495771),
    ]:
        for pc,i,old,new in [
            (equal+1,0,0x95,0x94),(match+1,1,0x84,0x85),(rest+1,3,0x84,0x85),
            (count+3,4,0xe8,0xe9),(decision+2,5,0x42,0x43),(reduce,8,0x74,0x75),
            (0x38bb305,12,0x77,0x73),(0x38bb305,14,0x77,0x73),
            (0x448949e,0,0x83,0x82),(0x4489571,17,0x82,0x83),
            (0x448936c,9,0x82,0x83),(0x44891b9,20,0x83,0x82),
        ]:
            require(blob(image,pc,1)[0]==old, f"mutation source {pc:#x}")
            changed=Replay(image,{pc:new}).probe(entry,tasks[i])
            require(changed!=outputs[i],f"undetected {pc:#x} {changed}")
            records.append(dict(entry=hex(entry),at=hex(pc),index=i,original=old,
                                replacement=new,before=outputs[i],after=changed))
    return records


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = p.load()
    checked = bindings(image)
    result, expected = target(image)
    result.update(checked)
    result["rust"] = compare(expected)
    result["mutations"] = controls(image,expected)
    print(TARGET, sum(v["fixtures"] for v in result["paths"].values()),
          "matches,", len(result["mutations"]), "changes detected")
    path = HERE/"records.json"
    body = json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
