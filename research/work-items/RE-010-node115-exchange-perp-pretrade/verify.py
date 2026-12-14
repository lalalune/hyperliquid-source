"""RE-010. Perpetual limit checks before risk admission in #115."""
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

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent/"RE-010-node115-exchange-perp-orders"/"verify.py"
spec = importlib.util.spec_from_file_location("perp_cases", SOURCE)
p = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = p
spec.loader.exec_module(p)
x, ROOT, WORK, OUT = p.x, p.ROOT, p.WORK, p.WORK/"perp-pretrade"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == p.TARGET, "node #115")
STATE, ARG, USER, ROWS, RESULT = p.STATE, p.ARG, p.USER, p.ROWS, p.RESULT
# Perpetual operation -> layout shift, insertion call site, insertion function.
PATHS = {
    0x23ea310:(0,0x23ea90b,0x23ebea0),
    0x58fc770:(0,0x58fcdce,0x5901dd0),
    0x5900070:(0xb70,0x59006ce,0x5909b30),
}
SLOTS = {0x64e5a90:0x4488820,0x64e4e80:0x44895f0,0x64e5a98:0x44881b0,0x64e5aa0:0x44868f0}
REAL = {v[-1] for v in PATHS.values()} | {
    0x4488820,0x44895f0,0x44881b0,0x4716be0,0x455cb20,0x22f6af0,0x50eb690,0x22f5c80,
    0x50e9be0,0x5138500,0x2389af0,0x2891f50,0x5a01110,
}
LIMIT = p.LIMIT
DEX,META,ACCOUNT,VALUE,HALT,BOOK,LEVELS,EVENTS = [STATE+i for i in (
    0x6000,0x7000,0x7200,0x7400,0x7600,0x7800,0x8000,0x9000)]


@dataclass(frozen=True)
class Fixture:
    asset:int = 0
    side:int = 0
    tif:int = 2
    price:int = 50000
    lots:int = 200
    reduce:int = 0
    pos:int = 0
    bid:int = 0
    ask:int = 0
    priority:int = 0
    priority_alo:int = 0
    decimals:int = 2
    tag:int = 7
    halted:int = 0
    enabled:int = 1
    mode:int = 2
    flag:int = 0
    now:int = 25
    nanos:int = 0
    client:int = 1

    def line(self):
        return " ".join(map(str,vars(self).values()))


def put(m,at,*words):
    for i,v in enumerate(words):
        m.write(at+8*i,8,v)


class Boundary(Exception):
    pass


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real = REAL
        m = self.memory
        m.statics.update(SLOTS)
        m.statics.update({0x64fdaf8:0,0x64fda80:0,0x64fda98:0})

        def drop(c):
            require(m.read(c.regs[x.RDI],2)==0x156,"drop")

        def risk(c):
            out,ch,desc = (c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
            require(ch==self.ch and m.bytes_at(desc+24,20)==self.user,"risk")
            self.reply = [0,m.read(desc,8),m.read(desc+8,8),m.read(desc+16,8)]
            self.reply.extend(m.read(desc+i,1) for i in range(44,49))
            raise Boundary

        self.calls = {0x44e0810:drop}
        self.slots = {0x44868f0:risk}

    def step(self,row):
        m = self.memory
        if row.va==self.ins:
            self.out = self.regs[x.RDI]
            order = self.regs[x.RDX]
            require(m.bytes_at(order+0xc8,20)==self.user,"user")
            self.trace = [m.read(order+0x98,8),self.regs[x.RCX]&0xffffffff,
                          self.regs[x.R8]&0xffffffff,m.read(order+0xdc,1),
                          m.read(order+0xa1,1),m.read(order+0xa2,16) if m.read(order+0xa1,1) else 0]
        elif row.va==self.after:
            at = self.out
            require(m.read(at,8)==LIMIT,"unexpected success")
            reason=m.read(at+8,8)
            self.reply = [reason,m.read(at+16,8) if reason in (LIMIT+1,LIMIT+6) else 0,
                          m.read(at+24,8) if reason==LIMIT+6 else 0]
            raise Boundary
        return super().step(row)

    def probe(self,entry,f):
        m = self.memory
        shift,pc,self.ins = PATHS[entry]
        self.after = pc+5
        self.trace,self.reply = [],[]
        owner=STATE+shift
        m.reset(0x9500)
        m.put_bytes(STATE,bytes(0x9500))
        pdi,local=divmod(f.asset,10000)
        self.user=bytes([f.tag])*20
        m.put_bytes(USER,self.user)
        put(m,STATE+0x60,0xf6401a|(f.now<<32),f.nanos)
        put(m,owner+0x7c0,2,DEX,2)
        m.write(owner+0xa70,1,f.priority_alo)
        m.write(owner+0xb98,2,f.flag|(f.mode<<8))
        ch=self.ch=DEX+pdi*0x510
        put(m,ch,2,META,2)
        put(m,ch+0x50,pdi)
        put(m,ch+0x60,1,ACCOUNT,1)
        put(m,ACCOUNT,1,VALUE,0,1)
        m.put_bytes(ACCOUNT+0x80,self.user)
        put(m,VALUE,f.asset,f.enabled,0,f.pos)
        m.write(META+local*32+0x1d,1,f.decimals)
        if f.halted:
            put(m,ch+0x4c8,HALT,0,1)
            put(m,HALT+8,f.asset)
            m.write(HALT+0x62,2,1)
        put(m,BOOK+0x110,f.asset)
        for i,v in enumerate((f.bid,f.ask)):
            at=LEVELS+i*0x700
            if local:
                put(m,BOOK+0xa8+32*i,LIMIT,at if v else 0,0,int(bool(v)))
                m.write(at+0x5e2,2,int(bool(v)))
                at+=0x588
            else:
                put(m,BOOK+0xa8+32*i,2,at,0,int(bool(v)))
            put(m,at,v if i else -v)
        put(m,ROWS,int(bool(f.lots)),f.lots,f.tif,0x200,f.price,f.asset,
            f.side|(f.reduce<<8)|(f.client<<16))
        if f.client:
            m.put_bytes(ROWS+51,bytes(range(16)))
        put(m,ARG,0,8,0,LIMIT)
        put(m,ARG+0x50,(f.priority<<32)|int(bool(f.priority)))
        put(m,EVENTS,0,8,0)
        try:
            self.run(entry,{x.RDI:RESULT,x.RSI:BOOK,x.RDX:ROWS,x.RCX:USER,x.R8:ARG,x.R9:STATE},(EVENTS,))
        except Boundary:
            require(self.trace and self.reply,"boundary")
            return " ".join(map(str,self.reply+self.trace))
        raise AssertionError("missed boundary")


def cases():
    yield Fixture()
    yield Fixture(halted=1,enabled=0,mode=0)
    yield Fixture(enabled=0,mode=0)
    yield Fixture(enabled=0,mode=1)
    yield Fixture(tif=1)
    yield Fixture(tif=0,bid=49000,ask=50000)
    yield Fixture(tif=0,priority=4)
    yield Fixture(tif=0,priority=4,priority_alo=1,reduce=1)
    yield Fixture(tif=0,priority=4,priority_alo=1)
    yield Fixture(reduce=1,pos=10)
    yield Fixture(reduce=1,pos=-25)
    yield Fixture(reduce=1,pos=-3,lots=0)
    yield Fixture(tif=1,ask=10000,pos=-200)
    yield Fixture(ask=10000,pos=-200)
    yield Fixture(ask=10000,pos=-200,side=1)
    yield Fixture(price=100001)
    yield Fixture(price=10**15+1,decimals=6)
    yield Fixture(tif=2,priority=5)
    yield Fixture(side=1,bid=9900,price=5000,lots=1100)
    yield Fixture(lots=1,tag=255)
    yield Fixture(lots=1,tag=238)
    yield Fixture(lots=1,tag=239)
    yield Fixture(tif=1,ask=50000,priority=5,now=59,nanos=1999999999,asset=10001,flag=1)
    yield Fixture(price=1,lots=(1<<63)-2)
    yield Fixture(price=1,lots=(1<<63)-1,tag=238)
    yield Fixture(price=10**15,lots=20000,tag=255)
    yield Fixture(tif=3,ask=50000,client=0)
    yield Fixture(price=49999,lots=200)
    for tif in range(5):
        for side in range(2):
            for level in (0,49999,50000,50001):
                for priority in (0,1):
                    for reduce in (0,1):
                        for enabled in (0,1):
                            yield Fixture(tif=tif,side=side,bid=level if side else 0,
                                          ask=level if not side else 0,priority=priority,
                                          reduce=reduce,pos=70 if side else -70,priority_alo=enabled)
    rng=random.Random(0x23ebea0)
    for _ in range(1320):
        side=rng.randrange(2)
        reduce=rng.randrange(2)
        price=rng.choice([1,49999,50000,100001,100010,10**6,10**8,10**15-1,10**15,10**15+1])
        lots=rng.choice([0 if reduce else 1,1,10,199,200,201,400,1000,9999999,10000000,10000001])
        opp=rng.choice([0,1,50000,min(10**15,price),100000,10**15])
        pos=rng.choice([0,1,-10,200,-200,201,-201,(lots or 1)*(1 if side else -1)])
        seconds=rng.choice([12,59,61,3600,86399])
        yield Fixture(asset=rng.choice([0,1,10000,10001]),side=side,tif=rng.choice([0,1,2,2,2,3,4]),
                      price=price,lots=lots,reduce=reduce,pos=pos,bid=opp if side else 0,
                      ask=opp if not side else 0,priority=rng.choice([0,0,0,1,4294967295]),
                      priority_alo=rng.randrange(2),decimals=rng.randrange(7),tag=rng.choice([7,254,238,255,48]),
                      halted=int(rng.randrange(20)==0),enabled=rng.randrange(2),mode=rng.choice([0,1,2,2]),
                      flag=rng.randrange(2),now=seconds,nanos=rng.randrange(2*10**9 if seconds%60==59 else 10**9),
                      client=rng.randrange(2))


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
        counts=Counter(hex(int(row.split()[0])) for row in replies)
        result["paths"][hex(entry)] = dict(statuses=dict(counts),sha256=digest(raw),
                                          steps=cpu.steps,fixtures=len(tasks))
        print(hex(entry),len(tasks),dict(counts),flush=True)
        if "perp" in expected:
            for i,(a,b) in enumerate(zip(expected["perp"],replies,strict=True)):
                require(a==b,f"case {i}: layouts differ {a} vs {b}")
        expected["perp"]=replies
    require(REAL<=seen,f"unreached helpers {list(map(hex,REAL-seen))}")
    result["functions"]={}
    for addr in sorted(seen & (REAL|PATHS.keys())):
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
    require(all(image.relative()[s]==d for s,d in SLOTS.items()),"slot mismatch")
    sites = [(0x2c3cb80,0x2c3cd21,0x23ea310),(0x559c760,0x559c901,0x58fc770),
             (0x559d110,0x559d2b1,0x5900070)]
    jumps={}
    for entry,indirect,table,alo,ioc,gtc in [
        (0x23ea310,(0x23ec2da,0x23ec724,0x23ec8cf,0x23ecabc),0x5ec788,0x23ec5ec,0x23ec5ce,0x23ec643),
        (0x58fc770,(0x590228b,0x59026c7,0x59028a4,0x5902a82),0x936ecc,0x59025c6,0x59025b0,0x590261a),
        (0x5900070,(0x5909feb,0x590a427,0x590a604,0x590a7e2),0x936f14,0x590a326,0x590a310,0x590a37a),
    ]:
        _,call,inner=PATHS[entry]
        sites.append((entry,call,inner))
        sites.extend((inner,pc,slot) for pc,slot in zip(indirect,SLOTS,strict=True))
        jump=[table+d for d in struct.unpack("<5i",blob(image,table,20))]
        require(jump==[alo,ioc,gtc,ioc,ioc],f"dispatch {jump}")
        jumps[hex(table)]=[hex(v) for v in jump]
    edges=[]
    for parent,pc,dest in sites:
        require(image.fde(pc)[0]==parent,f"caller {pc:#x}")
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8") and
                pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(SLOTS.get(dest,dest))])
    require(blob(image,0x5f7170,40)==bytes([255])*20+bytes([238])*20,"system users")
    return dict(edges=edges,jumps=jumps)


def controls(image,expected):
    records=[]
    tasks=list(cases())
    outputs=expected["perp"]
    for entry in PATHS:
        delta=0x7d60 if entry==0x5900070 else 0
        def addr(plain,timed):
            return plain if entry==0x23ea310 else timed+delta
        tests=[
            (addr(0x23ec28d,0x5902243),1,23,24),
            (addr(0x23ec5a3,0x5902573),5,0x94,0x95),
            (addr(0x23ec5e6,0x59025c0),4,8,9),
            (addr(0x23ec63d,0x5902614),5,6,5),
            (addr(0x23ec662,0x5902629),6,25,26),
            (addr(0x23ec74e,0x59026f3),9,5,4),
            (addr(0x23ec7bc,0x590274e),7,26,25),
            (addr(0x23ec7fa,0x59027c1),10,0x42,0x43),
            (addr(0x23ec9b8,0x590297b),0,0x7f,0x80),
            (0x44882ac,12,0x94,0x95),
            (0x448895b,2,0x74,0x75),
        ]
        for pc,i,old,new in tests:
            require(blob(image,pc,1)[0]==old, f"mutation source {pc:#x} {blob(image,pc,1).hex()}")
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
