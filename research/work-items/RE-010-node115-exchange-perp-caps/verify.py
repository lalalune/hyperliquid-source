"""RE-010. Perpetual order open interest limits in #115."""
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
x, ROOT, WORK, OUT = p.x, p.ROOT, p.WORK, p.WORK/"perp-caps"
require, digest, blob = p.require, p.digest, p.blob
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET == p.TARGET, "node #115")
STATE, ARG, USER, ROWS, RESULT = p.STATE, p.ARG, p.USER, p.ROWS, p.RESULT
ROOT_FN=0x44868f0
SLOTS={0x64e5aa0:ROOT_FN,0x64e5a78:0x44883f0,0x64e6dc0:0x3c43150,0x64e4ea8:0x4524e40}
REAL={ROOT_FN,0x44883f0,0x37c1480,0x45547e0,0x4716be0,0x455cb20,0x3c43150}
LIMIT=p.LIMIT
MAX=LIMIT-1
META,PRICES,HOUSE,ACCOUNT,VALUE,SCHEMA,SIZES,CAPS,RECENT,OVERRIDE,AT_CAP,TABLES,TIERS = [
    STATE+i for i in (0x6000,0x6100,0x7000,0x7600,0x7700,0x7900,0x7b00,0x7c00,0x7d00,
                      0x7e00,0x7f00,0x8000,0x8400)]
ADDRESS=bytes(range(20))


@dataclass(frozen=True)
class Fixture:
    hip:int = 0
    side:int = 0
    immediate:int = 0
    crosses:int = 1
    flag:int = 0
    reduce:int = 0
    size:int = 50
    limit:int = 100
    position:int = 0
    mark:int = 100
    oracle:int = 100
    other:int = 10
    total:int = 100
    second:int = 5
    asset_cap:int = -1
    size_cap:int = 10000
    all_cap:int = 1000000
    at_cap:int = 0
    recent:int = 0
    override:int = 10000
    interval:int = 1000
    leverage:int = 10
    tree:int = 0

    def line(self):
        return " ".join(map(str,vars(self).values()))


def put(m,at,*words):
    for i,v in enumerate(words):
        m.write(at+8*i,8,v)


class Replay(x.Machine):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        m=self.memory
        m.statics.update(SLOTS)
        m.statics.update({0x64fdaf8:0,0x64fda80:0,0x64fda98:0})

        def log(c):
            require(c.regs[x.RDI]==0,"log selector")
            self.logs.append(c.regs[x.RSI])

        self.slots={0x4524e40:log}

    def probe(self,f):
        m=self.memory
        m.reset(0x8600)
        m.put_bytes(STATE,bytes(0x8600))
        self.logs=[]
        key=f.hip*10000

        def mapping(owner,start,values):
            if f.tree:
                put(m,owner,LIMIT,start if values else 0,0,len(values))
                m.write(start+0xba,2,len(values))
                for i,(k,v) in enumerate(values):
                    put(m,start+8+8*i,k)
                    put(m,start+0x60+8*i,v)
            else:
                put(m,owner,4,start,3,len(values))
                for i,(k,v) in enumerate(values):
                    put(m,start+16*((3+i)%4),k,v)

        put(m,HOUSE,2,META,2)
        put(m,HOUSE+0x50,f.hip)
        put(m,HOUSE+0x60,1,ACCOUNT,1)
        put(m,ACCOUNT,1,VALUE,0,1)
        m.put_bytes(ACCOUNT+0x80,ADDRESS)
        put(m,VALUE,key,1,0,f.position)
        mapping(HOUSE+0xf0,SIZES,[(key+i,v) for i,v in enumerate((f.total,f.second)) if v>=0])
        put(m,HOUSE+0x148,2,PRICES,2)
        put(m,PRICES,f.mark)
        put(m,PRICES+32,f.oracle)
        put(m,PRICES+96+32,f.other)
        if f.hip:
            put(m,HOUSE+0x478,f.all_cap,f.size_cap)
            put(m,HOUSE+0x4a0,SCHEMA)
            mapping(SCHEMA+0x30,CAPS,[(key,f.asset_cap)] if f.asset_cap>=0 else [])
        else:
            put(m,HOUSE+0x378,LIMIT)
            mapping(HOUSE+0x380,RECENT,[(key,f.recent)] if f.recent>=0 else [])
            mapping(HOUSE+0x3a0,OVERRIDE,[(key,f.override)] if f.override>=0 else [])
            put(m,HOUSE+0x3c0,f.interval)
            if f.at_cap:
                put(m,HOUSE+0x3d0,AT_CAP,0,1)
                put(m,AT_CAP+8,key)
                m.write(AT_CAP+0x62,2,1)
            m.write(META+0x18,4,50)
            put(m,HOUSE+0x30,LIMIT,TABLES,0,1)
            m.write(TABLES+0x2f6,2,1)
            m.write(TABLES+0x2c8,4,50)
            put(m,TABLES+0x18,1,TIERS,0,int(f.leverage>=0))
            m.write(TIERS+8+0x18,1,f.leverage)
        put(m,ARG,key,f.size,f.limit)
        m.put_bytes(ARG+24,ADDRESS+bytes([f.side,f.immediate,f.crosses,f.flag,f.reduce]))
        result=self.run(ROOT_FN,{x.RDI:RESULT,x.RSI:HOUSE,x.RDX:ARG})
        require(result==RESULT,"return")
        return " ".join(map(str,[m.read(RESULT,8),*self.logs]))


def cases():
    yield Fixture()
    yield Fixture(override=9999)
    yield Fixture(override=0)
    yield Fixture(override=-1,leverage=25)
    yield Fixture(at_cap=1)
    yield Fixture(at_cap=1,position=-40)
    yield Fixture(at_cap=1,position=-50)
    yield Fixture(at_cap=1,limit=101)
    yield Fixture(at_cap=1,limit=101,immediate=1)
    yield Fixture(at_cap=1,limit=101,reduce=1)
    yield Fixture(hip=1)
    yield Fixture(hip=1,flag=1)
    yield Fixture(hip=1,asset_cap=19999)
    yield Fixture(hip=1,size_cap=199)
    yield Fixture(hip=1,all_cap=20049)
    yield Fixture(hip=1,all_cap=20050)
    yield Fixture(hip=1,limit=101,all_cap=20100)
    yield Fixture(hip=1,limit=101,all_cap=20100,immediate=1)
    yield Fixture(hip=1,total=MAX,limit=1,oracle=1,mark=1,all_cap=MAX,size_cap=MAX)
    yield Fixture(hip=1,limit=MAX)
    yield Fixture(override=-1,leverage=-1)
    yield Fixture(hip=1,tree=1,asset_cap=20000)
    yield Fixture(tree=1,recent=1)
    yield Fixture(hip=1,asset_cap=11000,limit=102,reduce=1)
    yield Fixture(hip=1,all_cap=11166,limit=102,reduce=1)
    yield Fixture(hip=1,all_cap=11167,limit=102,reduce=1)
    yield Fixture(override=9999,position=-1)
    yield Fixture(override=10000,recent=MAX)
    yield Fixture(override=-1,leverage=5,recent=2_499_999_990_000)
    yield Fixture(override=-1,leverage=10,recent=14_999_999_990_001)
    yield Fixture(hip=1,asset_cap=22000,all_cap=20250,limit=101)
    yield Fixture(hip=1,asset_cap=22000,all_cap=20249,limit=101)
    yield Fixture(at_cap=1,side=1,limit=99)
    yield Fixture(at_cap=1,limit=102,crosses=0)
    yield Fixture(hip=1,asset_cap=11112,limit=102,reduce=1)
    yield Fixture(hip=1,size=2**52+3,limit=1,oracle=1,mark=1,all_cap=MAX,size_cap=MAX,total=0)
    for tier in [-1,1,4,5,6,9,10,15,24,25,50,255]:
        for cap in (700_000_000_000,2_500_000_000_000,15_000_000_000_000,40_000_000_000_000):
            for off in (-1,0,1):
                yield Fixture(leverage=tier,override=-1,recent=cap-10_000+off)
    for hip in (0,1):
        for at in (0,1):
            for side in (0,1):
                for position in (0,-51,-50,-49,49,50,51):
                    for limit in (98,99,100,101,102):
                        yield Fixture(hip=hip,side=side,position=position,at_cap=at,limit=limit,
                                      asset_cap=11000 if at else -1,tree=int(limit%2==0))
    rng=random.Random(ROOT_FN)
    for _ in range(2500):
        hip=rng.randrange(2)
        choice=rng.choice
        yield Fixture(hip=hip,side=rng.randrange(2),immediate=rng.randrange(2),
                      crosses=choice([0,1,1,1,1]),flag=choice([0]*8+[1]),reduce=choice([0]*7+[1]),
                      size=choice([1,2,25,50,51,100,10001,10**12,2**53+1,MAX//2+800]),
                      limit=choice([1,99,100,101,102,10**6,10**10,MAX]),position=choice([0,1,-1,-50,50,49,-49,100]),
                      mark=choice([1,100,10**6,10**10]),oracle=choice([1,90,100,10**6,MAX]),
                      other=choice([1,10,50,10**7,MAX]),total=choice([-1,0,50,100,500,10**9,MAX]),
                      second=choice([-1,1,5,50,MAX]),asset_cap=choice([-1,0,19999,20000,MAX]),
                      size_cap=choice([1,199,200,1000,10**9,MAX]),all_cap=choice([1,20049,20050,10**12,MAX]),
                      at_cap=choice([0,0,1]),recent=choice([-1,0,20,10**8,10**12,MAX]),
                      override=choice([-1,-1,0,10000,10**6,MAX]),interval=choice([1,100,1000,2000,60000,MAX]),
                      leverage=choice([-1,4,5,9,10,20,25,50]),tree=rng.randrange(2))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    raw="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"caps.inputs").write_bytes(raw)
    cpu=Replay(image)
    replies=[]
    for i,f in enumerate(tasks):
        try:
            replies.append(cpu.probe(f))
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]],flush=True)
            raise
    data="".join(row+"\n" for row in replies).encode()
    (OUT/"44868f0.target").write_bytes(data)
    counts=Counter(hex(int(row.split()[0])) for row in replies)
    logs=Counter(hex(int(v)) for row in replies for v in row.split()[1:])
    print(hex(ROOT_FN),len(tasks),dict(counts),dict(logs),flush=True)
    result=dict(sha256=TARGET,inputs=digest(raw),steps=cpu.steps,fixtures=len(tasks),statuses=dict(counts),
                logs=dict(logs),output=digest(data),functions={})
    require(REAL<=cpu.cache.keys(),f"unreached {list(map(hex,REAL-cpu.cache.keys()))}")
    for addr in sorted(REAL):
        start,end=image.exact_fde(addr)
        result["functions"][hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    return result,{"caps":replies}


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
    edges=[]
    for parent,pc,dest in [
        (0x23ebea0,0x23ecabc,0x64e5aa0),(0x5901dd0,0x5902a82,0x64e5aa0),
        (0x5909b30,0x590a7e2,0x64e5aa0),(ROOT_FN,0x4486970,0x64e5a78),
        (ROOT_FN,0x4487492,0x37c1480),(0x44883f0,0x4488769,0x37c1480),
        (ROOT_FN,0x4487092,0x64e6dc0),(ROOT_FN,0x4487435,0x64e4ea8),
        (ROOT_FN,0x44874eb,0x64e4ea8),(ROOT_FN,0x4487540,0x64e4ea8),
    ]:
        require(image.fde(pc)[0]==parent,f"caller {pc:#x}")
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8") and
                pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(SLOTS.get(dest,dest))])
    constants={0x458dc8:-1.0,0x458e48:0.01,0x459a60:1000.0,0x459788:0.9,
               0x459010:float('inf'),0x459360:float(1<<63),0x458e50:float((1<<63)-1024)}
    for at,value in constants.items():
        require(struct.unpack("<d",blob(image,at,8))[0]==value,"constant")
    return dict(edges=edges,constants={hex(at):v.hex() for at,v in constants.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["caps"]
    records=[]
    for pc,i,old,new in [
        (0x448695b,11,0x84,0x85),(0x4486a24,7,0x76,0x77),
        (0x4486a29,8,0x75,0x74),(0x4486a38,9,13,12),(0x4486a56,1,0x74,0x75),
        (0x4486b5b,6,0x86,0x82),(0x4486c03,5,12,11),(0x4486c1d,26,0x75,0x74),
        (0x4486c5a,1,0x58,0x5c),(0x4486cfa,31,0x47,0x42),(0x4486cff,19,14,15),
        (0x4487244,12,15,16),(0x448726d,21,0x8f,0x8d),(0x448729e,13,0x86,0x87),
        (0x44872a6,13,16,17),(0x4487302,36+9*12+10,24,25),
        (0x4487328,36+6*12+7,9,10),(0x448733d,28,5,6),
        (0x44873b2,0,0x87,0x83),(0x448749a,14,17,16),(0x44874ad,15,0x8e,0x8c),
        (0x4488729,34,0x8f,0x8d),(0x44887d9,25,0x9f,0x9d),(0x37c150e,30,0x74,0x75),
    ]:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(tasks[i])
        require(changed!=outputs[i],f"undetected {pc:#x} case {i} {changed}")
        records.append(dict(at=hex(pc),index=i,original=old,replacement=new,
                            before=outputs[i],after=changed))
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
    print(TARGET, result["fixtures"],
          "matches,", len(result["mutations"]), "changes detected")
    path = HERE/"records.json"
    body = json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
