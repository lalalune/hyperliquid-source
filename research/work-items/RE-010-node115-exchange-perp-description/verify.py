"""RE-010. Status descriptions for ordinary node #115 perpetual limit orders."""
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
spec=importlib.util.spec_from_file_location("admitted",SOURCE)
ap=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=ap
spec.loader.exec_module(ap)
p,x,ROOT,WORK,OUT=ap.p,ap.x,ap.ROOT,ap.WORK,ap.WORK/"perp-description"
require,digest,blob,put=ap.require,ap.digest,ap.blob,ap.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==ap.TARGET,"node #115")
STATE,ARG,USER,ROWS,RESULT,EVENTS=ap.STATE,ap.ARG,ap.USER,ap.ROWS,ap.RESULT,ap.EVENTS
DATA,MAIN,ROOT_ENTRY,MAX,LIMIT=ap.DATA,0x23ebea0,0x23ea310,ap.MAX,ap.LIMIT
DESCRIBE,NAMES,CHILDREN=0x23db9b0,0x4497070,0x234e5f0


@dataclass(frozen=True)
class Fixture(ap.Fixture):
    traded:int=0
    code:int=0


class Replay(ap.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.calls[0x2a8b2e0]=lambda c:c.regs.__setitem__(x.RAX,self.ch)

    def step(self,row):
        r,m=self.regs,self.memory
        s=r[x.RSP]
        f=self.f
        if row.va==0x23ecd75:
            self.opening=m.read(s+0xc0,8)
            self.requested=m.read(s+0xa0,8)
            require(f.traded<=self.opening,"traded")
            # Rejoin at the closed branch after an assumed sweep.
            r[x.RBP]=STATE
            r[x.R15]=ap.an.BOOK
            return 0x23ecd9d
        if row.va==0x23ecda9:
            put(m,s+0x108,STATE+0x60)
            put(m,s+0x760,f.traded)
            put(m,s+0xf80,EVENTS)
            symbol=(b"ABC",b"",b"dex:XYZ",b"Wide-Name-0123456789")[f.tag%4]
            put(m,ap.an.META+32*(f.asset%10000),len(symbol),STATE+0xa800,len(symbol))
            m.put_bytes(STATE+0xa800,symbol)
            return 0x23eec7d
        if row.va==0x23eedb6 and f.code:
            # Use the same ordinary slot as the removal finalizer's input.
            m.copy(s+0x550,r[x.RDX],0x110)
            m.write(STATE+0x64,4,f.now+1)
            put(m,s+0x30,STATE,USER)
            m.write(s+0x64,4,f.code)
            r[x.R12]=self.ch
            r[x.R13]=EVENTS
            r[x.RBX]=ap.an.BOOK
            return 0x23cfcba
        if row.va in (0x23eef85,0x23cfe95):
            require(m.read(EVENTS+16,8)==1,"single status record")
            require(m.read(DATA+8,8)==LIMIT and m.read(DATA+0xb8,8)==LIMIT,"absent options")
            b=DATA+0x10
            require(m.read(b+0x40,8)==0,"empty child list")
            strings=[m.bytes_at(m.read(b+k+8,8),m.read(b+k+16,8)) if m.read(b+k+16,8) else b"" for k in (0,24,72)]
            self.reply=[self.opening,self.requested,m.read(DATA,8),strings[0].hex() or "-",
                        strings[1].decode(),strings[2].decode(),
                        *[m.read(b+k,8) for k in (0x60,0x68,0x70,0x78,0x80,0x88)],
                        *[m.read(b+k,1) for k in (0x90,0x91,0x92,0x93,0x94)],
                        m.read(b+0x95,16) if m.read(b+0x94,1) else 0,
                        m.read(b+0xa5,1),m.bytes_at(DATA+0xf0,12).hex(),
                        m.bytes_at(DATA+0xfc,20).hex(),m.read(DATA+0x110,1)]
            raise ap.an.Boundary
        return super().step(row)


def cases():
    yield Fixture()
    yield Fixture(code=5,traded=10)
    yield Fixture(lots=0,reduce=1,pos=-500,code=11)
    yield Fixture(lots=800,reduce=1,pos=-500,traded=500)
    for tif in (1,2,3,4):
        yield Fixture(tif=tif,ask=50000,traded=200)
    yield Fixture(code=1,reduce=1,pos=-500,client=0,traded=100,tif=0)
    yield Fixture(code=1,side=1,reduce=1,lots=MAX,pos=500,traded=125)
    rng=random.Random(DESCRIBE)
    pick=rng.choice
    for _ in range(1800):
        side=rng.randrange(2)
        code=pick([0,0,0,1,1,5,11])
        tif=pick([0,2] if code else [1,2,3,4])
        reduce=rng.randrange(2)
        capacity=pick([200,500,1000,2**31,rng.randint(200,100000)])
        lots=pick([200,300,1000,rng.randint(201,1000000)])
        if reduce:
            lots=pick([0,MAX,lots,capacity,capacity+1])
        opening=min(lots or capacity,capacity) if reduce else lots
        price=pick([50000,100000,500000,1000000])
        priority=pick([0,9,2**32-1]) if tif==1 or (tif==0 and not reduce) else 0
        yield Fixture(asset=pick([0,1,10000,10001]),side=side,code=code,tif=tif,
                      lots=lots,price=price,reduce=reduce,pos=capacity*(1 if side else -1) if reduce else 0,
                      bid=price if side and not code else 0,ask=price if not side and not code else 0,
                      priority=priority,priority_alo=1,decimals=rng.randrange(7),
                      tag=pick([4,5,6,7,8,9]),now=rng.randrange(86000),nanos=rng.randrange(10**9),
                      client=rng.randrange(2),oid=pick([1,2**63,MAX-1,rng.randint(1,MAX-1)]),
                      traded=pick([0,opening,opening-1,rng.randint(0,opening)]))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    for i,f in enumerate(tasks):
        try:
            line=cpu.probe(ROOT_ENTRY,f)
            require(len(line.split())==22,"missing description "+line)
            replies.append(line)
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"perp.target").write_bytes(raw)
    print(hex(DESCRIBE),len(tasks),Counter(r.split()[5] for r in replies))
    return dict(target=TARGET,cases=len(tasks),inputs=digest(inputs),outputs=digest(raw)),{"perp":replies}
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
    result=ap.bindings(image)
    rel=image.relative()
    functions={}
    for addr in (ROOT_ENTRY,MAIN,0x23ce3e0,DESCRIBE,CHILDREN,NAMES):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    result["functions"]=functions
    jump=[0x7cf5b0+n for n in struct.unpack("<2i",blob(image,0x7cf5b0,8))]
    require(jump==[0x4497087,0x44971a1],"description strings")
    result["ordinary_names"]=[hex(v) for v in jump]
    result["description_edges"]=[]
    for parent,pc,dest in [(0x23ce3e0,0x23cfcd0,DESCRIBE),(MAIN,0x23eedb6,DESCRIBE),
                           (DESCRIBE,0x23dbc53,CHILDREN),(DESCRIBE,0x23dbc67,0x64e5a58)]:
        n=6 if dest in rel else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"edge {pc:#x}")
        result["description_edges"].append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    rejected=ap.Replay(image)
    result["rejection_controls"]=[rejected.probe(ROOT_ENTRY,Fixture(tif=t)) for t in (3,4)]
    require([v.split()[4] for v in result["rejection_controls"]]==["Market","Limit"],"rejection labels")
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    edits=[
        (0x23ecda3,2,1,0),(0x23eec8a,3,0x2b,3),(0x23eef2e,6,1,2),
        (0x23cfe41,1,0x30,0x31),(0x23db9cd,1,0xe0,0xe8),
        (0x23db9d9,0,0xd2,0xc1),(0x23db9e0,1,0xb0,0xe0),
        (0x23db9e7,8,0xc0,0xc1),(0x23db9ee,1,0xb8,0xb0),
        (0x23dba0a,2,0x0c,0x0d),(0x23dba91,3,0xe8,0xe0),
        (0x23dba9f,7,0x0d,0x0c),(0x23dbb22,0,6,5),
        (0x23dbb61,0,0x5e,0x59),(0x23dbca8,0,0x5e,0x59),(0x23dbcd4,0,0x5e,0x59),
        (0x23dbd09,0,0xc1,0xc2),(0x23dbd1a,0,0xd1,0xd0),
        (0x23dbd67,1,0x70,0x78),(0x23dbd9d,2,0x0d,0x0c),
        (0x23dbdb5,6,0x0c,0x0d),(0x44970a4,0,0x74,0x75),
    ]
    for pc,i,old,new in edits:
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        changed=Replay(image,{pc:new}).probe(ROOT_ENTRY,tasks[i])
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
    print(TARGET,len(expected["perp"]),"status records,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body, encoding="utf-8")
    else:
        require(body==path.read_text(encoding="utf-8"),"replay drift")


if __name__=="__main__":
    main()
