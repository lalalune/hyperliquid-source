"""RE-010. OID allocation for ordinary node #115 perpetual limit orders."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-pretrade"/"verify.py"
spec=importlib.util.spec_from_file_location("pretrade",SOURCE)
an=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=an
spec.loader.exec_module(an)
p,x,ROOT,WORK,OUT=an.p,an.x,an.ROOT,an.WORK,an.WORK/"perp-order-ids"
require,digest,blob,put=an.require,an.digest,an.blob,an.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==an.TARGET,"node #115")
STATE,ARG,USER,ROWS,RESULT,EVENTS=an.STATE,an.ARG,an.USER,an.ROWS,an.RESULT,an.EVENTS
DATA,PRICES,OVERRIDE,AT_CAP,SCHEMA,SIZES,CAPS = [STATE+i for i in (
    0x9500,0xa000,0xa200,0xa300,0xa400,0xa500,0xa600)]
LIMIT=1<<63
MAX=2*LIMIT-1
SLOTS={0x64df480:0x6355830,0x64e5a58:0x4497070,0x64e5a78:0x44883f0,0x64e4ea8:0x4524e40,0x64df4a0:0x635de30,0x64df508:0x64df508}
PATHS={0x23ea310:(0x23ecd75,0xb80,0x1d8),0x58fc770:(0x5902d3b,0xa80,0x148),
       0x5900070:(0x590aa9b,0xa80,0x148)}


@dataclass(frozen=True)
class Fixture(an.Fixture):
    oid:int=777
    cap:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Replay(an.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=an.REAL|{0x44868f0,0x44883f0,0x37c1480,0x45547e0,0x23dafd0,0x58ea8d0,0x23db9b0,0x58eb9d0,0x234e5f0,0x5b72fa0,0x4497070,0x231d720,0x5b30830,0x27044f0,0x58662a0}
        m=self.memory
        m.statics.update(SLOTS)
        def allocate(c):
            size=c.regs[x.RDI]
            c.regs[x.RAX]=self.top
            self.top+=(size+15)&-16
            require(self.top<=STATE+0xc000,"allocation")
        self.slots={0x6355830:allocate,0x635de30:lambda c:None,0x64df508:lambda c:m.copy(c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RDX])}

    def run(self,entry,args,stack):
        self.entry=entry
        f=self.f
        m=self.memory
        m.put_bytes(DATA,bytes(0x2b00))
        self.top=STATE+0xb000
        put(m,STATE+0x38,f.oid)
        put(m,EVENTS,3,DATA,0)
        key=f.asset
        ch=self.ch
        at=an.META+32*(key%10000)
        put(m,at,3,STATE+0xa800,3)
        m.put_bytes(STATE+0xa800,b"ABC")
        put(m,ch+0x148,2,PRICES,2)
        for i in range(2):
            put(m,PRICES+96*i,50000)
            put(m,PRICES+96*i+32,50000)
        put(m,ch+0xf0,1,SIZES,0,1)
        put(m,SIZES,key,100)
        if key<10000:
            put(m,ch+0x378,LIMIT)
            put(m,ch+0x3a0,1,OVERRIDE,0,1)
            put(m,OVERRIDE,key,1 if f.cap==1 else LIMIT-1)
            put(m,ch+0x3c0,1000)
            if f.cap==2:
                put(m,ch+0x3d0,AT_CAP,0,1)
                put(m,AT_CAP+8,key)
                m.write(AT_CAP+0x62,2,1)
        else:
            put(m,ch+0x478,1 if f.cap==3 else LIMIT-1,1 if f.cap==2 else LIMIT-1)
            put(m,ch+0x4a0,SCHEMA)
            put(m,SCHEMA+0x30,1,CAPS,0,int(f.cap==1))
            put(m,CAPS,key,1)
        super().run(entry,args,stack)
        require(m.read(RESULT,8)==LIMIT,"rejection")
        reason=m.read(RESULT+8,8)
        require(m.read(EVENTS+16,8)==2,"event count")
        require(m.read(DATA,8)==3 and m.read(DATA+0x2b8,8)==3 and
                m.read(DATA+0x2c0,8)==LIMIT+2,"event tags")
        require(m.read(DATA+0xb0,8)==LIMIT and m.read(DATA+0x108,1)==0,"event options")
        strings=[m.bytes_at(m.read(DATA+i+8,8),m.read(DATA+i+16,8)) for i in (8,32,80)]
        require(strings[:2]==[b"ABC",b"N/A"],"symbol and trigger")
        require(m.bytes_at(DATA+0xf4,20)==self.user and m.bytes_at(DATA+0xe8,12)==m.bytes_at(STATE+0x60,12),"event user/time")
        self.reply=[reason,m.read(STATE+0x38,8),m.read(DATA+0x78,8),m.read(DATA+0x129,1),
                    strings[2].decode(),m.read(DATA+0x68,8),m.read(DATA+0x70,8),m.read(DATA+0x90,8),
                    m.read(DATA+0x98,1),m.read(DATA+0x9a,1),m.read(DATA+0x9b,1),
                    m.read(DATA+0x80,8),m.read(DATA+0xad,1),m.read(DATA+0x9c,1),
                    m.read(DATA+0x9d,16) if m.read(DATA+0x9c,1) else 0]
        raise an.Boundary

    def step(self,row):
        pc,order,remaining=PATHS[self.entry]
        if row.va==pc:
            m=self.memory
            sp=self.regs[x.RSP]
            rec=sp+order
            self.reply=[0,m.read(STATE+0x38,8),m.read(rec+0x58,8),m.read(rec+0x50,8),
                        m.read(sp+remaining,8),m.read(sp+remaining+0x28,1)]
            require(m.bytes_at(rec+0x60,20)==self.user and m.read(rec+0x74,1)==self.f.side,"order user")
            self.reply.extend([m.read(rec+0x48,4),m.read(rec+0x4c,4),m.read(rec+0x75,1),
                               m.read(rec+0x76,16) if m.read(rec+0x75,1) else 0])
            raise an.Boundary
        if row.va==self.after:
            return x.Machine.step(self,row)
        return super().step(row)

    def probe(self,entry,f):
        self.f=f
        super().probe(entry,f)
        return " ".join(map(str,self.reply))


def cases():
    yield Fixture()
    yield Fixture(tif=1)
    yield Fixture(tif=2,oid=MAX)
    yield Fixture(tif=1,oid=MAX)
    yield Fixture(tif=0,ask=50000,bid=45000)
    yield Fixture(tif=1,priority=55,ask=50000,oid=15)
    yield Fixture(halted=1,asset=10000,oid=MAX-1)
    yield Fixture(tif=3,asset=10000,oid=300,nanos=5000000)
    yield Fixture(reduce=1,pos=-3,ask=50000)
    yield Fixture(reduce=1,pos=2,lots=0)
    yield Fixture(cap=1,ask=50000)
    yield Fixture(cap=2,ask=50000,pos=-2)
    yield Fixture(cap=3,ask=50000,asset=10000)
    yield Fixture(mode=0,asset=10000,enabled=0)
    yield Fixture(mode=1,asset=10000,enabled=0)
    yield Fixture(tif=0,priority=7,priority_alo=1,reduce=1)
    yield Fixture(tif=2,priority=7)
    yield Fixture(tag=255,price=100001)
    yield Fixture(tif=3,price=50000,ask=50000,lots=199)
    yield Fixture(tif=2,asset=10000,cap=1,ask=50000)
    yield Fixture(tif=2,asset=10000,cap=2,ask=50000)
    yield Fixture(tif=2,asset=10000,cap=3,price=51000,ask=50000)
    for i,f in enumerate(an.cases()):
        fields=vars(f).copy()
        fields.update(oid=(0,MAX-1,MAX,13,1<<63,197)[i%6],cap=i%4)
        yield Fixture(**fields)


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
    require(cpu.real<=seen,f"unreached helpers {list(map(hex,cpu.real-seen))}")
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
    checked=an.bindings(image)
    slots=image.relative()
    require(all(slots.get(s)==d for s,d in SLOTS.items() if s!=d),"format slots")
    require(0x64df508 not in slots,"memcpy slot")
    edges=[]
    for parent,pc,dest in [
        (0x23ea310,0x23ead6c,0x23dafd0),(0x23dafd0,0x23db463,0x23db9b0),
        (0x58fc770,0x58fd232,0x58ea8d0),(0x58ea8d0,0x58eadc5,0x58eb9d0),
        (0x5900070,0x5900b32,0x58ea8d0),
        (0x23ebea0,0x23ecd75,0x2d55a60),(0x5901dd0,0x5902d3b,0x4da39a0),
        (0x5909b30,0x590aa9b,0x4da39a0),
    ]:
        raw=blob(image,pc,5)
        require(image.fde(pc)[0]==parent and raw[0]==0xe8 and
                pc+5+struct.unpack("<i",raw[1:])[0]==dest,f"edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(dest)])
    table=blob(image,0x5ee480,27)
    require(table==blob(image,0x93869a,27),"status maps")
    checked.update(insertion_edges=edges,status_map=table.hex())
    return checked


def controls(image,expected):
    records=[]
    tasks=list(cases())
    outputs=expected["perp"]
    for entry,success,reject,immediate,alo in [
        (0x23ea310,0x23ecb03,0x23eaaab,0x23ecc99,0x23ec63d),
        (0x58fc770,0x5902ad3,0x58fce9d,0x5902c5e,0x5902614),
        (0x5900070,0x590a833,0x590079d,0x590a9be,0x590a374),
    ]:
        for pc,i,old,new in [
            (success-10,0,0xc0,0xc8),(reject-10,1,0xc0,0xc8),
            (success,2,0x45,0x44),(reject,3,0x45,0x44),
            (immediate+1,5,1,0),(alo,4,6,5),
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
