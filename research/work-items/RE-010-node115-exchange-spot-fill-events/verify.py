"""RE-010. Deferred spot fill records on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-placement-events"/"verify.py"
spec=importlib.util.spec_from_file_location("placement_events",SOURCE)
by=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=by
spec.loader.exec_module(by)
p,x,ROOT,WORK,OUT=by.p,by.x,by.ROOT,by.WORK,by.WORK/"spot-fill-events"
require,digest,blob,put=by.require,by.digest,by.blob,by.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==by.TARGET,"node #115")
bv=by.bv
STATE,MAIN,EVENTS,RESULT,BOOK,MAX,LIMIT=by.STATE,by.MAIN,by.EVENTS,by.RESULT,by.BOOK,by.MAX,by.LIMIT
RECORD,FILLS,MAP,IDS,ALLOC=[STATE+i for i in (0x12000,0x19000,0x1c000,0x1d000,0x22000)]


@dataclass(frozen=True)
class Fixture(by.Fixture):
    fills:int=2
    rest:int=0
    cancelled:int=0
    users:int=1
    head:int=0


class Replay(by.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=(self.real-{0x23f0a80})|{0x296cfa0,0x231e050,0x251a960,0x24662b0}
        self.calls.update({0x23f0a80:self.book})
        self.step_limit=500000

    def allocate(self,n):
        a=self.cursor
        self.cursor+=(n+15)&-16
        require(0<n<0x10000 and self.cursor<STATE+0x40000,"alloc")
        return a

    def book(self,c):
        m,f=c.memory,self.f
        at=c.regs[x.RDI]
        require(c.regs[x.RSI]==BOOK and c.regs[x.R9]==STATE,"book")
        self.trace=[1]
        put(m,STATE+0x38,min(MAX,f.counter+1))
        m.put_bytes(at,bytes(0x58))
        put(m,at,12,FILLS,f.fills,0,8,0,0,f.counter)
        m.put_bytes(at+64,bytes([f.client])+bytes(range(16))+bytes([f.rest]))
        for i in range(f.fills):
            base=FILLS+0x288*i
            m.put_bytes(base,bytes(0x288))
            put(m,base+0x250,f.price+i,f.asset,10+i,(10+i)*(f.price+i),0)
            m.put_bytes(base+0x278,struct.pack("<III",0xf6401a,f.now,f.nanos)+bytes([f.side]))
            for side in range(2):
                a=base+side*0x128
                taker=side==f.side
                put(m,a,1,500+i+side*10,600+i+side*10)
                put(m,a+0x28,int(taker and f.priority>0),1000+i)
                put(m,a+0x38,2)
                put(m,a+0xc0,LIMIT)
                put(m,a+0xf8,f.counter if taker else 700-i)
                m.put_bytes(a+0x100,self.user if taker else bytes([20+i])*20)
                m.put_bytes(a+0x114,bytes([f.client if taker else 0])+bytes(range(16)))
        if f.cancelled:
            put(m,at+24,6,MAP,f.head,f.users)
            for j in range(f.users):
                slot=MAP+48*((j+f.head)%6)
                ids=IDS+0x100*j
                m.put_bytes(slot,bytes(48))
                put(m,slot+24,f.cancelled+j,ids,f.cancelled+j)
                m.put_bytes(slot,bytes([f.tag+j])*20)
                put(m,ids,*[55+100*j-i for i in range(f.cancelled+j)])
        put(m,EVENTS,32,RECORD,0)
        c.regs[x.RAX]=at

    def step(self,row):
        if row.va==0x22f09c0:
            self.args=[self.regs[k] for k in (x.R8,x.R9)]
        return super().step(row)

    def probe(self,f):
        self.f=f
        self.oid=None
        self.stops=by.bw.STOPS[MAIN]
        self.trace2=""
        self.price=0
        self.cursor=ALLOC
        self.args=[]
        bv.Replay.probe(self,f,MAIN)
        m=self.memory
        n=m.read(EVENTS+16,8)
        def client(a):
            return m.bytes_at(a+1,16).hex() if m.read(a,1) else "-"
        def payload(a):
            fields=[]
            for side in range(2):
                s=a+side*0x128
                fields.extend([m.read(s,8),m.read(s+8,8),m.read(s+16,8),m.read(s+0xf8,8),
                    m.bytes_at(s+0x100,20).hex(),client(s+0x114),
                    m.read(s+0x30,8) if m.read(s+0x28,8) else "-"])
            fields.extend(m.read(a+off,8) for off in range(0x250,0x278,8))
            return fields+[m.bytes_at(a+0x278,12).hex(),m.read(a+0x284,1)]
        size=m.read(RESULT+16,8)
        require(n<=32 and size<=9,"bounds")
        out=[*self.args,size,m.read(RESULT+56,8),client(RESULT+64),m.read(RESULT+81,1),n]
        for i in range(size):
            out.extend(payload(m.read(RESULT+8,8)+0x288*i))
        for i in range(3*f.fills):
            a=RECORD+712*i
            out.extend([m.read(a,8),*payload(a+8)])
            if i%3==0:
                out.extend([m.read(a+0x290,1),m.read(a+0x2b1,1),m.read(a+0x2b2,1)])
            else:
                out.extend([m.read(a+0x290,8),*m.bytes_at(a+0x298,4)])
        base=RECORD+712*3*f.fills
        out.extend([m.read(base,8),m.read(base+712,8),m.read(base+0x108,1),m.read(base+720,8),
            m.read(base+0x129,1),m.bytes_at(base+0xe8,12).hex(),m.bytes_at(base+0xf4,20).hex(),
            *self.description(base+8)])
        a=base+1424
        length=m.read(a+32,8)
        require(length<=6,"groups")
        out.extend([m.read(a,8),m.read(a+40,8),length])
        for j in range(length):
            slot=m.read(a+16,8)+48*((m.read(a+24,8)+j)%m.read(a+8,8))
            count=m.read(slot+40,8)
            require(count<32,"ids")
            out.extend([m.bytes_at(slot,20).hex(),count])
            out.extend(m.read(m.read(slot+32,8)+i*8,8) for i in range(count))
        return " ".join(map(str,out))


def cases():
    yield Fixture()
    yield Fixture(side=1,rest=1)
    yield Fixture(side=1,tif=1,cancelled=2)
    yield Fixture(tif=3,client=0,fills=3)
    yield Fixture(tif=4,client=1,fills=5)
    yield Fixture(fills=0,rest=1)
    yield Fixture(asset=7,side=1,cancelled=5,users=4,head=5,priority=11)
    yield Fixture(asset=3,client=0,fills=1,tif=1,priority=42,now=0,nanos=0)
    yield Fixture(asset=2,client=0,fills=0,cancelled=2,rest=1)
    yield Fixture(asset=1,side=0,fills=9,cancelled=3,rest=1,counter=MAX)
    rng=random.Random(0x22f09c0)
    for i in range(1000):
        pick=rng.choice
        fills=pick((0,1,1,2,3,5,9))
        rest=int(not fills or i%4<2)
        tif=(0 if not fills and i%5==0 else 2) if rest else pick((1,2,3,4))
        yield Fixture(asset=rng.randrange(8),side=i%2,client=(i//2)%2,tag=rng.randrange(1,240),
            priority=pick((0,1,42)) if tif==1 else 0,tif=tif,sz=rng.randrange(9),
            fills=fills,rest=rest,cancelled=pick((0,0,1,2,4,9)),users=rng.randrange(1,7),
            head=rng.randrange(6),price=pick((10000,50000,1000000,10**12)),lots=rng.randrange(20000,10**6),
            now=rng.randrange(86400),nanos=rng.randrange(10**9),counter=pick((0,MAX,MAX-1,rng.getrandbits(64))))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    cpu=Replay(image)
    replies=[]
    counts=Counter()
    for i,f in enumerate(tasks):
        try:
            row=cpu.probe(f)
        except Exception:
            print(i,f,[hex(a) for a in list(cpu.cache)[-6:]])
            raise
        replies.append(row)
        counts[f"fills_{f.fills}"]+=1
        counts["rest" if f.rest else "close"]+=1
        counts["groups"]+=f.users if f.cancelled else 0
        counts["wrapped"]+=int(f.cancelled>0 and f.head+f.users>6)
        counts["fills"]+=f.fills
    raw="".join(line+"\n" for line in replies).encode()
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    visited=cpu.real & cpu.cache.keys()
    for addr in sorted({MAIN}|visited):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    print(hex(MAIN),len(tasks),dict(counts),flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=cpu.steps,
                counts=dict(counts),cases=len(tasks),outputs=digest(raw)),{"spot":replies}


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
    bindings=by.bindings(image)
    for caller,pc,dest in [(0x22f09c0,0x22f0a62,0x294ba70),
                           *[(0x294ba70,p,0x296cfa0) for p in (0x294bb3a,0x294bba1)],
                           *[(0x22f09c0,p,0x296cfa0) for p in (0x22f0c75,0x22f0cc9,0x22f0e60,0x22f0ecc,0x22f1093,0x22f10fb)]]:
        raw=blob(image,pc,5)
        require(image.fde(pc)[0]==caller and raw[0]==0xe8
                and pc+5+struct.unpack("<i",raw[1:])[0]==dest,f"edge {pc:#x}")
        bindings["edges"].append([hex(caller),hex(pc),raw.hex(),hex(dest)])
    bindings["selector_table"]=list(blob(image,0x5eb35c,12))
    return bindings


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x294bb0f,1,0x34,0x33),(0x294bc2c,6,0x4e,0xe4),(0x294bc13,1,0x20,0x18),
        (0x294bc42,7,0x28,0x20),(0x22f0b1d,1,0xbe,0xbf),(0x22f0b33,6,0x94,0x95),
        (0x22f0dcb,0,6,7),(0x22f0f87,6,0x44,0x45),(0x22f0fba,6,0,1),
        (0x22f0fe7,3,8,7),(0x22f1202,7,1,0),(0x22f1237,1,8,9),
        (0x23e9999,1,0,1),(0x23e99a2,7,3,4),(0x23e99f3,6,2,3),
        (0x23e9a04,9,3,4),(0x23e9b4c,1,10,9),(0x23e9b40,2,0xe8,0xe0),
        (0x2516466,6,0x10,0x18)]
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
    print(TARGET,len(expected["spot"]),"spot fill event sequences,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body, encoding="utf-8")
    else:
        require(body==path.read_text(encoding="utf-8"),"replay drift")


if __name__=="__main__":
    main()
