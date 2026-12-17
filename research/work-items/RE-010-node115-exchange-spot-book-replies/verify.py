"""RE-010. Spot book reply conversion on node #115."""
import argparse
from collections import Counter
from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-placement-events"/"verify.py"
spec=importlib.util.spec_from_file_location("placement_events",SOURCE)
by=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=by
spec.loader.exec_module(by)
p,x,ROOT,WORK,OUT=by.p,by.x,by.ROOT,by.WORK,by.WORK/"spot-book-replies"
require,digest,blob,put=by.require,by.digest,by.blob,by.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==by.TARGET,"node #115")
bv=by.bv
STATE,BOOK,RESULT,LIMIT,MAX=by.STATE,by.BOOK,by.RESULT,by.LIMIT,by.MAX
MAIN=0x22e8390
bu=by.load("pretrade")


@dataclass(frozen=True)
class Fixture(by.Fixture):
    flag:int=0
    remap:int=0


class Replay(by.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.memory.statics.update(bu.SLOTS)
        self.real=self.real|{by.MAIN,0x46aae30,0x3c087b0,0x2824790,0x2c267b0}
        self.calls[0x241a3c0]=self.consume

    def consume(self,c):
        m=c.memory
        at=c.regs[x.RDI]
        require(c.regs[x.RSI]==STATE,"state")
        n=m.read(at+16,8)
        require(2<=n<=4,"count")
        addr=m.read(at+8,8)
        self.tags=[m.read(addr+i*712,8) for i in range(n)]
        self.status=m.read(addr+712*int(n==4)+0x129,1)
        self.oid_status=m.read(addr+712*int(n==4)+8+0x70,8)
        self.consumed+=1
        if self.f.remap:
            # Adversarial state change at the consumer to distinguish lookup timing.
            put(m,STATE+0xd8,1,bv.MAP,1)
            put(m,bv.MAP,0,1,41)
            put(m,STATE+0x168,1,bv.ROW,1)
            put(m,bv.ROW+0x98,41)
            put(m,bv.ROW+0x18,1 if self.f.remap==1 else 3)
            put(m,bv.ROW+0x38,3 if self.f.remap==1 else 1)

    def step(self,row):
        if row.va==by.MAIN:
            m=self.memory
            vec=m.read(self.regs[x.RSP]+8,8)
            require(self.regs[x.RSI]==BOOK and m.read(vec+16,8)==0,"empty vector")
            put(m,vec,4,by.RECORD,0)
        return super().step(row)

    def run(self,entry,args,stack):
        put(self.memory,STATE+0x3ad8,8,BOOK-0x120*self.f.asset,8)
        super().run(MAIN,{x.RDI:RESULT,x.RSI:bv.ROWS,x.RDX:bv.USER,x.RCX:bv.EXTRA,x.R8:STATE,x.R9:self.f.flag},())

    def probe(self,f):
        self.f=f
        self.oid=None
        self.stops=by.bw.STOPS[by.MAIN]
        self.trace2=""
        self.price=0
        self.consumed=0
        self.tags=[]
        self.status=None
        bv.Replay.probe(self,f,by.MAIN)
        m=self.memory
        tag=m.read(RESULT,2)
        data=[self.consumed,m.read(STATE+0x38,8),m.read(by.bw.MODE+0x28,8),len(self.tags),*self.tags,self.status,self.oid_status,tag]
        if tag==0x1a2:
            data.extend([m.read(RESULT+0x40,8),m.bytes_at(RESULT+0x49,16).hex() if m.read(RESULT+0x48,1) else "-",
                         m.read(RESULT+0x59,1)])
        else:
            code=m.read(RESULT+8,8)
            data.extend([m.read(RESULT+4,4),code])
            if code==LIMIT+6:
                data.extend([m.read(RESULT+16,8),m.read(RESULT+24,8)])
            if code==4:
                length=m.read(RESULT+24,8)
                require(length<=16,"quote length")
                data.extend([m.bytes_at(m.read(RESULT+16,8),length).hex(),m.read(RESULT+32,8)])
        return " ".join(map(str,data))


def cases():
    yield Fixture(tif=0,ask=50000,bid=49999,remap=1,flag=1,asset=3)
    yield Fixture(lots=19999,remap=2,asset=2)
    yield Fixture(lots=1,flag=1)
    yield Fixture(count=1000,remap=2,flag=1)
    yield Fixture(ask=51000,bid=50000,side=1,tif=0)
    yield Fixture(asset=4,counter=(1<<61)+3,client=1)
    for i,f in enumerate(by.cases()):
        if not f.index:
            yield Fixture(**vars(f),flag=i%2,remap=i%3 if i%7==0 else 0)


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
        fields=row.split()
        index=6+int(fields[3])
        counts["status_"+fields[index]]+=1
        if int(fields[index])!=0x1a2:
            counts["reason_"+fields[index+2]]+=1
            counts["after_remap"]+=bool(f.remap)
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
    return dict(inner=by.bindings(image),outer=bu.bindings(image))


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    edits=[
        (0x22e9c70,0,0x48,0x50),(0x22e9c78,0,0x50,0x58),
        (0x22e9c91,2,0x84,0x85),(0x22e9ca5,0,0x88,0x87),
        (0x22e9fc5,1,0xc8,0xc9),(0x22e9fcb,0,0x58,0x50),
        (0x22e9fe1,0,4,2),(0x22e9fe5,3,8,12),(0x22e9fe9,0,16,20),
        (0x22e9ff6,0,24,32),(0x46aae84,1,10,11),(0x46aaec5,2,0x10,0x11),
        (0x22e9f97,5,0x88,0x78),(0x22e9fa4,5,0x40,0x38),(0x22e9fa9,5,0x50,0x58),
        (0x23e9999,5,0,1),(0x23e9019,3,0xc0,0xc8),(0x23e92c7,1,2,0)]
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
    print(TARGET,len(expected["spot"]),"spot book replies,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
