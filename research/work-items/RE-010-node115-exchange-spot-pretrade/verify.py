"""RE-010. Ordinary spot execution and indexed market entry on #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-routing"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"spot-pretrade"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,1<<63
br=av.av
MAIN=0x22e8390
# Operation -> single book, deferred records, paired entry stop.
VARIANTS={MAIN:(0x23e88a0,0x241a3c0,0x22e85ba),0x5af3990:(0x58fe4d0,0x593cad0,0x5af3ba9),
          0x5af2180:(0x58fabd0,0x593be40,0x5af2399)}
SLOTS={**av.SLOTS,0x64e4ee0:0x3c0f670,0x64e4ee8:0x3c06980,0x64e5a60:0x3c087b0}
REAL={0x2824790,0x594d4d0,0x3c0f670,0x3c06980,0x46aae30,0x3c087b0,0x2c267b0,0x26dc590,0x51d3200}
ROWS,USER,EXTRA,PAIRS,TREE,RESULT=br.ROWS,br.USER,br.EXTRA,br.PAIRS,av.TREE,av.DEST
FIXED,MAP,ROW,META,VECTOR,BOOKS=[STATE+n for n in (0x7000,0x7200,0x7400,0xb000,0xbc00,0xc000)]


@dataclass(frozen=True)
class Fixture:
    mode:int=0
    asset:int=0
    price:int=10000
    lots:int=100
    ask:int=1
    tif:int=1
    client:int=1
    flag:int=0
    reason:int=0
    user_zero:int=0
    restricted:int=0
    paused:int=0
    oid:int=101
    priority:int=1

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Indexed(Exception):
    pass


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        x.Machine.__init__(self,image,patches)
        self.memory.statics.update(SLOTS)
        self.memory.statics.update({0x64fd9f0:0,0x64fd9a8:0})
        self.real=REAL|{v[1] for v in VARIANTS.values()}
        self.slots={0x6355830:self.alloc,0x64dfb50:self.compare,0x4524e40:self.diagnostic}
        self.calls={a:self.market for a,_,_ in VARIANTS.values()}

    def diagnostic(self,c):
        self.diag=[c.regs[x.RDI],c.memory.read(STATE+0x2a8,1),self.present()]

    def step(self,row):
        _,effects,stop=VARIANTS[self.entry]
        if row.va==stop:
            if self.entry==MAIN:
                self.pair=[self.regs[x.RDI],self.regs[x.RCX]]
            else:
                self.pair=[self.memory.read(self.regs[x.RSP]+k,8) for k in (0xd0,0xd8)]
            raise Indexed()
        if row.va==effects:
            ptr=self.regs[x.RDI]
            require(self.regs[x.RSI]==STATE and self.memory.read(ptr+16,8)==0,"empty deferred records")
            self.trace+="e"
        return x.Machine.step(self,row)

    def market(self,c):
        r,m,f=c.regs,c.memory,self.f
        require(r[x.RSI]==BOOKS+0x120*f.asset and r[x.R9]==STATE,"selected book")
        require(m.bytes_at(r[x.RCX],20)==self.user and m.bytes_at(r[x.RDX],72)==m.bytes_at(ROWS,72),"market order")
        require(m.bytes_at(r[x.R8],96)==m.bytes_at(EXTRA,96),"market extras")
        vec=m.read(r[x.RSP]+8,8)
        require([m.read(vec+k,8) for k in (0,8,16)]==[0,8,0],"deferred initial")
        self.trace+="m"
        out=r[x.RDI]
        m.put_bytes(out,bytes(88))
        if f.reason:
            put(m,out,LIMIT,f.reason,0x237,0x8345,0x4620)
        else:
            put(m,out,0,8,0)
            put(m,out+0x38,f.oid)
            m.put_bytes(out+0x40,bytes([f.client])+br.CLIENT)
            m.write(out+0x51,1,f.priority)

    def probe(self,f,entry=MAIN):
        m=self.memory
        self.f,self.entry,self.trace,self.diag,self.pair=f,entry,"-",[],[]
        m.reset(0x20000)
        m.put_bytes(STATE,bytes(0x18000))
        self.user=bytes(20) if f.user_zero else br.ADDRESS
        m.put_bytes(USER,self.user)
        core=STATE+(0xb70 if entry==0x5af2180 else 0)
        self.idx=core+0xb78
        if f.restricted:
            put(m,self.idx,TREE,0,1)
            m.write(TREE+0xe6,2,1)
            m.put_bytes(TREE+8,self.user)
        m.write(STATE+0x2a8,1,f.paused)
        put(m,STATE+0x90,2,PAIRS,2)
        put(m,PAIRS,1,0,0,0,3,0,0,0)
        put(m,STATE+0xa8,4,META,4)
        put(m,core+0x3ad8,2,BOOKS,2)
        base,other=(1,3) if f.asset==0 else (3,1)
        if f.mode in (1,8):
            put(m,STATE+0x290,FIXED,0,1)
            m.write(FIXED+0x62,2,1)
            put(m,FIXED+8,base)
        if f.mode>=2:
            put(m,STATE+0xd8,1,MAP,1)
            put(m,MAP,0,base,41)
            put(m,STATE+0x168,1,ROW,int(f.mode!=2))
            put(m,ROW+0x98,42 if f.mode==3 else 41)
            put(m,ROW+0x18,base if f.mode!=9 else other)
            put(m,ROW+0x38,base if f.mode in (6,9) else other)
            put(m,META+0x158*other+0x50,2,VECTOR,{4:0,5:2}.get(f.mode,1))
            put(m,VECTOR,1-f.asset,f.asset)
        put(m,ROWS,int(f.lots!=0),f.lots,f.tif,2<<8,f.price,f.asset,f.ask+(f.client<<16))
        m.put_bytes(ROWS+0x33,br.CLIENT)
        put(m,EXTRA,0,8,0,0,8,0,1,2,3,4,5,6)
        try:
            x.Machine.run(self,entry,{x.RDI:RESULT,x.RSI:ROWS,x.RDX:USER,x.RCX:EXTRA,x.R8:STATE,x.R9:f.flag})
        except Indexed:
            status=0
            self.trace+="p"
        else:
            status=m.read(RESULT,2)
        payload=[]
        if status==0:
            payload=self.pair
        elif status==0x1a2:
            payload=[m.read(RESULT+0x40,8),m.bytes_at(RESULT+0x49,16).hex() if m.read(RESULT+0x48,1) else "-",
                     m.read(RESULT+0x59,1)]
        elif status in (0xc8,0x188):
            payload=[m.read(RESULT+4,4),*[m.read(RESULT+k,8) for k in (8,16,24,32)]]
        else:
            require(status==0x155,"rejection")
        return " ".join(map(str,[self.trace,m.read(ROWS+32,8),status,*payload,m.read(STATE+0x2a8,1),
                                 self.present(),*self.diag]))


def cases():
    yield Fixture()
    yield Fixture(reason=11)
    yield Fixture(reason=11,flag=1,asset=1)
    for mode in range(1,10):
        yield Fixture(mode=mode,price=100000000)
    yield Fixture(mode=7,lots=0)
    yield Fixture(mode=7,price=99999000,ask=0)
    yield Fixture(mode=7,price=99999001,asset=1)
    yield Fixture(mode=4,user_zero=1)
    yield Fixture(mode=4,restricted=1)
    yield Fixture(mode=4,paused=1)
    yield Fixture(mode=7,price=MAX)
    yield Fixture(mode=7,price=0,ask=0)
    yield Fixture(reason=MAX,flag=1)
    yield Fixture(client=0,priority=0)
    yield Fixture(mode=7,price=99998999)
    yield Fixture(mode=7,asset=1,ask=0)
    rng=random.Random(MAIN)
    for i in range(1700):
        yield Fixture(mode=rng.choice([0,0,0,0,1,2,3,4,5,6,7,7,7,8,9,9]),
            asset=i%2,price=rng.choice([0,1,1000,99998999,99999000,99999001,100000000,MAX,rng.randrange(100000000)]),
            lots=rng.choice([0,1,10,100,MAX]),ask=rng.randrange(2),tif=rng.randrange(5),
            client=rng.randrange(2),flag=rng.randrange(2),reason=rng.choice([0,0,1,2,9,MAX]),
            user_zero=int(i%9==0),restricted=int(i%5==0),paused=int(i%7==0),oid=rng.getrandbits(64),
            priority=rng.randrange(2))


def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"spot.inputs").write_bytes(inputs)
    replay=Replay(image)
    expected=[]
    variants={}
    for i,f in enumerate(tasks):
        try:
            expected.append(replay.probe(f))
        except Exception:
            print(i,f,[hex(k) for k in list(replay.cache)[-6:]])
            raise
    raw="".join(row+"\n" for row in expected).encode()
    for entry in VARIANTS:
        rows=expected if entry==MAIN else [replay.probe(f,entry) for f in tasks]
        projected="".join(row+"\n" for row in rows).encode()
        (OUT/f"spot-{entry:x}.target").write_bytes(projected)
        variants[hex(entry)]=digest(projected)
        for i,row in enumerate(rows):
            require(row==expected[i],f"{entry:#x} {i}: {row} vs {expected[i]}")
    (OUT/"spot.target").write_bytes(raw)
    functions={}
    for addr in sorted((replay.real & replay.cache.keys())|set(VARIANTS)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    counts=Counter(row.split()[2] for row in expected)
    print(hex(MAIN),len(tasks),"decisions",counts,flush=True)
    return dict(sha256=TARGET,inputs=digest(inputs),functions=functions,steps=replay.steps,
                cases=len(tasks),variants=variants,decisions=counts,outputs=digest(raw)),{"spot":expected}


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
        if b.split()[2]=="341":
            # A failed preparation discards the local copy of the order.
            fields=b.split()
            fields[1]="-"
            b=" ".join(fields)
        require(a == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)




def bindings(image):
    rel=image.relative()
    require(all(rel.get(s,s)==a for s,a in SLOTS.items()),"slots")
    edges=[]
    sites=[(MAIN,0x22e9a72,0x2c267b0),(0x2c267b0,0x2c267e6,0x64e4ea8),
           (0x2c267b0,0x2c2697b,0x26dc590),(0x46aae30,0x46aae72,0x64e5a60)]
    for j,(entry,(market,effects,_)) in enumerate(VARIANTS.items()):
        timed=entry!=MAIN
        for a,b,dest in [(0x22e83ea,0x5af39f0,0x64e4ee0),(0x22e8505,0x5af3aae,0x64e4ee8),
            (0x22e8551,0x5af3af7,0x64e4ee8),(0x22e9c23,0x5af3f1d,market),
            (0x22e9c53,0x5af3f4f,effects),(0x22e9c9e,0x5af3fad,0x46aae30),(0x22e9fbe,0x5af4214,0x46aae30)]:
            sites.append((entry,entry+b-0x5af3990 if timed else a,dest))
        if timed:
            sites.extend([(entry,entry+0x5af4d1b-0x5af3990,0x64e4ea8),
                          (entry,entry+0x5af4d8c-0x5af3990,0x51d3200)])
        sites.append([(0x2c31c70,0x2c3215e,entry),(0x5573d40,0x557422e,entry),(0x55746e0,0x5574bce,entry)][j])
    for parent,pc,dest in sites:
        n=6 if dest in SLOTS else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"spot edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges,slots={hex(k):hex(v) for k,v in SLOTS.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    for entry in VARIANTS:
        edits=[(0x3c0f701,3,1,0),(0x3c0f788,4,1,0),(0x3c0f7a3,9,0x94,0x95),(0x3c06ac0,9,1,0)]
        for pc,alt,i,old,new in [
            (0x22e8469,0x5af3a11,14,0x19,0x1a),(0x22e8473,0x5af3a1b,9,0x18,0x17),
            (0x22e8582,0x5af3b2f,12,0x84,0x85),(0x22e85a1,0x5af3b71,13,0x44,0x45),
            (0x22e85b0,0x5af3b83,9,0x44,0x45),(0x22e9c91,0x5af3f84,1,0x84,0x85),
            (0x2c267d9,0x5af4d0e,3,1,0),(0x2c267e2,0x5af4d17,3,4,5)]:
            edits.append((pc if entry==MAIN else entry+alt-0x5af3990,i,old,new))
        edits.append((0x2c2682c,15,0x84,0x85) if entry==MAIN else (entry+0x5af4d5f-0x5af3990,15,0x74,0x75))
        for address,i,old,new in edits:
            require(blob(image,address,1)[0]==old,f"mutation source {address:#x}: {blob(image,address,1).hex()}")
            changed=Replay(image,{address:new}).probe(tasks[i],entry)
            require(changed!=outputs[i],f"undetected {address:#x} {i} {changed}")
            records.append(dict(entry=hex(entry),at=hex(address),index=i,original=old,replacement=new,before=outputs[i],after=changed))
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
    print(TARGET,len(expected["spot"]),"spot book decisions per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body, encoding="utf-8")
    else:
        require(body==path.read_text(encoding="utf-8"),"replay drift")


if __name__=="__main__":
    main()
