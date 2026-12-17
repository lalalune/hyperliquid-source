"""RE-010. Paired order operation construction at 0x22e9e93 on #115."""
import argparse
from collections import Counter
from dataclasses import dataclass,replace
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-paired-scan"/"verify.py"
spec=importlib.util.spec_from_file_location("co",SOURCE)
co=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=co
spec.loader.exec_module(co)
p,x,ROOT,WORK,OUT=co.p,co.x,co.ROOT,co.WORK,co.WORK/"spot-paired-plan"
require,digest,blob,put=co.require,co.digest,co.blob,co.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==co.TARGET,"node #115")
STATE,MAX,LIMIT,MAIN,VARIANTS=co.STATE,co.MAX,co.LIMIT,co.MAIN,co.VARIANTS
UNIT=co.UNIT
OPS={MAIN:0x2c22790,0x5af3990:0x55556a0,0x5af2180:0x55581e0}
SLOTS={**co.SLOTS,0x64e4ed8:0x3c4b1a0}
bu=co.av


@dataclass(frozen=True)
class Fixture(co.Fixture):
    other_decimals:int=8
    reduce:int=0
    quote:int=0

    def line(self):
        return " ".join(map(str,[self.other_decimals,self.reduce,self.quote,self.client,self.user_zero,
                                 self.restricted,self.paused,super().line()]))


class End(Exception):
    pass


class Replay(co.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real.add(0x3c4b1a0)
        self.memory.statics.update(SLOTS)
        self.calls.update({0x229a580:self.alloc,0x5ab74d0:self.alloc})

    def setup(self,f):
        super().setup(f)
        other=(3,1)[f.asset]
        self.memory.write(bu.META+0x158*other+0x49,1,f.other_decimals)
        self.memory.write(bu.ROWS+0x31,1,f.reduce)
        for k in (0,1):
            put(self.memory,bu.PAIRS+32*k+8,f.quote)
        if f.quote:
            addr=co.COINS+(8 if f.layout&1 else 32)
            if self.memory.read(addr,8)==0:
                put(self.memory,addr,f.quote)

    def report(self,c):
        if c.regs[x.RDI] in (4,5):
            return bu.Replay.diagnostic(self,c)
        return super().report(c)

    def alloc(self,c):
        n=c.regs[x.RDI]
        if n==0xe8:
            return super().alloc(c)
        require(n in (16,32,0x98),f"operation allocation {n}")
        c.regs[x.RAX]=self.ptr
        self.ptr+=n

    def step(self,row):
        r,m=self.regs,self.memory
        if row.va==self.entry:
            self.setup(self.f)
        if row.va==OPS[self.entry]:
            require(r[x.RSI]==STATE and m.bytes_at(r[x.RDX],20)==self.user,"state/user")
            require(m.bytes_at(r[x.RCX],96)==m.bytes_at(bu.EXTRA,96),"spot extras")
            at,primary=r[x.R8],r[x.R9]
            def order(ptr):
                return [*[m.read(ptr+i,8) for i in (0,8)],m.read(ptr+16,1),m.read(ptr+25,1),
                        m.read(ptr+32,8),m.read(ptr+40,8),m.read(ptr+48,1),m.read(ptr+49,1),
                        m.bytes_at(ptr+51,16).hex() if m.read(ptr+50,1) else "-"]
            def vector(ptr):
                base,n=[m.read(ptr+i,8) for i in (8,16)]
                require(n<=16,"operation vector")
                return [n,*[m.read(base+k*8,8) for k in range(2*n)]]
            tag=m.read(at,8)
            active=[tag,*order(primary),m.read(at+0x90,8),*vector(at+0x78)]
            if tag==1:
                active.extend([*order(at)[1:],*vector(at+0x48),m.read(at+0x60,8),m.read(at+0x68,8),m.read(at+0x70,1)])
            else:
                require(tag in (2,3),"operation tag")
            self.active=active
            raise End
        return x.Machine.step(self,row)

    def probe(self,f,entry=MAIN):
        self.real.update(OPS.values())
        try:
            bu.Replay.probe(self,f,entry)
        except End:
            pass
        else:
            status=self.memory.read(bu.RESULT,2)
            require(status==0x155,f"conversion {status}")
            self.active=[status]
        return " ".join(map(str,[*self.active,self.reports,self.memory.read(STATE+0x2a8,1),self.present(),*self.diag]))


def cases():
    for f in list(co.cases())[:38]:
        yield Fixture(**vars(f))
    yield Fixture(ask=1,price=30_000_000,quote=2,client=0,reduce=1)
    yield Fixture(other_decimals=2,decimals=5,asset=1,quote=2)
    yield Fixture(missing=4,user_zero=1,paused=1)
    yield Fixture(missing=3,restricted=1)
    yield Fixture(missing=3,restricted=0)
    for lots in (92_233_720_368,92_233_720_369):
        for side in (0,1):
            level=(UNIT-1,lots-1,1)
            yield Fixture(ask=side,lots=lots,total=MAX,price=1,
                          first=level if side else (),second=() if side else level)
    yield Fixture(decimals=19,other_decimals=1)
    yield Fixture(decimals=1,other_decimals=19)
    yield Fixture(price=UNIT)
    yield Fixture(tif=3,price=UNIT,asset=1,quote=2)
    yield Fixture(tif=2,price=UNIT,asset=1,quote=2)
    rng=random.Random(0x22e9e93)
    pick=rng.choice
    for row in list(co.cases())[38:]:
        f=Fixture(**vars(row))
        yield replace(f,quote=pick([0,2]),reduce=rng.getrandbits(1),other_decimals=pick([0,2,8,9,18,19]),
             client=rng.getrandbits(1),paused=rng.getrandbits(1),user_zero=rng.getrandbits(1),
             restricted=rng.getrandbits(1),price=pick([f.price]*5+[UNIT+1]))
    for _ in range(300):
        ask=rng.getrandbits(1)
        yield Fixture(ask=ask,tif=pick([1,2,3]),price=pick([1,1000,20_000_000]) if ask else pick([90_000_000,UNIT,MAX]),
             asset=rng.getrandbits(1),first=(30_000_000,1,2,50_000_000,7,8),
             second=(62_000_000,5,6,59_000_000,1,1),decimals=pick([1,4,6,8]),other_decimals=pick([1,7,8]),
             client=rng.getrandbits(1),reduce=rng.getrandbits(1),quote=pick([0,2]),own=rng.randrange(65536),
             lots=rng.randrange(1,60),total=pick([MAX,900_000_000,2_000_000_000]),layout=rng.randrange(4))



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
    counts=Counter(row.split()[0] for row in expected)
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
        require(a == b, f"case {i}: Rust {a}, target {b}")
    return digest(actual)




def bindings(image):
    result=co.bindings(image)
    rel=image.relative()
    require(all(rel.get(k,k)==v for k,v in SLOTS.items()),"operation slots")
    result["slots"]={hex(k):hex(v) for k,v in SLOTS.items()}
    for entry,consumer in OPS.items():
        for plain,timed,dest in [(0x22e9579,0x5af4897,0x47172c0),(0x22e958e,0x5af48ac,0x3ed2180),
            (0x22e97b4,0x5af4aee,0x64e4ee8),(0x22e9856,0x5af4b92,0x229a580 if entry==MAIN else 0x5ab74d0),
            (0x22e9952,0x5af4ef9,0x229a580 if entry==MAIN else 0x5ab74d0),(0x22e9969,0x5af4f13,0x64e4ed8),
            (0x22e9989,0x5af4f34,0x64e4ed8),(0x22e9716,0x5af4a38,0x64df480),
            (0x22e9738,0x5af4a5a,0x64df508),(0x22e9e62,0x5af4072,0x64df508),(0x22e9e93,0x5af409e,consumer)]:
            pc=plain if entry==MAIN else entry+timed-0x5af3990
            n=6 if dest in SLOTS else 5
            raw=blob(image,pc,n)
            require(image.fde(pc)[0]==entry and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                    and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"plan edge {pc:#x}")
            result["edges"].append([hex(entry),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    for entry in VARIANTS:
        edits=[(0x3c4b1d9,39,0x91,0x90)]
        for pc,alt,i,old,new in [
            (0x22e95b4,0x5af48d2,0,16,8),(0x22e95cb,0x5af48e9,3,2,3),(0x22e95f5,0x5af4915,4,3,2),
            (0x22e97e3,0x5af4b20,0,2,1),(0x22e97f2,0x5af4b30,51,1,2),(0x22e9814,0x5af4b50,43,0x30,0x2f),
            (0x22e983d,0x5af4b79,38,0,1),(0x22e984c,0x5af4b88,1,0x84,0x85),
            (0x22e98c3,0x5af4c07,0,1,2),
            (0x22e9977,0x5af4f20,0,0x84 if entry==MAIN else 0x74,0x85 if entry==MAIN else 0x75),
            (0x22e9994,0x5af4f3e,0,0x85 if entry==MAIN else 0x75,0x84 if entry==MAIN else 0x74),
            (0x22e96a7,0x5af49cc,0,0x42 if entry==MAIN else 0x32,0x43 if entry==MAIN else 0x33),
            (0x22e966c,0x5af4987,0,0x30 if entry==MAIN else 0x20,0x31 if entry==MAIN else 0x21),
            (0x2c267e2,0x5af4d17,47,4,5)]:
            edits.append((pc if entry==MAIN else entry+alt-0x5af3990,i,old,new))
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
    print(TARGET,len(expected["spot"]),"paired plan cases per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
