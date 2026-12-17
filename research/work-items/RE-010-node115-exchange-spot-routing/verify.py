"""RE-010. Spot wrapper routing and adjusted failure on node #115."""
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
SOURCE=HERE.parent/"RE-010-node115-exchange-spot-borrow"/"verify.py"
spec=importlib.util.spec_from_file_location("candidate",SOURCE)
av=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=av
spec.loader.exec_module(av)
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"spot-routing"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,1<<63
MAIN=0x22e7ad0
VARIANTS={MAIN:(0x2bb2ec0,0x2bb33a0,0x2c3b470,0x2c31c70),
          0x5af0be0:(0x547d910,0x547e210,0x5591ce0,0x5573d40),
          0x5af0760:(0x547d430,0x547ddf0,0x558bb80,0x55746e0)}
SLOTS={0x64df480:0x6355830,0x64dfb50:0x64dfb50,0x64e4ea8:0x4524e40}
DEST,TREE=STATE+0xf000,STATE+0xf800


@dataclass(frozen=True)
class Fixture(av.Fixture):
    operation:int=0x1a2
    restricted:int=0
    user_zero:int=0
    absent:int=0


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=self.real|set(av.VARIANTS)|{0x2c74c60,0x26dc590,0x51d3200}
        self.memory.statics.update(SLOTS)
        self.slots.update({0x6355830:self.alloc,0x64dfb50:self.compare,0x4524e40:self.diagnostic})
        for _,short,ordinary,adjusted in VARIANTS.values():
            self.calls.update({short:self.shortfall,ordinary:self.ordinary,adjusted:self.adjusted})

    def alloc(self,c):
        require(c.regs[x.RDI]==0xe8,"single key tree")
        c.regs[x.RAX]=TREE

    def compare(self,c):
        left,right,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require(n==20,"restriction key")
        a,b=(self.memory.bytes_at(p,n) for p in (left,right))
        c.regs[x.RAX]=((a>b)-(a<b))&MAX

    def diagnostic(self,c):
        if c.regs[x.RDI]!=9:
            return super().report(c)
        self.diag.append((9,self.memory.read(STATE+0x7bc,1),self.present()))

    def present(self):
        m=self.memory
        n=m.read(self.idx+16,8)
        if not n:
            return 0
        ptr=m.read(self.idx,8)
        require(n==1 and m.read(ptr+0xe6,2)==1 and m.bytes_at(ptr+8,20)==self.user,"restriction")
        return 1

    def shortfall(self,c):
        require(c.memory.bytes_at(c.regs[x.RDI],20)==self.user and c.regs[x.RSI]==av.ROWS,"shortfall first")
        self.trace+="c"

    def account(self,c):
        require(c.regs[x.RDI]==STATE+0x670 and c.memory.bytes_at(c.regs[x.RSI],20)==self.user,"position")
        c.regs[x.RAX]=av.USERDATA

    def lookup(self,c):
        require(c.regs[x.RDI]==STATE+0x3f0 and c.memory.bytes_at(c.regs[x.RSI],20)==self.user,"spot user")
        self.trace+="s"
        c.regs[x.RAX]=av.MAP

    def operation(self,c,ptr,route,extra):
        m=self.memory
        require(m.bytes_at(ptr+0x48,96)==m.bytes_at(av.EXTRA,96),"order extras")
        require(c.regs[x.RSI]==STATE,"exchange")
        self.route=[route,m.read(ptr+8,8),m.read(ptr+32,8),m.read(ptr+16,1),
            m.bytes_at(ptr+51,16).hex() if m.read(ptr+50,1) else "-",*extra]
        result=c.regs[x.RDI]+(0 if route else 16)
        m.put_bytes(result,bytes(112))
        m.write(result,2,self.f.operation)
        m.write(result+2,1,29)

    def ordinary(self,c):
        m=c.memory
        ptr=m.read(c.regs[x.RSP]+8,8)
        require(m.bytes_at(c.regs[x.RDX],20)==self.user and c.regs[x.R8]==1,"ordinary user/token")
        self.operation(c,ptr,0,[m.read(m.read(ptr+0xb0,8),1)])

    def adjusted(self,c):
        m=c.memory
        ptr=c.regs[x.RDX]
        require(m.bytes_at(ptr+0xc0,20)==self.user,"adjusted user")
        self.operation(c,ptr,1,[m.read(ptr+k,8) for k in (0xa8,0xb0,0xb8)])

    def run(self,entry,args,stack=()):
        m=self.memory
        f=self.f
        self.idx=STATE+0xb78+av.VARIANTS[entry][0]
        self.user=bytes(20) if f.user_zero else av.ADDRESS
        m.put_bytes(av.USER,self.user)
        m.put_bytes(av.MODE+0x48,self.user)
        if f.restricted:
            put(m,self.idx,TREE,0,1)
            m.write(TREE+0xe6,2,1)
            m.put_bytes(TREE+8,self.user)
        put(m,av.EXTRA,LIMIT if f.absent else 0,8,0,0,8,0,1,2,3,4,5,6)
        self.diag=[]
        self.route=[]
        x.Machine.run(self,self.wrapper,{x.RDI:DEST,x.RSI:av.ROWS,x.RDX:av.USER,x.RCX:av.EXTRA,x.R8:STATE})
        # Parent probe owns fixture construction. Its direct helper return
        # is not part of the wrapper result.
        put(m,av.RESULT,2,0)

    def probe(self,f,entry=MAIN):
        self.wrapper=entry
        super().probe(f,VARIANTS[entry][0])
        m=self.memory
        status=m.read(DEST,2)
        return " ".join(map(str,[self.trace,*self.route,status,m.read(DEST+2,1) if status==0xf1 else 0,
            m.read(STATE+0x7bc,1),self.present(),len(self.diag),*[v for row in self.diag for v in row]]))


def cases():
    yield Fixture()
    yield Fixture(operation=0x1a3)
    yield Fixture(operation=0x1a3,restricted=1)
    yield Fixture(operation=0x1a3,user_zero=1)
    yield Fixture(operation=0x1a3,absent=1)
    yield Fixture(operation=0x1a3,tif=0)
    yield Fixture(operation=0x1a3,fail=1)
    yield Fixture(operation=0xf1)
    yield Fixture(operation=0x69)
    rng=random.Random(MAIN)
    for row in av.cases():
        if row.mode==4 and row.sized and row.ask and row.limit and not row.reduce:
            yield Fixture(**vars(row),operation=rng.choice([0x1a3,0x1a3,0x1a2,0xf1,0x69]),
                          restricted=rng.randrange(2),user_zero=int(rng.randrange(4)==0),absent=int(rng.randrange(10)==0))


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
    counts=Counter(row.split()[1] for row in expected)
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
    rel=image.relative()
    slots=av.SLOTS|SLOTS
    require(all(rel.get(s,s)==a for s,a in slots.items()),"slots")
    edges=[]
    sites=[(MAIN,0x22e7e80,0x2c74c60),(0x2c74c60,0x2c74d1a,0x64dfb50),
           (0x2c74c60,0x2c74db9,0x26dc590),(0x2c74c60,0x2c74dcb,0x64e4ea8)]
    for entry,(plan,short,ordinary,adjusted) in VARIANTS.items():
        for offset,dest in [(0x3d,short),(0x73,plan),(0x193,ordinary),
                            (0x372 if entry==MAIN else 0x36f,adjusted)]:
            sites.append((entry,entry+offset,dest))
        if entry!=MAIN:
            sites.extend([(entry,entry+0x3ab,0x51d3200),(entry,entry+0x3bc,0x64e4ea8)])
    for parent,pc,dest in sites:
        n=6 if dest in slots else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"spot edge {pc:#x}")
        edges.append([hex(parent),hex(pc),raw.hex(),hex(rel.get(dest,dest))])
    return dict(edges=edges,slots={hex(k):hex(v) for k,v in slots.items()})


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    for entry in VARIANTS:
        edits=[(entry+pc-MAIN,i,old,new) for pc,i,old,new in [
            (0x22e7b17,4,0x78,0x79),(0x22e7b50,5,3,2),(0x22e7d26,0,0x84,0x85),
            (0x22e7cd8,5,0x28,0x30),(0x22e7cdd,0,0x30,0x28),(0x22e7d50,0,0x78,0x70)]]
        if entry==MAIN:
            edits.extend([(0x2c74c7a,1,0xa3,0xa4),(0x2c74c88,1,0,1),(0x2c74dc4,1,9,8),
                (0x22e7eef,1,0xa3,0xa4),(0x22e7ef6,1,12,13),(0x22e7ef9,1,0xf1,0xf2)])
        else:
            edits.extend([(entry+pc-0x5af0be0,1,old,new) for pc,old,new in [
                (0x5af0f5d,0xa3,0xa4),(0x5af0f6a,0,1),(0x5af0f98,9,8),
                (0x5af0fa3,12,13),(0x5af0fa6,0xf1,0xf2)]])
        for address,i,old,new in edits:
            require(blob(image,address,1)[0]==old,f"mutation source {address:#x}: {blob(image,address,1).hex()}")
            changed=Replay(image,{address:new}).probe(tasks[i],entry)
            require(changed!=outputs[i],f"undetected {address:#x} {i} {changed}")
            records.append(dict(at=hex(address),index=i,original=old,replacement=new,before=outputs[i],after=changed))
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
    print(TARGET,len(expected["spot"]),"spot routing decisions per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
