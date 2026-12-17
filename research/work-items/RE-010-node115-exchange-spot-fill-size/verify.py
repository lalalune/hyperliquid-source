"""RE-010. Spot maker-size writes and outcome lists on node #115."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-fill-size"/"verify.py"
spec=importlib.util.spec_from_file_location("perp_sizes",SOURCE)
az=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=az
spec.loader.exec_module(az)
p,x,ROOT,WORK,OUT=az.p,az.x,az.ROOT,az.WORK,az.WORK/"spot-fill-size"
require,digest,blob,put=az.require,az.digest,az.blob,az.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==az.TARGET,"node #115")
STATE,BOOK,LEVEL,MAKER,DIFF,RECORD=az.STATE,az.BOOK,az.LEVEL,az.MAKER,az.DIFF,az.RECORD
STATUS,CANCEL,LIST,IDS,FILLED,USER=az.STATUS,az.CANCEL,az.LIST,az.IDS,az.FILLED,az.USER
cases=az.cases
MAIN,TIMED=0x23f0a80,0x5905cf0
VARIANTS={MAIN:(0x23f20a6,0x23f1fc6,0x23f27ec,0x25da200,0x5ec7c0),
    TIMED:(0x59073b6,0x59072d0,0x590781c,0x5192240,0x936f04),
    0x590da50:(0x590f116,0x590f030,0x590f57c,0x5192240,0x936f4c)}
REAL={0x25da200,0x5192240}


class Replay(az.Replay):
    def __init__(self,image,patches=None):
        super().__init__(image,patches)
        self.real=REAL
        self.calls.update({0x4dcc420:self.lookup,0x4da66e0:self.entry})

    def copy(self,c):
        dst,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        require((dst,n) in ((RECORD,0x2c8),(FILLED,0x288)),"copy")
        c.memory.copy(dst,src,n)
        c.regs[x.RAX]=dst

    def step(self,row):
        if row.va==self.stop:
            raise az.End
        if row.va in (self.start,self.empty):
            self.base=self.regs[x.RSP]-0x1600
            self.regs[x.RSP]=s=self.base
            f,m=self.f,self.memory
            put(m,s+0x18,MAKER)
            put(m,s+0x28,BOOK)
            put(m,s+self.vec-0x20,0,0,0,0)
            put(m,s+self.vec,2,STATUS,0,1,FILLED,0,1,CANCEL,0)
            put(m,s+self.vec+0x68,f.remaining,f.traded)
            if self.timed:
                put(m,s+0x688,BOOK+0x118,LEVEL)
            else:
                put(m,s+0x220,BOOK+0x118)
                m.write(s+0x24c,4,f.maker)
            m.put_bytes(s+self.fill,bytes(range(256))*2+bytes(range(136)))
            put(m,s+self.fill+0x250,f.price,f.asset,f.fill)
            put(m,s+self.fill+0x2c0,DIFF)
        return x.Machine.step(self,row)

    def probe(self,f,entry=MAIN):
        self.f=f
        self.logs=[]
        self.start,self.empty,self.stop,_,_=VARIANTS[entry]
        self.timed=entry!=MAIN
        self.vec,self.fill=(0x110,0x1210) if self.timed else (0x140,0x1270)
        m=self.memory
        m.reset(0x4000)
        m.put_bytes(STATE,bytes(0x3000))
        put(m,LIST,1,IDS,0)
        put(m,DIFF,1,RECORD,0)
        put(m,MAKER+0xb0,f.price)
        m.write(MAKER+0xd2,1,f.side)
        put(m,MAKER+0xe0,f.old)
        put(m,MAKER+0xf0,f.oid)
        m.put_bytes(MAKER+0xf8,USER)
        put(m,BOOK+0x108,99)
        put(m,BOOK+0x118,f.book)
        put(m,LEVEL+0x70,f.level)
        try:
            self.run(self.start if f.present else self.empty,
                {x.R13:BOOK,x.R12:BOOK,x.RBP:MAKER,x.R14:f.maker,x.RDX:f.maker,x.R15:LEVEL})
        except az.End:
            pass
        s=self.base+self.vec
        row=[m.read(MAKER+0xe0,8),m.read(BOOK+0x118,8),m.read(LEVEL+0x70,8),m.read(s+0x68,8),
             m.read(s+0x70,8),m.read(BOOK+0x108,8),m.read(s+0x28,8)]
        if m.read(s+0x28,8):
            require(m.bytes_at(FILLED,0x288)==m.bytes_at(self.base+self.fill,0x288),"fill record")
        row.append(m.bytes_at(RECORD,77).hex() if m.read(DIFF+16,8) else "-")
        for at,size,count,off in [(STATUS,32,0x10,28),(CANCEL,40,0x40,32)]:
            n=m.read(s+count,8)
            row.append(n)
            for i in range(n):
                addr=at+i*size
                require(m.bytes_at(addr+8,20)==USER,"outcome user")
                row.extend([m.read(addr,8),m.read(addr+off,1)])
        row.append(m.read(IDS,8) if m.read(LIST+16,8) else "-")
        row.append(len(self.logs))
        return " ".join(map(str,row))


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
    counts=Counter(f"status={f.maker} fill={f.present}" for f in tasks)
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
    require(image.relative().get(0x64e4ea8)==0x4524e40,"overflow")
    tables={}
    edges=[]
    for parent,(_,_,stop,helper,table) in VARIANTS.items():
        def site(a,b):
            return a if parent==MAIN else parent+b-TIMED
        raw=blob(image,table,16)
        dests=tuple(table+v for v in struct.unpack("<iiii",raw))
        require(dests==(site(0x23f25ea,0x5907633),site(0x23f2674,0x59076b8),
                        site(0x23f26ed,0x590772c),stop),"outcome table")
        tables[hex(parent)]=[hex(table),raw.hex(),*[hex(v) for v in dests]]
        for pc,dest in [(site(0x23f20f0,0x59073fe),helper),
                        (site(0x23f27aa,0x59077df),0x2db9060 if parent==MAIN else 0x4dcc420),
                        (site(0x23f27b7,0x59077ec),0x2421970 if parent==MAIN else 0x4da66e0)]:
            raw=blob(image,pc,5)
            require(image.fde(pc)[0]==parent and raw[0]==0xe8 and
                    pc+5+struct.unpack("<i",raw[1:])[0]==dest,f"call {pc:#x}")
            edges.append([hex(parent),hex(pc),raw.hex(),hex(dest)])
    return dict(tables=tables,edges=edges)


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["spot"]
    records=[]
    for entry,(_,_,_,helper,_) in VARIANTS.items():
        edits=[]
        for a,b,i,old,new in [
            (0x23f20bb,0x59073c6,0,0x29,0x01),(0x23f20fe,0x590740c,0,0x29,0x01),
            (0x23f2127,0x5907435,0,0x01,0x29),(0x23f24eb,0x590753c,0,0x85,0x84),
            (0x23f256b,0x59075b7,1,0,1),(0x23f2663,0x59076a7,2,2,3),
            (0x23f26ea,0x5907729,3,10,9),(0x23f2763,0x590779d,4,9,10),
            (0x23f2582,0x59075cf,0,8,0)]:
            edits.append((a if entry==MAIN else entry+b-TIMED,i,old,new))
        for off,old,new in [(0x1c,0x84,0x85),(0x64,2,3),(0x80,0x38,0x30),
                            (0xcf,0x29,0x01),(0xfd,0x01,0x29),(0x10e,0x29,0x01),
                            (0x12f,0x01,0x29),(0x136,0x70,0x78)]:
            # The timed underflow path also writes zero at 0x5192361.
            if helper==0x5192240 and off>=0x12f:
                off+=8
            edits.append((helper+off,0,old,new))
        for pc,i,old,new in edits:
            require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
            changed=Replay(image,{pc:new}).probe(tasks[i],entry)
            require(changed!=outputs[i],f"undetected {pc:#x} {i} {changed}")
            records.append(dict(entry=hex(entry),at=hex(pc),index=i,original=old,replacement=new,before=outputs[i],after=changed))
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
    print(TARGET,len(expected["spot"]),"spot fill size cases per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
