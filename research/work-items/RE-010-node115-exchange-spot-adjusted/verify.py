"""RE-010. Adjusted spot settlement at 0x2c31c70 on node #115."""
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
p,x,ROOT,WORK,OUT=av.p,av.x,av.ROOT,av.WORK,av.WORK/"spot-adjusted"
require,digest,blob,put=av.require,av.digest,av.blob,av.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==av.TARGET,"node #115")
STATE,MAX,LIMIT=av.STATE,av.MAX,1<<63
br,am=av.av,av.av.av
MAIN=0x2c31c70
# Entry -> snapshot, withdraw, market, restore, finish, adjust, apply.
VARIANTS={MAIN:(0x2a8a360,0x2a890d0,0x22e8390,0x2a88380,0x2a8a000,0x2a8bc40,0x2a89500),
  0x5573d40:(0x55a2550,0x55a01a0,0x5af3990,0x5588670,0x55a2050,0x5609fb0,0x55a07e0),
  0x55746e0:(0x55a22c0,0x559ff80,0x5af2180,0x55883a0,0x55a1de0,0x5609df0,0x55a12e0)}
SLOTS={**av.SLOTS,0x64e6498:0x369a210,0x64e71a0:0x4215880,0x64e7180:0x369b360,
       0x64df508:0x64df508,0x64e71a8:0x64fd9b0}
REAL={0x2b41610,0x4ecead0,0x4215880,0x4556410,0x45584b0,0x26dc590,0x51d3200,0x2a83ef0,0x5580d10,
      0x55806e0,0x2b6e540,0x4ef4560,0x4ef46d0,0x582c0a0,0x26f7eb0,0x26f6ff0}
ROWS,RESULT,POS,TREE=br.ROWS,av.DEST,br.USERDATA,av.TREE
WIN,CTRL=am.WIN,am.CTRL


@dataclass(frozen=True)
class Fixture:
    user:int=0
    quote:int=0
    required:int=101
    plan:int=1
    actual:int=101
    check:int=0
    status:int=0x1a2
    failure:int=0
    before:int=100
    limit:int=120
    after:int=110
    new_limit:int=100
    extra:int=0
    pre_denom:int=100
    pre_numer:int=130
    post_denom:int=110
    post_numer:int=120
    skip:int=0
    restricted:int=0
    moves:int=0

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Replay(av.Replay):
    def __init__(self,image,patches=None):
        # Use the preceding restriction-tree helpers without invoking
        # the outer wrapper's placement and planning hooks.
        x.Machine.__init__(self,image,patches)
        self.memory.statics.update(SLOTS)
        self.memory.statics.update({0x64fd9f0:0,0x64fd9a8:0})
        self.real=REAL|{v[i] for v in VARIANTS.values() for i in (0,1,3,4)}
        self.slots={0x369a210:self.account,0x6355830:self.alloc,0x64dfb50:self.compare,
                    0x4524e40:self.report,0x369b360:self.empty,
                    0x64df508:lambda c:c.memory.copy(c.regs[x.RDI],c.regs[x.RSI],c.regs[x.RDX])}
        for _,_,market,_,_,adjust,apply in VARIANTS.values():
            self.calls.update({market:self.market,adjust:self.adjust,apply:self.apply})
        for hook,entries in ((self.ratio,[0x369d2c0]),(self.health,[0x2bbc750,0x5494720]),
            (self.clone,[0x24f1660,0x5853850]),(self.withdraw,[0x27622f0,0x5491190]),
            (self.lookup,[0x4716cc0]),(self.drop,[0x2c89630,0x2c94f00,0x5625690,0x5630000])):
            for entry in entries:
                self.calls[entry]=hook
        self.hashes={}

    def drop(self,c):
        self.drops+=1

    def clone(self,c):
        require(c.regs[x.RSI]==POS,"position clone")
        c.memory.copy(c.regs[x.RDI],POS,32)

    def ratio(self,c):
        f=self.f
        require([c.regs[i] for i in (x.RSI,x.RDX,x.RCX)]==[POS,STATE+0x6c8,STATE+0x90],"ratio")
        post="r" in self.trace
        self.trace+="r"
        num,den=(f.post_numer,f.post_denom) if post else (f.pre_numer,f.pre_denom)
        put(c.memory,c.regs[x.RDI],(1+256*(7 if post else 3)) if f.failure==(3 if post else 1) else 0,den,0,num)

    def health(self,c):
        f=self.f
        require([c.regs[i] for i in (x.RDX,x.RCX,x.R8)]==[STATE+0x6c8,STATE+0x90,0],"health")
        post="h" in self.trace
        self.trace+="h"
        require((c.regs[x.RSI]==POS)==post,"snapshot then live")
        require(c.memory.bytes_at(c.regs[x.RSI],56)==c.memory.bytes_at(POS,56),"cloned contents")
        den,num=(f.after,f.new_limit) if post else (f.before,f.limit)
        put(c.memory,c.regs[x.RDI],(1+256*(11 if post else 5)) if f.failure==(4 if post else 2) else 0,
            den,num,31,32,33,f.extra)

    def withdraw(self,c):
        f,m=self.f,c.memory
        ptr=c.regs[x.RDX]
        require(c.regs[x.RSI]==STATE+0x670,"withdraw")
        require([m.read(ptr+k,8) for k in [0,8,16,32,40,48]]==[1,f.required,3,STATE+0x80,STATE+0x6c8,1],"request")
        require(m.bytes_at(ptr+0x4c,20)==self.user,"withdraw key")
        self.trace+="w"
        at=c.regs[x.RDI]
        m.put_bytes(at,bytes(0x118))
        put(m,at,f.plan,6)
        put(m,at+0x108,f.actual,f.check)

    def apply(self,c):
        r=c.regs
        require(r[x.RDI]==STATE and c.memory.bytes_at(r[x.RSI],20)==self.user and
            r[x.RDX]==1 and r[x.RCX]==3 and r[x.R9]==0 and c.memory.read(r[x.R8],8)==self.f.plan,"apply")
        self.trace+="a"

    def market(self,c):
        r,m=c.regs,c.memory
        require(r[x.R8]==STATE and r[x.R9]==0 and m.bytes_at(r[x.RDX],20)==self.user,"market")
        require(m.bytes_at(r[x.RSI],72)==m.bytes_at(ROWS,72) and
                m.bytes_at(r[x.RCX],96)==m.bytes_at(ROWS+72,96),"forwarded row and extras")
        self.trace+="m"
        m.put_bytes(r[x.RDI],bytes(112))
        m.write(r[x.RDI],2,self.f.status)
        m.write(r[x.RDI]+2,1,13)
        m.write(r[x.RDI]+0x50,8,0x8345)

    def adjust(self,c):
        r,m=c.regs,c.memory
        require(r[x.RSI]==STATE and m.bytes_at(r[x.RDX],20)==self.user and r[x.R9]==0,"BLP")
        self.trace+=f".{r[x.RCX]}.{r[x.R8]}"
        m.write(r[x.RDI],2,0x1a2)

    def empty(self,c):
        r=c.regs
        require(r[x.RDI]==STATE+0x670 and c.memory.bytes_at(r[x.RSI],20)==self.user and r[x.RCX]==1,"empty")
        r[x.RAX]=int(not (self.f.skip>>r[x.RDX]&1))

    def lookup(self,c):
        require(c.regs[x.RDI]==STATE+0x3f0 and c.memory.bytes_at(c.regs[x.RSI],20)==self.user,"spot lookup")
        self.trace+="l"
        c.regs[x.RAX]=br.MAP

    def probe(self,f,entry=MAIN):
        m=self.memory
        self.f,self.trace,self.drops=f,"-",0
        m.reset(0x20000)
        m.put_bytes(STATE,bytes(0x18000))
        self.user=(br.ADDRESS,b"\xbb"*20,bytes(20))[f.user]
        core=STATE+(0xb70 if entry==0x55746e0 else 0)
        self.idx=core+0xb78
        if f.restricted:
            put(m,self.idx,TREE,0,1)
            m.write(TREE+0xe6,2,1)
            m.put_bytes(TREE+8,self.user)
        put(m,POS,0,8,0,0,17,18,19)
        put(m,STATE+0x6c8,2,br.RESERVES,0,2)
        for i,key in enumerate(sorted((1,f.quote))):
            put(m,br.RESERVES+0xb8*i,key)
        put(m,ROWS,1,50,1,2<<8,10000001,0,0x10001)
        m.put_bytes(ROWS+0x33,br.CLIENT)
        put(m,ROWS+72,0,8,0,0,8,0,1,2,3,4,5,6,1,f.quote,f.required)
        m.put_bytes(ROWS+0xc0,self.user)
        fn=0x2b6e540 if entry==MAIN else 0x4ef4560
        if (fn,f.user) not in self.hashes:
            self.hashes[fn,f.user]=x.Machine.run(self,fn,{x.RDI:3,x.RSI:5,x.RDX:ROWS+0xc0})
        h=self.hashes[fn,f.user]
        tags=bytearray([255])*16
        tags[h&15]=h>>57
        m.put_bytes(CTRL,tags+tags)
        put(m,core+0x9b0,4,WIN,1,CTRL,15,13,1,3,5)
        put(m,WIN+0xc8,h)
        m.put_bytes(WIN+0xd0,self.user)
        put(m,WIN+0x38,f.moves)
        put(m,core+0xab0,f.moves)
        x.Machine.run(self,entry,{x.RDI:RESULT,x.RSI:STATE,x.RDX:ROWS})
        status=m.read(RESULT,2)
        return " ".join(map(str,[self.trace,status,m.read(RESULT+2,1) if status in (0xf1,0x1a3) else 0,
                   m.read(RESULT+0x50,8) if status==0x1a2 else 0,self.present(),
                   m.read(core+0xab0,8),m.read(WIN+0x38,8)]))


def cases():
    yield Fixture()
    for i in range(1,5):
        yield Fixture(failure=i)
    for i in range(4):
        yield Fixture(plan=i)
    yield Fixture(actual=100)
    yield Fixture(check=1)
    yield Fixture(user=1)
    yield Fixture(required=0)
    yield Fixture(user=2)
    yield Fixture(user=1,extra=LIMIT-1)
    yield Fixture(moves=MAX-1)
    yield Fixture(pre_denom=0)
    yield Fixture(post_denom=0)
    yield Fixture(status=0xf1)
    yield Fixture(status=0x69)
    yield Fixture(status=0x1a3)
    yield Fixture(skip=3,restricted=1)
    yield Fixture(new_limit=110)
    yield Fixture(limit=90)
    yield Fixture(limit=89)
    yield Fixture(failure=4,plan=3)
    yield Fixture(pre_numer=100)
    yield Fixture(post_numer=143)
    yield Fixture(pre_numer=(1<<53)+1,pre_denom=1<<53,post_numer=1,post_denom=1)
    rng=random.Random(MAIN)
    def wide():
        return rng.choice([0,1,2,99,100,(1<<53)-1,1<<53,(1<<53)+1,LIMIT-1,LIMIT,MAX,rng.getrandbits(64)])
    def signed():
        return wide()&(LIMIT-1)
    for i in range(1300):
        required=wide() or 1
        yield Fixture(user=rng.choice([0,0,0,1,2]),quote=rng.choice([0,2]),
            required=required,plan=rng.choice([0,1,2,3] if i%5==0 else [0,1,2]),
            actual=required if i%9 else wide(),check=int(i%17==0),status=rng.choice([0x1a2,0x69,0x1a3,0xf1]),
            failure=rng.randrange(1,5) if i%6==0 else 0,
            before=signed(),limit=signed(),after=signed(),new_limit=signed(),extra=signed(),
            pre_denom=wide(),pre_numer=wide(),post_denom=wide(),post_numer=wide(),
            skip=rng.randrange(8),restricted=int(i%8==0),moves=wide())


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
    counts=Counter(row.split()[1]+":"+row.split()[2] for row in expected)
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
    require(all(rel.get(s,s)==a for s,a in SLOTS.items()),"slots")
    edges=[]
    for j,(entry,(snap,wd,market,restore,finish,adjust,apply)) in enumerate(VARIANTS.items()):
        root=list(av.VARIANTS)[j]
        timed=entry!=MAIN
        health=0x5494720 if timed else 0x2bbc750
        offset=0x5573d40 if timed else MAIN
        sites=[(root,root+(0x36f if timed else 0x372),entry)]
        for pc,dest in [(0x2c31d20,0x64e6498),(0x2c31d4f,0x369d2c0),(0x2c31f45,snap),
                        (0x2c32032,0x64df508),(0x2c3207e,wd),(0x2c3215e,market)]:
            sites.append((entry,entry+pc-MAIN,dest))
        for a,b,dest in [(0x2c32190,0x5574259,restore),(0x2c321bb,0x557427d,restore),
            (0x2c321de,0x55742a0,0x64e6498),(0x2c321fc,0x55742be,0x369d2c0),
            (0x2c32351,0x5574413,0x4716cc0),(0x2c32449,0x55744c5,finish)]:
            sites.append((entry,entry+(b if timed else a)-offset,dest))
        sites.extend([(snap,snap+0x123,health),(snap,snap+0x1c5,0x64e71a0),
                      (finish,finish+(0x52 if timed else 0x54),health),
                      (finish,finish+(0xe0 if timed else 0xee),0x64e71a0),
                      (finish,finish+(0x143 if timed else 0x27c),0x51d3200 if timed else 0x26dc590),
                      (wd,wd+0xa5,0x5491190 if timed else 0x27622f0),(wd,wd+0x14a,apply),
                      (restore,restore+0x3c,[0x2a83ef0,0x5580d10,0x55806e0][j]),
                      (restore,restore+0x161,adjust),(restore,restore+0x204,0x64e7180),
                      (restore,restore+0x239,adjust)])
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
    for entry,(_,wd,_,restore,finish,_,_) in VARIANTS.items():
        timed=entry!=MAIN
        edits=[(entry+pc-MAIN,i,old,new) for pc,i,old,new in [
            (0x2c31d5b,0,1,0),(0x2c31dd7,0,0x95,0x94),(0x2c31f6c,0,0x75,0x74),(0x2c32084,0,17,18)]]
        for pc,alt,i,old,new in [
            (0x2c32205,0x55742c7,0,1,0),(0x2c322cb,0x557438d,0,0x84,0x85),
            (0x2c32332,0x55743f4,27,0x76,0x72),(0x2c3245f,0x55744db,0,17,18),
            (0x2c3258e,0x557460a,4,0xa3,0xa2)]:
            edits.append((entry+(alt-0x5573d40 if timed else pc-MAIN),i,old,new))
        edits.extend([(wd+pc-0x2a890d0,i,old,new) for pc,i,old,new in [
            (0x2a890dd,0,0x85,0x84),(0x2a8918d,0,3,1),(0x2a891b4,0,2,1),
            (0x2a891eb,9,0x95,0x94),(0x2a891f4,10,0,1),(0x2a8928e,10,12,10)]])
        edits.extend([(restore+0x15a,0,2,3),(restore+0x20d,0,0x84,0x85),
            (finish+(0xea if timed else 0xf8),0,0x98,0x99),
            (finish+(0xf0 if timed else 0xfe),23,0x9c,0x9e),
            (finish+(0x11f if timed else 0x131),0,0x84,0x85),
            (0x42158c4,14,0x74,0x75),(0x42158cf,14,0x28,0x20),(0x42158db,14,0x70,0x71)])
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
    print(TARGET,len(expected["spot"]),"adjusted settlements per path,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
