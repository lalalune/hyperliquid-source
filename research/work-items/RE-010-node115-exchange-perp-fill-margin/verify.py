"""RE-010. Perpetual fill construction and final margin on node #115."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-match-fees"/"verify.py"
spec=importlib.util.spec_from_file_location("charges",SOURCE)
au=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=au
spec.loader.exec_module(au)
p,x,ROOT,WORK,OUT=au.p,au.x,au.ROOT,au.WORK,au.WORK/"perp-fill-margin"
require,digest,blob,put=au.require,au.digest,au.blob,au.put
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==au.TARGET,"node #115")
sz=au.sz
STATE,ARG,USER=sz.STATE,sz.ARG,sz.USER
LIMIT,MAX,HI=sz.LIMIT,sz.MAX,sz.HI
CH,ACCOUNT,POSITIONS,MAKER,TAKER,RESULT=sz.CH,sz.ACCOUNT,sz.POSITIONS,sz.MAKER,sz.TAKER,sz.RESULT
MAIN=0x4486790
REAL={MAIN,0x469b990,0x448bc30,0x22efec0,0x50bdcd0,0x50be0f0}
PATHS=sz.PATHS
SLOTS={0x64e4f70:MAIN}
USERS=sz.USERS
CLOCK=(0x7fffd6de,523,71000)


@dataclass(frozen=True)
class Fixture(sz.Fixture):
    supplied:int=0
    tags:int=3
    maker_id:int=123
    taker_id:int=456
    isolated:int=0
    maker_raw:int=2000000
    taker_raw:int=2000000

    def line(self):
        return " ".join(map(str,vars(self).values()))


class Replay(au.Combined):
    def __init__(self,image,patches=None):
        super().__init__(image)
        if patches:
            self.patches=patches
        self.real=self.real|REAL
        self.memory.statics.update(SLOTS)
        self.slots.pop(sz.cap.MAIN,None)
        self.calls[0x5b118c0]=lambda c:None
        self.slots[0x635de30]=lambda c:None

    def limits(self,c):
        c.regs[x.RAX]=MAX
        c.regs[x.RDX]=MAX
        c.keep_rdx=True

    def step(self,row):
        m=self.memory
        if row.va in PATHS:
            self.boundary=0
            f=self.f
            if f.supplied:
                self.real=self.real-{sz.cap.MAIN}
                self.slots[sz.cap.MAIN]=self.limits
            else:
                self.real=self.real|{sz.cap.MAIN}
                self.slots.pop(sz.cap.MAIN,None)
            m.put_bytes(STATE+0x60,struct.pack("<III",*CLOCK))
            m.put_bytes(STATE+0x60+self.shift,struct.pack("<III",*CLOCK))
            put(m,MAKER+0xf0,f.maker_id)
            put(m,TAKER+0x58,f.taker_id)
            m.put_bytes(MAKER+0xc1,bytes([f.tags&1])+bytes(range(16))+bytes([1-f.side]))
            m.put_bytes(TAKER+0x75,bytes([f.tags>>1])+bytes(range(16,32)))
            put(m,TAKER,0,0)
            for i,raw in enumerate((f.maker_raw,f.taker_raw)):
                off=POSITIONS+0x100*i
                m.write(off+8,4,(f.isolated>>i)&1)
                put(m,off+16,raw)
            self.before=m.bytes_at(ACCOUNT,0x800)
            self.margin=None
        if row.va==MAIN:
            self.record=self.regs[x.RSI]
        if row.va in (0x23f626a,0x5912574,0x5912ee4):
            self.margin=self.regs[x.RAX]&0xffff
        return super().step(row)

    def copy(self,c):
        m=c.memory
        out,src,n=(c.regs[i] for i in (x.RDI,x.RSI,x.RDX))
        m.copy(out,src,n)
        c.regs[x.RAX]=out
        if out!=RESULT:
            return
        require(n==0x2a8 and self.before==m.bytes_at(ACCOUNT,0x800),"unchanged accounts")
        filled=m.read(out,8)!=2
        row=[m.read(out+0x2a0,1),m.read(out+0x278,8),m.read(out+0x298,8),int(filled)]
        if filled:
            require(self.margin==0x101,"margin pass")
            require(m.read(out+0x260,8)==0,"unused word")
            row.extend(m.read(out+i,8) for i in range(0x240,0x260,8))
            row.extend(m.read(out+i,4) for i in range(0x268,0x274,4))
            row.append(m.read(out+0x274,1))
            for offset in (out,out+0x120):
                require(m.read(offset,8)==1 and m.read(offset+0x30,8)==2,"side tags")
                tag=m.read(offset+0x10c,1)
                row.extend([m.bytes_at(offset+0xf8,20).hex(),m.read(offset+8,8),m.read(offset+0xf0,8),
                            tag,m.bytes_at(offset+0x10d,16).hex() if tag else "-",
                            m.read(offset+0xd0,8) if m.read(offset+0xb8,8)!=LIMIT else -1])
        self.done=row
        raise sz.Fill


def cases():
    yield Fixture()
    yield Fixture(side=1,builder=3)
    yield Fixture(tags=1,builder=1,scale=1,asset=10001)
    yield Fixture(tags=2,builder=2,scale=2,asset=10000)
    yield Fixture(reduce=1)
    yield Fixture(other=120)
    yield Fixture(balance=400000,other=0)
    yield Fixture(taker=0)
    yield Fixture(cash=-1000001)
    yield Fixture(side=1,other=20)
    yield Fixture(isolated=3)
    yield Fixture(isolated=1)
    yield Fixture(isolated=2)
    for side in (0,1):
        for a,b in ((-100,-100),(-101,-100),(-100,-101),(-101,-101),(0,0),(-99,1)):
            yield Fixture(side=side,cash=a,balance=b,position=0,other=0,supplied=1)
    for side in (0,1):
        for isolated in range(4):
            for pos in (-20,-1,0,1,20):
                for price in (1,49999,50000,50001,99999):
                    for step in (-101,-100,0,100000):
                        yield Fixture(supplied=1,side=side,isolated=isolated,position=pos,other=-pos,
                                      price=price,cash=step-pos*50000,balance=step+pos*50000,
                                      maker_raw=step-pos*50000,taker_raw=step+pos*50000)
    rng=random.Random(0x4486790)
    pick=rng.choice
    for _ in range(660):
        scale=pick([0,0,1,2])
        pos=pick([-100,-20,-3,0,7,40,90])
        other=pick([-50,-10,0,2,15,50])
        yield Fixture(asset=(10000 if scale else 0)+pick([0,1]),side=pick([0,1]),
                      maker=pick([0,0,0,2]),taker=pick([1,1,1,3]),lots=pick([1,20,60,1000]),
                      remaining=pick([1,40,200,1000]),reduce=pick([0,0,1]),price=pick([1000,40000,50000,85000]),
                      oracle=50000,position=pos,other=other,cash=pick([10000000,0,1,5000000-pos*50000]),
                      balance=pick([10000000,0,1,5000000-other*50000]),leverage=pick([1,5,10,25]),
                      cap=pick([-1,1000000,10000000,10**10]),maker_fee=pick([0,100000,900000]),
                      taker_fee=pick([0,700000,3500000]),mode=pick([0,1]),builder=pick([0,1,2,3]),
                      scale=scale,tags=pick([0,1,2,3]),maker_id=pick([1,9,HI,MAX]),
                      taker_id=pick([0,31,HI-1,MAX-1]),isolated=pick([0,1,2,3]),
                      maker_raw=pick([1,1000000,500000-pos*50000]),taker_raw=pick([1,1000000,500000-other*50000]))
def target(image):
    OUT.mkdir(exist_ok=True,parents=True)
    tasks=list(cases())
    inputs="".join(f.line()+"\n" for f in tasks).encode()
    (OUT/"perp.inputs").write_bytes(inputs)
    paths={}
    expected=None
    reached=set()
    for entry in PATHS:
        cpu=Replay(image)
        replies=[]
        masks=Counter()
        for i,f in enumerate(tasks):
            try:
                replies.append(cpu.probe(entry,f))
                masks[str(cpu.margin)]+=1
            except Exception:
                print(i,f,[hex(a) for a in list(cpu.cache)[-9:]])
                raise
        raw="".join(row+"\n" for row in replies).encode()
        (OUT/f"{entry:x}.target").write_bytes(raw)
        if expected is None:
            expected=replies
        require(replies==expected,"path difference")
        counts=Counter(v.split()[3] for v in replies)
        statuses=Counter(hex(int(v.split()[1])) for v in replies)
        print(hex(entry),len(tasks),dict(counts),dict(statuses),dict(masks),flush=True)
        reached.update(cpu.cache)
        paths[hex(entry)]=dict(masks=dict(masks),fills=dict(counts),statuses=dict(statuses),sha256=digest(raw),steps=cpu.steps,fixtures=len(tasks))
    functions={}
    for addr in sorted((REAL&reached)|set(PATHS)):
        start,end=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(end),sha256=digest(blob(image,start,end-start)))
    return dict(sha256=TARGET,inputs=digest(inputs),paths=paths,functions=functions),{"perp":expected}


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
    result=au.bindings(image)
    relative=image.relative()
    require(relative[0x64e4f70]==MAIN,"margin slot")
    for parent,pc,dest in [
        (0x23f5460,0x23f5aa2,0x22efec0),(0x23f5460,0x23f5ac1,0x22efec0),
        (0x5911dd0,0x591241b,0x50bdcd0),(0x5911dd0,0x5912435,0x50bdcd0),
        (0x5912740,0x5912d8b,0x50be0f0),(0x5912740,0x5912da5,0x50be0f0),
        (0x22efec0,0x22eff31,0x64e4e80),(0x50bdcd0,0x50bdd3e,0x64e4e80),(0x50be0f0,0x50be15e,0x64e4e80),
        (0x23f5460,0x23f6264,0x64e4f70),(0x5911dd0,0x591256e,0x64e4f70),(0x5912740,0x5912ede,0x64e4f70),
        (MAIN,0x44868a8,0x469b990),(MAIN,0x44868b7,0x469b990),
        (0x469b990,0x469b9d6,0x4716be0),(0x469b990,0x469ba11,0x64e6d20),
        (0x469b990,0x469ba65,0x64e7b48),(0x469b990,0x469bab2,0x448bc30),
    ]:
        n=6 if dest in relative else 5
        raw=blob(image,pc,n)
        require(image.fde(pc)[0]==parent and raw[:-4]==(b"\xff\x15" if n==6 else b"\xe8")
                and pc+n+struct.unpack("<i",raw[-4:])[0]==dest,f"fill edge {pc:#x}")
        result["edges"].append([hex(parent),hex(pc),raw.hex(),hex(relative.get(dest,dest))])
    return result


def controls(image,expected):
    tasks=list(cases())
    outputs=expected["perp"]
    records=[]
    for entry in PATHS:
        if entry==0x23f5460:
            edits=[
                (0x23f6367,14,0x74,0x75),(0x23f636d,20,0x75,0x74),(0x23f6383,14,0x74,0x75),
                (0x23f638a,15,0x85,0x84),(0x23f6392,15,0xe8,0xe9),(0x23f6277,13,0x75,0x74),
                (0x22eff61,0,0xf0,0xe0),(0x23f6219,0,0x38,0x30)]
        else:
            edits=[(pc+entry-0x5911dd0,i,old,new) for pc,i,old,new in [
                (0x59125df,14,0x74,0x75),(0x59125e4,20,0x75,0x74),(0x59125f7,14,0x74,0x75),
                (0x59125fc,15,0x85,0x84),(0x5912604,15,0xe8,0xe9),(0x591257f,13,0x75,0x74)]]
        edits.extend([(0x469bb1e,13,0x9c,0x9d),(0x469bb2a,13,1,0),(0x44868b3,14,1,0),
                      (0x44868c1,13,8,7),(0x44868c9,13,1,0)])
        for pc,i,old,new in edits:
            require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
            changed=Replay(image,{pc:new}).probe(entry,tasks[i])
            require(changed!=outputs[i],f"undetected {pc:#x} {i} {changed}")
            records.append(dict(entry=hex(entry),at=hex(pc),index=i,original=old,replacement=new,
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
    print(TARGET,len(expected["perp"])*len(PATHS),"fill projections,",len(result["mutations"]),"changes detected")
    path=HERE/"records.json"
    body=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        path.write_text(body)
    else:
        require(body==path.read_text(),"replay drift")


if __name__=="__main__":
    main()
