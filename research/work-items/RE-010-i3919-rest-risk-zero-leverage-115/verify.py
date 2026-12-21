"""RE-010 #3919. Zero leverage at the node #115 resting-margin update 0x4483bb0.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import random
import subprocess
import sys

HERE=Path(__file__).resolve().parent
SOURCE=HERE.parent/"RE-010-node115-exchange-perp-rest-risk"/"verify.py"
spec=importlib.util.spec_from_file_location("rest_risk",SOURCE)
rr=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=rr
spec.loader.exec_module(rr)
x,p,require,digest,blob=rr.x,rr.p,rr.require,rr.digest,rr.blob
ROOT,WORK=rr.ROOT,rr.WORK
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(TARGET==rr.TARGET,"node #115")
Fixture,HI,MAX,LIMIT=rr.Fixture,rr.HI,rr.MAX,rr.LIMIT
MAIN,UPDATE=rr.MAIN,0x4483bb0
# (address, bytes, operand width in bytes, which margin the quotient is).
SITES=[(0x4483f5e,"49f7f0",8,"old"),(0x4483f73,"41f7f0",4,"old"),
       (0x44840db,"48f7742410",8,"new"),(0x44840e7,"f7742410",4,"new")]
# The four other divisions in the body divide by a side quantity.
OTHER=[(0x4483ee4,"48f7f5"),(0x4483ef9,"f7f5"),(0x4484089,"48f7f3"),(0x448409e,"f7f3")]
PREFIX="division by zero at "
OVERFLOW=dict(first=1,second=2,reduce=1,quantity=1,requested=HI,price=2)
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
TEST="perp_rest_zero_leverage_115"


class Probe(rr.Replay):
    """The parent replay, with a divide fault recorded instead of raised."""

    def observe(self,f):
        try:
            return "ok "+self.probe(f)
        except x.Halt as stop:
            text=str(stop)
            require(text.startswith(PREFIX),text)
            site=int(text[len(PREFIX):],16)
            require(site in {s[0] for s in SITES},f"divisor is not leverage at {site:#x}")
            m=self.memory
            count=m.read(rr.INDEX+16,8)
            ptr=m.read(rr.INDEX+8,8)
            require(count==1 and m.read(ptr+64,8)==f.asset,"row exists at the fault")
            fields=[m.read(ptr+i,8) for i in range(0,48,8)]+[m.read(ptr+48,4)]
            require(fields[6]==0,"the divisor is the row leverage")
            return " ".join(map(str,["de",hex(site),m.read(rr.CH+0xb8,8),m.read(rr.INDEX+0x48,8),
                                     count,*fields,*self.logs]))


def shapes():
    """(label, fields). Every zero is paired with the same shape at one."""
    for zero in (0,1):
        tag="zero" if zero==0 else "one"
        yield f"found-{tag}-row",dict(leverage=zero)
        yield f"found-{tag}-new-row",dict(leverage=zero,present=0)
        yield f"found-{tag}-new-user",dict(leverage=zero,present=-1)
        yield f"stored-{tag}",dict(old_lev=zero)
        yield f"stored-{tag}-wide",dict(old_lev=zero,bid=HI,ask=HI)
        yield f"both-{tag}",dict(leverage=zero,old_lev=zero)
        yield f"tier-{tag}-row",dict(leverage=-1,tier=zero)
        yield f"tier-{tag}-new-row",dict(leverage=-1,tier=zero,present=0)
        yield f"tier-{tag}-new-user",dict(leverage=-1,tier=zero,present=-1)
        yield f"no-account-tier-{tag}",dict(leverage=-2,tier=zero,present=-1)
        yield f"found-{tag}-wide",dict(leverage=zero,bid=1<<40,ask=1<<40,pos=5)
        yield f"found-{tag}-saturated",dict(leverage=zero,bid=HI,bids=HI,ask=HI,asks=HI)
        yield f"found-{tag}-product-overflow",dict(leverage=zero,**OVERFLOW)
        yield f"found-{tag}-product-overflow-new-row",dict(leverage=zero,present=0,**OVERFLOW)
        yield f"stored-{tag}-product-overflow",dict(old_lev=zero,**OVERFLOW)
        yield f"found-{tag}-reason-3",dict(leverage=zero,first=998,second=999)
        yield f"found-{tag}-reason-4",dict(leverage=zero,first=999)
        yield f"stored-{tag}-reason-3",dict(old_lev=zero,first=998,second=999)


def cases():
    for label,fields in shapes():
        for asset in (0,1,10000,10001):
            for side in (0,1):
                yield label,Fixture(asset=asset,side=side,**fields)
    rng=random.Random(UPDATE)
    pick=rng.choice
    def number():
        return pick([0,1,42,99999,2**32-1,2**32,HI-1,HI,rng.randint(0,HI)])
    def position():
        return pick([-1,1])*pick([0,1,20,20000,2**31,HI,rng.randint(1,10000)])
    for _ in range(600):
        qty=pick([1,2,1000,10000,10**9])
        price=pick([1,123,50000,10**9])
        reduce=pick([0,1])
        first=pick([qty,qty+1,qty-1,10000,number()])
        leverage=pick([-2,-1,0,0,0,3,25])
        yield "random",Fixture(
            asset=pick([0,1,10000,10001]),side=pick([0,1]),reduce=reduce,quantity=qty,
            requested=qty if not reduce else pick([qty,qty+1,2*qty,10**12,HI]),
            price=price,oracle=pick([1,50000,price,10**8]),first=first,
            second=pick([qty,first,first+1 if first<MAX else MAX,number()]),
            pos=position(),leverage=leverage,tier=pick([-1,0,0,1,25]),
            old_mark=pick([1,100,10000,50000,HI]),bid=number(),ask=number(),
            bids=number(),asks=number(),old_pos=position(),
            old_lev=pick([0,0,1,7]),aggregate=pick([MAX,0,number()]),
            present=pick([-1,0,1,1,1]))


def bindings(image,cpu):
    start,end=image.exact_fde(UPDATE)
    require((start,end)==(UPDATE,0x448446f),"0x4483bb0 extent")
    rows=[]
    for va,raw,width,which in SITES:
        row=x.decode(cpu.read_code,va)
        require(blob(image,va,len(raw)//2).hex()==raw and row.op=="div"
                and row.size==len(raw)//2 and row.width==width,f"division {va:#x}")
        rows.append(dict(at=hex(va),bytes=raw,width=width,quotient=which))
    for va,raw in OTHER:
        require(blob(image,va,len(raw)//2).hex()==raw
                and x.decode(cpu.read_code,va).op=="div",f"quantity division {va:#x}")
    # Each pair is one division. The dividend's upper half picks the form.
    for test,skip,wide,narrow in ((0x4483f53,0x4483f57,0x4483f5e,0x4483f73),
                                 (0x44840d0,0x44840d4,0x44840db,0x44840e7)):
        require(blob(image,test,4).hex()=="48c1e820" and blob(image,skip,1)==b"\x74"
                and skip+2+blob(image,skip+1,1)[0]+5==narrow and skip+7==wide,
                f"width select {test:#x}")
    functions={}
    for addr in (MAIN,UPDATE):
        a,b=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(b),sha256=digest(blob(image,a,b-a)))
    return dict(divisions=rows,quantity_divisions=[hex(v) for v,_ in OTHER],functions=functions)


def target(cpu):
    rows=[]
    by_label={}
    base=cpu.observe(Fixture())
    for label,f in cases():
        seen=cpu.observe(f)
        rows.append((label,f,seen))
        by_label.setdefault(label,Counter())[outcome(seen)]+=1
    require(cpu.observe(Fixture())==base,"machine state after a fault")
    return rows,by_label


def outcome(seen):
    parts=seen.split()
    return parts[1] if parts[0]=="de" else hex(int(parts[1]))


def expectations(by_label):
    """The fault is decided by which margin divides, not by the caller's zero alone."""
    old={"0x4483f73"}
    def only(label,*keys):
        require(set(by_label[label])==set(keys),f"{label}: {dict(by_label[label])}")
    ok=hex(LIMIT+27)
    only("found-zero-row","0x44840e7")
    only("found-zero-new-row",*old)
    only("found-zero-new-user",*old)
    only("stored-zero",*old)
    only("stored-zero-wide","0x4483f5e")
    only("both-zero",*old)
    only("tier-zero-row","0x44840e7")
    only("tier-zero-new-row",*old)
    only("tier-zero-new-user",*old)
    only("no-account-tier-zero",*old)
    only("found-zero-wide","0x44840db")
    only("found-zero-saturated","0x44840db")
    # No fault: the price product overflows after the old margin and before the new one.
    only("found-zero-product-overflow",ok)
    only("found-zero-product-overflow-new-row",*old)
    only("stored-zero-product-overflow",*old)
    # No fault: a limit failure returns before the margin row is read.
    only("found-zero-reason-3",hex(LIMIT+3))
    only("found-zero-reason-4",hex(LIMIT+4))
    only("stored-zero-reason-3",hex(LIMIT+3))
    for label,seen in by_label.items():
        if "-one" in label:
            require(not any(k.startswith("0x44") for k in seen),f"{label} faults at one")


def controls(image,rows):
    index={label:i for i,(label,_,_) in reversed(list(enumerate(rows)))}
    records=[]
    for va,offset,old,new,label,note in [
        (0x4483f5e,2,0xf0,0xd0,"stored-zero-wide","div r8 -> not r8"),
        (0x4483f73,2,0xf0,0xd0,"stored-zero","div r8d -> not r8d"),
        (0x44840db,2,0x74,0x54,"found-zero-wide","div qword [rsp+0x10] -> not"),
        (0x44840e7,1,0x74,0x54,"found-zero-row","div dword [rsp+0x10] -> not"),
        (0x4483f57,0,0x74,0xeb,"stored-zero-wide","je -> jmp: always the 32-bit form"),
        (0x44840d4,0,0x74,0xeb,"found-zero-wide","je -> jmp: always the 32-bit form"),
    ]:
        pc=va+offset
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        _,f,before=rows[index[label]]
        after=Probe(image,{pc:new}).observe(f)
        require(after!=before,f"undetected {pc:#x}")
        records.append(dict(at=hex(pc),original=old,replacement=new,change=note,
                            vector=label,before=before,after=after))
    return records


def rust():
    """Replay vectors.tsv in the Rust reconstruction."""
    run=subprocess.run(["cargo","+1.95.0","test","--locked","--offline","--release","-j3",
                        "--manifest-path","src/exchange/Cargo.toml","--target-dir",WORK/"build",
                        "--test",TEST],cwd=ROOT,capture_output=True,text=True)
    lines=[v for v in run.stdout.splitlines() if v.startswith("test ")]
    require(run.returncode==0 and any(v.startswith("test result: ok.") for v in lines),
            "Rust replay\n"+run.stdout[-4000:]+run.stderr[-2000:])
    return sorted(v.split(";")[0] for v in lines)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--save",action="store_true")
    parser.add_argument("--target-only",action="store_true",help="skip the Rust replay")
    args=parser.parse_args()
    image=p.load()
    cpu=Probe(image)
    checked=bindings(image,cpu)
    rows,by_label=target(cpu)
    expectations(by_label)
    body="".join(f"{label}\t{f.line()}\t{seen}\n" for label,f,seen in rows)
    outcomes=Counter(outcome(seen) for _,_,seen in rows)
    faults=sum(v for k,v in outcomes.items() if k.startswith("0x44"))
    result=dict(sha256=TARGET,**checked,vectors=len(rows),faults=faults,
                outcomes=dict(sorted(outcomes.items())),
                labels={k:dict(sorted(v.items())) for k,v in sorted(by_label.items())},
                vectors_sha256=digest(body.encode()),steps=cpu.steps,
                mutations=controls(image,rows))
    text=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.save:
        VECTORS.write_text(body)
        RECORDS.write_text(text)
    else:
        require(body==VECTORS.read_text(),"vector drift")
        require(text==RECORDS.read_text(),"record drift")
    print(TARGET)
    print("0x4483bb0 leverage divisions",len(SITES),"quantity divisions",len(OTHER))
    print("vectors",len(rows),"divide faults",faults,"returns",len(rows)-faults)
    for key,count in sorted(outcomes.items()):
        print(" ",key,count)
    print("instruction mutations detected",len(result["mutations"]))
    print("vectors.tsv sha256",result["vectors_sha256"])
    if not args.target_only:
        for line in rust():
            print("rust:",line)


if __name__=="__main__":
    main()
