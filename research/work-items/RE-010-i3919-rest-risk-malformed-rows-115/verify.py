"""RE-010 #3919. Out-of-range stored words at the node #115 resting-margin update 0x4483bb0.

The binary is parsed and interpreted offline. It is never executed.
"""
import argparse
from collections import Counter
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import random
import struct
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
MAIN,RELEASE,UPDATE=rr.MAIN,0x4487db0,0x4483bb0
PAST=HI+1
require((HI,PAST,MAX)==((1<<63)-1,1<<63,(1<<64)-1),"signed and unsigned limits")
# `called `Result::unwrap()` on an `Err` value`, passed to the slot at 0x64df6a0.
MESSAGE,MESSAGE_SIZE,UNWRAP_SLOT=0x7d3212,0x2b,0x64df6a0
# call site -> (panic Location, source line, what is converted)
PANICS={0x448442e:(0x648ba38,847,"value"),0x44841cb:(0x648b9f0,848,"quantity")}
SOURCE_FILE=b"l1/src/qtys/mod.rs"
# (address, bytes, what is tested)
TESTS=[(0x4483bc1,"488b46084885c00f88de050000","the lots of the call: mov rax,[rsi+8]; test; js 0x44841ac"),
       (0x4483fb0,"4c8b28 4d85ed 0f8853040000","stored value of the order's side: js 0x448440f"),
       (0x4483fcb,"4c8b6cdf18 4d85ed 0f88d3010000","stored quantity of the order's side: js 0x44841ac"),
       (0x448419e,"4c8b6cdf18 4d85ed 0f892dfeffff","the same quantity after a value overflow: jns 0x4483fd9")]
# Diagnostics the update passes to the log sink (its second argument).
LOGS={0x648ba50:"value",0x648ba08:"quantity",0x648ba68:"aggregate",0x648bb70:"position"}
# The two arms that pass the position Location: stored row, row after the change.
POSITION_ARMS={0x448436f:"stored row",0x44843bf:"row after the change"}
PREFIX="unmodelled indirect call at "
VECTORS=HERE/"vectors.tsv"
RECORDS=HERE/"records.json"
TEST="perp_rest_malformed_rows_115"


class Probe(rr.Replay):
    """The parent replay, with the unwrap panic recorded instead of raised, and a release entry."""
    releasing=False

    def run(self,pc,regs):
        if self.releasing and pc==MAIN:
            # The parent lays the state and calls the rest entry. Call the
            # release entry on that state instead; it has no reply word.
            f=self.f
            super().run(RELEASE,{x.RDI:rr.CH,x.RSI:f.asset,x.RDX:rr.ARG+24,x.RCX:f.side,
                                 x.R8:f.price,x.R9:f.requested})
            require(self.called==0,"a release asks for no limits")
            self.called=1
            return rr.RESULT
        return super().run(pc,regs)

    def observe(self,kind,f):
        self.releasing=kind=="release"
        try:
            return "ok "+self.probe(f)
        except x.Halt as stop:
            text=str(stop)
            require(text.startswith(PREFIX),text)
            site=int(text[len(PREFIX):],16)
            location,_,_=PANICS[site]
            r,m=self.regs,self.memory
            require((r[x.RDI],r[x.RSI],r[x.R8])==(MESSAGE,MESSAGE_SIZE,location),"unwrap message and location")
            count=m.read(rr.INDEX+16,8) if f.present>=0 else 0
            ptr=m.read(rr.INDEX+8,8)
            fields=[m.read(ptr+i,8) for i in range(0,48,8)]+[m.read(ptr+48,4)] if count else [0]*7
            return " ".join(map(str,["panic",hex(site),m.read(rr.CH+0xb8,8),
                                     m.read(rr.INDEX+0x48,8) if f.present>=0 else 0,count,*fields,*self.logs]))
        finally:
            self.releasing=False


def own(side,value=None,quantity=None):
    """Stored words of the side the order is on."""
    out={}
    if value is not None:
        out["ask" if side else "bid"]=value
    if quantity is not None:
        out["asks" if side else "bids"]=quantity
    return out


def other(side,value=None,quantity=None):
    return own(1-side,value,quantity)


OVERFLOW=dict(first=1,second=2,reduce=1,quantity=1,requested=HI,price=2)
BIG=dict(reduce=1,quantity=1,first=1,second=2)


def shapes(side):
    """(label, entry, fields) for an order on `side`."""
    yield "value-at-max","rest",own(side,value=HI)
    yield "value-past-max","rest",own(side,value=PAST)
    yield "value-all-ones","rest",own(side,value=MAX)
    yield "quantity-at-max","rest",own(side,quantity=HI)
    yield "quantity-past-max","rest",own(side,quantity=PAST)
    yield "quantity-all-ones","rest",own(side,quantity=MAX)
    yield "both-past-max","rest",own(side,PAST,PAST)
    yield "value-at-max-quantity-past-max","rest",own(side,HI,PAST)
    yield "other-side-past-max","rest",other(side,PAST,PAST)
    yield "other-side-all-ones","rest",other(side,MAX,MAX)
    yield "mark-zero","rest",dict(old_mark=0)
    yield "mark-past-max","rest",dict(old_mark=PAST)
    yield "mark-all-ones","rest",dict(old_mark=MAX)
    yield "aggregate-past-max","rest",dict(aggregate=PAST)
    yield "aggregate-all-ones","rest",dict(aggregate=MAX)
    yield "lots-at-max","rest",dict(requested=HI,**BIG)
    yield "lots-past-max","rest",dict(requested=PAST,**BIG)
    yield "lots-past-max-new-row","rest",dict(requested=PAST,present=0,**BIG)
    yield "lots-past-max-new-user","rest",dict(requested=PAST,present=-1,**BIG)
    yield "product-overflow-before-value","rest",dict(**OVERFLOW,**own(side,value=PAST))
    yield "product-overflow-before-quantity","rest",dict(**OVERFLOW,**own(side,quantity=PAST))
    yield "limit-failure-before-value","rest",dict(first=998,second=999,**own(side,value=PAST))
    yield "min-position-zero-mark","rest",dict(old_pos=-PAST,old_mark=0)
    # A reduce-only order passes the limit with a zero oracle; the changed row then has a zero mark.
    yield "min-position-zero-oracle","rest",dict(pos=-PAST,oracle=0,reduce=1)
    yield "release-value-at-max","release",dict(requested=10,**own(side,value=HI))
    yield "release-value-past-max","release",dict(requested=10,**own(side,value=PAST))
    yield "release-quantity-at-max","release",dict(requested=10,**own(side,quantity=HI))
    yield "release-quantity-past-max","release",dict(requested=10,**own(side,quantity=PAST))
    yield "release-both-past-max","release",dict(requested=10,**own(side,PAST,PAST))
    yield "release-other-side-past-max","release",dict(requested=10,**other(side,PAST,PAST))
    yield "release-lots-past-max","release",dict(requested=PAST)


def cases():
    for side in (0,1):
        for label,kind,fields in shapes(side):
            for asset in (0,1,10000,10001):
                yield label,kind,Fixture(asset=asset,side=side,**fields)
    rng=random.Random(UPDATE)
    pick=rng.choice
    def word():
        return pick([0,1,HI,PAST,PAST+1,MAX-1,MAX,rng.randint(0,HI),PAST+rng.randint(0,HI)])
    for _ in range(900):
        kind=pick(["rest","rest","release"])
        qty=pick([1,1000])
        yield "random",kind,Fixture(
            asset=pick([0,1,10000,10001]),side=pick([0,1]),quantity=qty,requested=qty,
            price=pick([1,50000]),oracle=pick([1,50000]),first=10**9,second=10**9,
            pos=pick([0,-20,20,HI,-PAST]),leverage=pick([1,10]) if kind=="release" else pick([-1,1,10]),
            old_mark=pick([0,1,48000,HI,PAST,MAX]),bid=word(),ask=word(),bids=word(),asks=word(),
            old_pos=pick([0,5,-5,HI,-PAST]),old_lev=pick([1,15]),aggregate=pick([0,300000,PAST,MAX]))


def outcome(seen):
    parts=seen.split()
    return parts[1] if parts[0]=="panic" else hex(int(parts[1]))


def predicted(kind,f):
    """Which conversion fails, from the inputs alone; None when all succeed.

    Order in 0x4483bb0: the lots, then the stored value, then the stored
    quantity of the order's side. A limit failure and an overflowing price
    product return before the two stored words are read.
    """
    if f.requested>HI:
        return 0x44841cb if kind=="release" or covered(f) else None
    if kind=="rest" and not covered(f):
        return None
    if f.present<=0 or f.price*f.requested>HI:
        return None
    value,quantity=(f.ask,f.asks) if f.side else (f.bid,f.bids)
    if value>HI:
        return 0x448442e
    if quantity>HI:
        return 0x44841cb
    return None


def covered(f):
    """The first limit covers the order (the parent packet's decision)."""
    if f.reduce and f.first>=f.quantity:
        return True
    left,right=f.oracle*f.first,f.price*f.quantity
    return left<=HI-1 and right<=HI-1 and left>=right


def bindings(image,cpu):
    start,end=image.exact_fde(UPDATE)
    require((start,end)==(UPDATE,0x448446f),"0x4483bb0 extent")
    relative=image.relative()
    require(blob(image,MESSAGE,MESSAGE_SIZE)==b"called `Result::unwrap()` on an `Err` value","panic message")
    panics=[]
    for site,(location,line,what) in sorted(PANICS.items()):
        # lea rdi,[message]; lea rcx,[vtable]; lea r8,[location]; lea rdx,[rsp+6]; mov esi,0x2b; call [slot]
        require(blob(image,site,2)==b"\xff\x15" and
                site+6+struct.unpack("<i",blob(image,site+2,4))[0]==UNWRAP_SLOT,f"unwrap call {site:#x}")
        require(blob(image,site-5,5)==bytes.fromhex("be2b000000"),"message length")
        size,row,column=struct.unpack("<QII",blob(image,location+8,16))
        require(blob(image,relative[location],size)==SOURCE_FILE and (row,column)==(line,1),f"Location {location:#x}")
        panics.append(dict(call=hex(site),location=hex(location),file=SOURCE_FILE.decode(),line=row,
                           column=column,converted=what))
    tests=[]
    for va,raw,note in TESTS:
        raw=raw.replace(" ","")
        require(blob(image,va,len(raw)//2).hex()==raw,f"bytes at {va:#x}: {blob(image,va,len(raw)//2).hex()}")
        tests.append(dict(at=hex(va),bytes=raw,meaning=note))
    functions={}
    for addr in (MAIN,RELEASE,UPDATE):
        a,b=image.exact_fde(addr)
        functions[hex(addr)]=dict(end=hex(b),sha256=digest(blob(image,a,b-a)))
    return dict(panics=panics,tests=tests,functions=functions,unwrap_target=hex(relative[UNWRAP_SLOT]))


def target(cpu):
    rows=[]
    by_label={}
    base=cpu.observe("rest",Fixture())
    for label,kind,f in cases():
        seen=cpu.observe(kind,f)
        site=predicted(kind,f)
        require((seen.split()[0]=="panic")==(site is not None) and
                (site is None or seen.split()[1]==hex(site)),f"{label} {kind} {f.line()}: {seen}")
        rows.append((label,kind,f,seen))
        by_label.setdefault(label,Counter())[outcome(seen)]+=1
    require(cpu.observe("rest",Fixture())==base,"machine state after a panic")
    return rows,by_label


def expectations(by_label):
    def only(label,*keys):
        require(set(by_label[label])==set(keys),f"{label}: {dict(by_label[label])}")
    ok,value,quantity=hex(LIMIT+27),"0x448442e","0x44841cb"
    for prefix,reply in (("",ok),("release-","0x0")):
        only(prefix+"value-at-max",reply)
        only(prefix+"value-past-max",value)
        only(prefix+"quantity-at-max",reply)
        only(prefix+"quantity-past-max",quantity)
        only(prefix+"both-past-max",value)
        only(prefix+"other-side-past-max",reply)
        only(prefix+"lots-past-max",quantity)
    only("value-all-ones",value)
    only("quantity-all-ones",quantity)
    only("value-at-max-quantity-past-max",quantity)
    for label in ("other-side-all-ones","mark-zero","mark-past-max","mark-all-ones","aggregate-past-max",
                  "aggregate-all-ones","lots-at-max","product-overflow-before-value",
                  "product-overflow-before-quantity","min-position-zero-mark","min-position-zero-oracle"):
        only(label,ok)
    only("lots-past-max-new-row",quantity)
    only("lots-past-max-new-user",quantity)
    only("limit-failure-before-value",hex(LIMIT+3))


MUTATIONS=[
    (0x4483bc8,1,0x88,0x89,"lots-past-max","js -> jns on the lots of the call"),
    (0x4483fb6,1,0x88,0x89,"value-past-max","js -> jns on the stored value"),
    (0x4483fd3,1,0x88,0x89,"quantity-past-max","js -> jns on the stored quantity"),
    (0x44841a6,1,0x89,0x88,"value-at-max-quantity-past-max","jns -> js on the quantity after a value overflow"),
    (0x4483fb0,2,0x28,0x2f,"value-past-max","mov r13,[rax] -> mov r13,[rdi]: which word is the value"),
    (0x4483fcb,4,0x18,0x08,"quantity-past-max","mov r13,[rdi+rbx*8+0x18] -> +0x08: which word is the quantity"),
    (0x4483f09,1,0x88,0x89,"min-position-zero-mark","js -> jns on twice the position, stored row"),
    (0x44840ae,1,0x88,0x89,"min-position-zero-oracle","js -> jns on twice the position, row after the change"),
]


def controls(image,rows):
    index={label:i for i,(label,_,_,_) in reversed(list(enumerate(rows)))}
    records=[]
    for va,offset,old,new,label,note in MUTATIONS:
        pc=va+offset
        require(blob(image,pc,1)[0]==old,f"mutation source {pc:#x}")
        _,kind,f,before=rows[index[label]]
        try:
            after=Probe(image,{pc:new}).observe(kind,f)
        except (x.Halt,x.EvidenceError,ValueError,KeyError) as stop:
            after="stopped: "+" ".join(str(stop).split())[:80]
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
    body="".join(f"{label}\t{kind}\t{f.line()}\t{seen}\n" for label,kind,f,seen in rows)
    outcomes=Counter(outcome(seen) for _,_,_,seen in rows)
    entries=Counter(kind for _,kind,_,_ in rows)
    panics=Counter((kind,PANICS[int(outcome(seen),16)][2]) for _,kind,_,seen in rows if seen.startswith("panic"))
    logs=Counter(LOGS[int(v)] for _,_,_,seen in rows for v in seen.split()[12:])
    arms={hex(at):dict(row=which,executed=at in cpu.cache) for at,which in sorted(POSITION_ARMS.items())}
    require(all(v["executed"] for v in arms.values()),f"position diagnostic arms {arms}")
    for at in POSITION_ARMS:
        require(blob(image,at,3)==bytes.fromhex("488d35") and
                at+7+struct.unpack("<i",blob(image,at+3,4))[0]==0x648bb70,f"position Location at {at:#x}")
    result=dict(sha256=TARGET,**checked,vectors=len(rows),entries=dict(sorted(entries.items())),
                position_arms=arms,
                panic_counts={f"{k} {w}":v for (k,w),v in sorted(panics.items())},
                outcomes=dict(sorted(outcomes.items())),diagnostics=dict(sorted(logs.items())),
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
    total=sum(panics.values())
    print(TARGET)
    for row in checked["panics"]:
        print("unwrap at",row["call"],"converts the stored",row["converted"]+",",f'{row["file"]}:{row["line"]}:{row["column"]}')
    print("vectors",len(rows),dict(sorted(entries.items())),"panics",total,"replies",len(rows)-total)
    for key,count in sorted(result["panic_counts"].items()):
        print("  panic,",key,count)
    print("panic predicted from the inputs alone",len(rows),"of",len(rows))
    print("diagnostics",result["diagnostics"])
    print("position diagnostic arms executed",{k:v["row"] for k,v in arms.items() if v["executed"]})
    print("instruction mutations detected",len(result["mutations"]))
    print("vectors.tsv sha256",result["vectors_sha256"])
    if not args.target_only:
        for line in rust():
            print("rust:",line)


if __name__=="__main__":
    main()
