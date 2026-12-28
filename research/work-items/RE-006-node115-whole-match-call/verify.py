"""RE-006. Whole calls of the node #115 perpetual matching engine.

Interprets 0x58fc770 (which calls the 16,153-byte engine at 0x5901dd0) and
the cancellation at 0x58e0280 on persistent state, writes the target's lines
to src/exchange/tests/data/whole_call_115.tsv and checks mutation controls.

  python3 -B research/work-items/RE-006-node115-whole-match-call/verify.py          # check
  python3 -B research/work-items/RE-006-node115-whole-match-call/verify.py --save   # rewrite
"""
import argparse,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay as r
from replay import x,require
import scenarios

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=r.ROOT/"src/exchange/tests/data/whole_call_115.tsv"
CASH=100_000_000
# Conditional jumps that must change the replay when inverted:
# (jump address, scenario, why)
NAMED=[
    (0x5911ea4,"self_trade","equal owner addresses select the self-trade cancellation"),
    (0x5911ec7,"protected_pair","first protected-address test"),
    (0x5911f37,"reduce_only_maker_wrong_side","reduce-only flag of the maker at slot +0xc0"),
]
# Functions whose executed conditional jumps are all inverted, one at a time.
SWEPT=(0x58fc770,0x5901dd0,0x5911dd0,0x58e0280)
PROBES=("time_priority_0","sweep_two_levels_1","self_trade","protected_pair","reduce_only_trimmed",
        "reduce_only_maker_wrong_side","cancel","alo","ioc","min_notional")


def header(name,users,cash):
    extra=" ".join(f"{k}={v}" for k,v in sorted(cash.items()))
    alo=int(users.endswith("+"))
    return f"scenario {name} {users.rstrip('+')} {CASH} {alo}"+(" "+extra if extra else "")


def world(image,users,cash,patches=None,kind=None):
    w=(kind or r.World)(image,patches)
    names=users.rstrip("+")
    w.build([r.USERS[c] for c in names],cash=CASH)
    for c,v in cash.items():
        row=[a for a in w.index_rows(w.CH+0x60,0x98) if w.b(a+0x80,20)==r.USERS[c]][0]
        w.words(row+0x48,v)
    if users.endswith("+"):
        w.memory.write(w.S+w.field(0xa70),1,1)
    return w


def run(image,case,patches=None,upto=None,kind=None):
    name,users,ops,*rest=case
    cash=rest[0] if rest else {}
    w=world(image,users,cash,patches,kind)
    lines=[header(name,users,cash)]; tags=[]
    for i,op in enumerate(ops):
        if upto is not None and i>upto: break
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
        tags.append(getattr(w,"tags",[]) if not op.startswith("clock") else [])
        w.tags=[]
    return w,lines,tags


def fde_body(image,addr):
    start,end=image.exact_fde(addr)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    t=time.time(); out=[]; log=[]; steps=0; hit=set(); stubbed={}; ops=0; tags={}
    for case in scenarios.all_scenarios():
        w,lines,t2=run(image,case)
        out.extend(lines); steps+=w.steps; hit|=w.real.hit; ops+=len(case[2])
        for k,v in w.stubbed.items(): stubbed[k]=stubbed.get(k,0)+v
        for row in t2:
            for tag in row: tags[str(tag)]=tags.get(str(tag),0)+1
        log.append(f"{case[0]} {len(case[2])} operations {w.steps} instructions")
    text="\n".join(out)+"\n"
    print(len(out),"lines,",ops,"operations,",steps,"instructions,",round(time.time()-t,1),"s")
    records=dict(sha256=TARGET,entry=[hex(r.OP),hex(r.INSERT),hex(r.CANCEL)],operations=ops,instructions=steps,
                 vectors=hashlib.sha256(text.encode()).hexdigest(),stubs=dict(sorted(stubbed.items())),
                 event_tags=dict(sorted(tags.items())),functions=len(hit),
                 function_digest=hashlib.sha256("".join(f"{v:x}\n" for v in sorted(hit)).encode()).hexdigest(),
                 bodies_digest=hashlib.sha256(b"".join(fde_body(image,v) for v in sorted(hit))).hexdigest(),
                 main=[dict(at=hex(f),size=len(fde_body(image,f)),sha256=hashlib.sha256(fde_body(image,f)).hexdigest())
                       for f in SWEPT])
    records["mutations"]=mutations(image)
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        VECTORS.write_text(text, encoding="utf-8"); (HERE/"records.json").write_text(body, encoding="utf-8")
        (HERE/"replay.log").write_text("\n".join(log)+"\n"+"\n".join(f"{v:#x}" for v in sorted(hit))+"\n", encoding="utf-8")
    else:
        require(VECTORS.read_text(encoding="utf-8")==text,"vector drift"); require((HERE/"records.json").read_text(encoding="utf-8")==body,"record drift")
    print("ok",records["vectors"])


def inverted(image,at):
    """Patch that inverts the conditional jump at this address."""
    op=image.blob[image.offset(at)]
    if 0x70<=op<=0x7f: return {at:op^1}
    second=image.blob[image.offset(at)+1]
    require(op==0x0f and 0x80<=second<=0x8f,f"not a conditional jump {at:#x}")
    return {at+1:second^1}


def probe(image,cases,base,patches):
    """First probe whose lines change, or None."""
    for name in PROBES:
        try: _,lines,_=run(image,cases[name],patches)
        except Exception as e: return name,"stops "+type(e).__name__
        if lines!=base[name]: return name,"differs"
    return None


def mutations(image):
    cases={c[0]:c for c in scenarios.all_scenarios()}
    base={}; executed=set()
    for name in PROBES:
        w,base[name],_=run(image,cases[name]); executed|=set(w.cache)
    named=[]
    for at,name,why in NAMED:
        _,lines,_=run(image,cases[name],inverted(image,at))
        require(lines!=base[name],f"undetected {at:#x}")
        named.append(dict(at=hex(at),scenario=name,why=why))
    swept={}
    for f in SWEPT:
        start,end=image.fde(f)
        jumps=sorted(a for a in executed if start<=a<end and (0x70<=image.blob[image.offset(a)]<=0x7f or
                     (image.blob[image.offset(a)]==0x0f and 0x80<=image.blob[image.offset(a)+1]<=0x8f)))
        rows={hex(a):probe(image,cases,base,inverted(image,a)) for a in jumps}
        swept[hex(f)]=dict(jumps=len(jumps),differs=sum(1 for r in rows.values() if r and r[1]=="differs"),
                          stops=sum(1 for r in rows.values() if r and r[1]!="differs"),
                          unchanged=sorted(a for a,r in rows.items() if r is None))
        print(hex(f),{k:v for k,v in swept[hex(f)].items() if k!="unchanged"},len(swept[hex(f)]["unchanged"]),"unchanged",flush=True)
    return dict(named=named,swept=swept)

if __name__=="__main__":
    main()
