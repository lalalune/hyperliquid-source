"""RE-006 (#3915). Trigger orders through the node #115 `modify` operation
0x555d440 and the cancel 0x58e0280, run whole in tools/x86_115.py.

Writes the target lines to src/exchange/tests/data/modify_trigger_115.tsv and
checks the mutation controls of the lookup 0x58f9900 and of 0x555d440.

  python3 -B research/work-items/RE-006-i3915-trigger-modify/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-trigger-modify/verify.py --save   # rewrite
"""
import argparse,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay_trigger as rt
import trigger_scenarios as scenarios
r,x,require=rt.r,rt.x,rt.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=r.ROOT/"src/exchange/tests/data/modify_trigger_115.tsv"
CASH=100_000_000
SWEPT=(0x555d440,0x58f9900)
PROBES=("limit_to_trigger","trigger_to_trigger","trigger_to_limit","client_ids","cancel")
# Jumps whose inversion must change the lines (or stop the run): (address, scenario, why)
NAMED=[
    (0x58f9f4d,"limit_to_trigger","old order resting in the book: a new order of kind != 2 (trigger) gives 0x3c"),
    (0x58f9f71,"trigger_to_limit","old order stored: a new order of kind 2 (limit) gives 0x3c"),
    (0x58f9e66,"trigger_to_trigger","owner order map searched by 0x57fbf50: a miss gives 0x3b"),
    (0x58f9eb0,"limit_to_trigger","a miss with always places the new order without a removal"),
    (0x58fc931,"trigger_to_trigger","0x58fc770: kind 2 takes the limit arm, otherwise the trigger arm at 0x58fc97e"),
    (0x58fc9f0,"cap","0x58fc770 trigger arm: 0x5495210 result other than LIMIT+0x1b is the error (rejection 24)"),
]


def run(image,case,patches=None):
    name,users,ops=case
    w=rt.TriggerWorld(image,patches); w.build([r.USERS[c] for c in users],cash=CASH)
    lines=[f"scenario {name} {users} {CASH} 0"]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def fde_body(image,addr):
    start,end=image.exact_fde(addr)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def inverted(image,at):
    op=image.blob[image.offset(at)]
    if 0x70<=op<=0x7f: return {at:op^1}
    second=image.blob[image.offset(at)+1]
    require(op==0x0f and 0x80<=second<=0x8f,f"not a conditional jump {at:#x}")
    return {at+1:second^1}


def is_jcc(image,a):
    b=image.blob[image.offset(a)]
    return 0x70<=b<=0x7f or (b==0x0f and 0x80<=image.blob[image.offset(a)+1]<=0x8f)


def probe(image,cases,base,patches):
    out={}
    for name in PROBES:
        try: _,lines=run(image,cases[name],patches)
        except Exception as e: out[name]="stops"; continue
        if lines!=base[name]: out[name]="differs"
    return out


def mutations(image):
    cases={c[0]:c for c in scenarios.all_scenarios()}
    base={}; executed=set()
    for name in PROBES:
        w,base[name]=run(image,cases[name]); executed|=set(w.cache)
    named=[]
    for at,name,why in NAMED:
        require(at in executed,f"named jump not executed {at:#x}")
        try: _,lines=run(image,cases[name],inverted(image,at)); changed=lines!=base[name]
        except Exception: changed=True
        require(changed,f"undetected {at:#x}")
        named.append(dict(at=hex(at),scenario=name,why=why))
    swept={}
    for f in SWEPT:
        start,end=image.fde(f)
        jumps=sorted(a for a in executed if start<=a<end and is_jcc(image,a))
        rows={hex(a):probe(image,cases,base,inverted(image,a)) for a in jumps}
        swept[hex(f)]=dict(jumps=len(jumps),rows=rows,
                          differs=sum(1 for v in rows.values() if "differs" in v.values()),
                          stops_only=sum(1 for v in rows.values() if v and "differs" not in v.values()),
                          unchanged=sorted(a for a,v in rows.items() if not v))
        print(hex(f),{k:v for k,v in swept[hex(f)].items() if k not in ("rows","unchanged")},
              len(swept[hex(f)]["unchanged"]),"unchanged",flush=True)
    return dict(named=named,swept=swept)


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true")
    ap.add_argument("--no-mutations",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    t=time.time(); out=[]; log=[]; steps=0; hit=set(); stubbed={}; ops=0; replies={}
    for case in scenarios.all_scenarios():
        w,lines=run(image,case)
        out.extend(lines); steps+=w.steps; hit|=w.real.hit|{rt.rm.MODIFY}; ops+=len(case[2])
        for k,v in w.stubbed.items(): stubbed[k]=stubbed.get(k,0)+v
        for i,l in enumerate(lines):
            if l.startswith("reply modify"):
                kind="trigger" if " t" in lines[i-1] else "limit"
                k=kind+" "+" ".join(l.split()[2:4]); replies[k]=replies.get(k,0)+1
        log.append(f"{case[0]} {len(case[2])} operations {w.steps} instructions")
    require(0x58f9900 in hit and 0x58fc770 in hit and 0x58e0280 in hit,"lookup, placement and cancel interpreted")
    text="\n".join(out)+"\n"
    count=lambda p:sum(1 for l in out if l.startswith(p))
    print(len(out),"lines,",ops,"operations,",count("> modify"),"modify calls,",count("trigger "),"stored-order lines,",
          steps,"instructions,",round(time.time()-t,1),"s")
    records=dict(sha256=TARGET,entry=hex(rt.rm.MODIFY),operations=ops,modify_calls=count("> modify"),
                 trigger_modifies=sum(1 for l in out if l.startswith("> modify") and " t" in l),
                 stored_order_lines=count("trigger "),stored_status_lines=sum(1 for l in out if l.startswith("status ") and " | " in l),
                 instructions=steps,vectors=hashlib.sha256(text.encode()).hexdigest(),stubs=dict(sorted(stubbed.items())),
                 modify_replies=dict(sorted(replies.items())),functions=len(hit),
                 function_digest=hashlib.sha256("".join(f"{v:x}\n" for v in sorted(hit)).encode()).hexdigest(),
                 bodies_digest=hashlib.sha256(b"".join(fde_body(image,v) for v in sorted(hit))).hexdigest(),
                 main=[dict(at=hex(f),size=len(fde_body(image,f)),sha256=hashlib.sha256(fde_body(image,f)).hexdigest())
                       for f in (*SWEPT,0x58fc770,0x58e0280)])
    if a.no_mutations:
        if a.save: VECTORS.write_text(text, encoding="utf-8")
        print("vectors",records["vectors"]); return
    records["mutations"]=mutations(image)
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        VECTORS.write_text(text, encoding="utf-8"); (HERE/"records.json").write_text(body, encoding="utf-8")
        (HERE/"replay.log").write_text("\n".join(log)+"\n"+"\n".join(f"{v:#x}" for v in sorted(hit))+"\n", encoding="utf-8")
    else:
        require(VECTORS.read_text(encoding="utf-8")==text,"vector drift"); require((HERE/"records.json").read_text(encoding="utf-8")==body,"record drift")
    print("ok",records["vectors"])


if __name__=="__main__":
    main()
