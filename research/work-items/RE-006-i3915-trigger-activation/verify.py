"""RE-006 (#3915). Activation of stored (trigger) orders by the node #115 book
function 0x58f1c20, run whole in tools/x86_115.py on the world of
RE-006-i3915-trigger-modify. Writes vectors.tsv and checks the mutation
controls of 0x58f1c20. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-trigger-activation/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-trigger-activation/verify.py --save   # rewrite
"""
import argparse,collections,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay_activate as ra
import activation_scenarios as scenarios
r,x,require=ra.r,ra.x,ra.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"
CASH=100_000_000
PROBES=("missing","limit_sell_cross","market_sell","refused_far","no_size_no_position","reduce_only","self_trade")
# Jumps of 0x58f1c20 whose inversion must change the lines or stop the run.
NAMED=[
    (0x58f1d8a,"missing","0x57f7bd0 owner lookup at book +0xe8: a miss returns 2^63+2"),
    (0x58f1edb,"missing","0x57fbf50 lookup of the oid in the owner's stored orders: a miss returns 2^63+3"),
    # jne after `cmp dword [rbp], 2` at 0x58f2037 (the first version named the cmp itself,
    # which inverted() refused and the except below counted as a change).
    (0x58f203b,"limit_sell_cross","stored value tag 2 (trigger) takes 0x58ed0f0; otherwise 0x58ec4f0 (trailing)"),
    (0x58f2a12,"refused_far","0x4488e00 (slot 0x64e5a70) refuses the price: 2^63+1 with price, limit/opp, oid, side"),
]


def run(image,case,patches=None):
    name,users,ops=case
    w=ra.ActivateWorld(image,patches); w.build([r.USERS[c] for c in users],cash=CASH)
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


def mutations(image):
    cases={c[0]:c for c in scenarios.all_scenarios()}
    base={}; executed=set()
    for name in PROBES:
        w,base[name]=run(image,cases[name]); executed|=set(w.cache)
    def probe(patches):
        out={}
        for name in PROBES:
            try: _,lines=run(image,cases[name],patches)
            except Exception: out[name]="stops"; continue
            if lines!=base[name]: out[name]="differs"
        return out
    named=[]
    for at,name,why in NAMED:
        require(at in executed,f"named jump not executed {at:#x}")
        patch=inverted(image,at)  # outside the try: a non-jump address must fail, not count
        try: _,lines=run(image,cases[name],patch); changed=lines!=base[name]
        except Exception: changed=True
        require(changed,f"undetected {at:#x}")
        named.append(dict(at=hex(at),scenario=name,why=why))
    start,end=image.exact_fde(ra.ACTIVATE)
    jumps=sorted(a for a in executed if start<=a<end and is_jcc(image,a))
    rows={hex(a):probe(inverted(image,a)) for a in jumps}
    swept=dict(jumps=len(jumps),rows=rows,
               differs=sum(1 for v in rows.values() if "differs" in v.values()),
               stops_only=sum(1 for v in rows.values() if v and "differs" not in v.values()),
               unchanged=sorted(a for a,v in rows.items() if not v))
    print(hex(ra.ACTIVATE),{k:v for k,v in swept.items() if k not in ("rows","unchanged")},len(swept["unchanged"]),"unchanged",flush=True)
    return dict(named=named,swept=swept)


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true")
    ap.add_argument("--no-mutations",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    t=time.time(); out=[]; log=[]; steps=0; hit=set(); stubbed=collections.Counter(); ops=0
    for case in scenarios.all_scenarios():
        w,lines=run(image,case)
        out.extend(lines); steps+=w.steps; hit|=w.real.hit|{ra.ACTIVATE}; ops+=len(case[2])
        stubbed.update(w.stubbed)
        log.append(f"{case[0]} {len(case[2])} operations {w.steps} instructions")
    for f in (ra.ACTIVATE,0x5901dd0,0x58ed0f0,0x4488e00,0x50eb690,0x5a01110): require(f in hit,"%#x interpreted"%f)
    text="\n".join(out)+"\n"
    replies=collections.Counter(" ".join(l.split()[2:3+(l.split()[2] in ("error","missing"))]) for l in out if l.startswith("reply activate"))
    count=lambda p:sum(1 for l in out if l.startswith(p))
    print(len(out),"lines,",ops,"operations,",count("> activate"),"activations,",dict(replies),steps,"instructions,",round(time.time()-t,1),"s")
    records=dict(sha256=TARGET,entry=hex(ra.ACTIVATE),operations=ops,activations=count("> activate"),
                 activation_replies=dict(sorted(replies.items())),
                 activation_fills=sum(1 for i,l in enumerate(out) if l.startswith("fill ") and any(out[j].startswith("reply activate") for j in range(max(0,i-6),i))),
                 triggered_statuses=sum(1 for l in out if l.startswith("status ") and l.endswith("| Triggered 0000000000000000")),
                 instructions=steps,vectors=hashlib.sha256(text.encode()).hexdigest(),stubs=dict(sorted(stubbed.items())),
                 functions=len(hit),function_digest=hashlib.sha256("".join(f"{v:x}\n" for v in sorted(hit)).encode()).hexdigest(),
                 main=[dict(at=hex(f),size=len(fde_body(image,f)),sha256=hashlib.sha256(fde_body(image,f)).hexdigest())
                       for f in (ra.ACTIVATE,0x5593ec0)])
    if not a.no_mutations: records["mutations"]=mutations(image)
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        VECTORS.write_text(text, encoding="utf-8")
        if not a.no_mutations:
            (HERE/"records.json").write_text(body, encoding="utf-8")
            (HERE/"replay.log").write_text("\n".join(log)+"\n"+"\n".join(f"{v:#x}" for v in sorted(hit))+"\n", encoding="utf-8")
    else:
        require(VECTORS.read_text(encoding="utf-8")==text,"vector drift")
        if not a.no_mutations: require((HERE/"records.json").read_text(encoding="utf-8")==body,"record drift")
    print("ok",records["vectors"])


if __name__=="__main__":
    main()
