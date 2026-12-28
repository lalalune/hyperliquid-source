"""RE-006 (#3915). Trailing-stop orders of node #115: placement 0x5569000 and
activation 0x58f1c20 (its arm for stored values other than tag 2), run whole in
tools/x86_115.py on the world of RE-006-i3915-trigger-activation. Writes
vectors.tsv and checks the mutation controls. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-trailing-activation/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-trailing-activation/verify.py --save   # rewrite
"""
import argparse,collections,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay_trailing as rt
import trailing_scenarios as scenarios
r,x,require=rt.r,rt.x,rt.require
ra=rt.ra

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"
CASH=100_000_000
INSERT=0x5919fc0
SHAPE=0x5a21510
PROBES=("pct_buy","pct_sell","px_buy","px_sell","activation_waiting","cap","per_user","reduce_only","price_refused","best_moved_sell","px_exhausted","px_carry")
# Jumps whose inversion must change the lines or stop the run.
NAMED=[
    (0x58f203b,"pct_buy","stored value tag 2 takes the trigger arm; any other tag the trailing arm (row 0x58ec4f0)"),
    (0x58f207d,"activation_waiting","best (value +0xd0) zero: 2^63+3, nothing changes"),
    (0x58f2094,"pct_sell","sell byte (value +0xb2) equal to 1 takes the falling arm"),
    (0x58f209c,"px_sell","mode byte (value +0xb8) nonzero: best - amount on a sell"),
    (0x58f20ae,"px_exhausted","best - amount must be above zero, else 2^63+3"),
    (0x58f21eb,"px_buy","mode byte nonzero: best + amount on a buy"),
    (0x58f21f4,"px_carry","best + amount must not carry, else 2^63+3"),
    (0x591a1c4,"cap","exchange +0xa68 not below +0xa60: status 0xdf"),
    (0x591a19b,"per_user","per-user count (exchange +0xa38 map, row +0x18) above 9: status 0xe0"),
]


def run(image,case,patches=None):
    name,users,ops=case
    w=rt.TrailingWorld(image,patches); w.build([r.USERS[c] for c in users],cash=CASH)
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
    swept={}
    for f in (ra.ACTIVATE,INSERT,rt.REST):
        start,end=image.exact_fde(f)
        jumps=sorted(a for a in executed if start<=a<end and is_jcc(image,a))
        rows={hex(a):probe(inverted(image,a)) for a in jumps}
        one=dict(jumps=len(jumps),rows=rows,
                 differs=sum(1 for v in rows.values() if "differs" in v.values()),
                 stops_only=sum(1 for v in rows.values() if v and "differs" not in v.values()),
                 unchanged=sorted(a for a,v in rows.items() if not v))
        print(hex(f),{k:v for k,v in one.items() if k not in ("rows","unchanged")},len(one["unchanged"]),"unchanged",flush=True)
        swept[hex(f)]=one
    return dict(named=named,swept=swept)


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true")
    ap.add_argument("--no-mutations",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    t=time.time(); out=[]; log=[]; steps=0; hit=set(); stubbed=collections.Counter(); ops=0
    for case in scenarios.all_scenarios():
        w,lines=run(image,case)
        out.extend(lines); steps+=w.steps; hit|=w.real.hit|{ra.ACTIVATE,rt.REST}; ops+=len(case[2])
        stubbed.update(w.stubbed)
        log.append(f"{case[0]} {len(case[2])} operations {w.steps} instructions")
    for f in (rt.REST,SHAPE,INSERT,0x593a7a0,ra.ACTIVATE,0x58ec4f0,0x5901dd0,0x4488e00,0x50eb690,0x5a01110):
        require(f in hit,"%#x interpreted"%f)
    text="\n".join(out)+"\n"
    def reply(l):
        f=l.split(); return " ".join(f[1:3]+f[3:4]*(f[2] in ("error","missing")))
    replies=collections.Counter(reply(l) for l in out if l.startswith(("reply activate","reply trail")))
    count=lambda p:sum(1 for l in out if l.startswith(p))
    print(len(out),"lines,",ops,"operations,",count("> trail"),"placements,",count("> activate"),"activations,",dict(replies),steps,"instructions,",round(time.time()-t,1),"s")
    records=dict(sha256=TARGET,entries=[hex(rt.REST),hex(ra.ACTIVATE)],operations=ops,placements=count("> trail"),
                 activations=count("> activate"),replies=dict(sorted(replies.items())),
                 trailing_closed=sum(1 for l in out if l.startswith("status ") and "Trailing Stop Market" in l and " | Activation " in l),
                 instructions=steps,vectors=hashlib.sha256(text.encode()).hexdigest(),stubs=dict(sorted(stubbed.items())),
                 functions=len(hit),function_digest=hashlib.sha256("".join(f"{v:x}\n" for v in sorted(hit)).encode()).hexdigest(),
                 main=[dict(at=hex(f),size=len(fde_body(image,f)),sha256=hashlib.sha256(fde_body(image,f)).hexdigest())
                       for f in (rt.REST,SHAPE,INSERT,ra.ACTIVATE)])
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
