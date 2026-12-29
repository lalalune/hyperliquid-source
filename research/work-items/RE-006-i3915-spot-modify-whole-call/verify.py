"""RE-006 (#3915). Whole calls of the spot arm (Y) of node #115 `modify` 0x555d440.

Interprets 0x555d440 on the persistent spot world of
RE-010-node115-spot-whole-call, writes the target's lines to
src/exchange/tests/data/spot_modify_call_115.tsv and checks mutation controls.

  python3 -B research/work-items/RE-006-i3915-spot-modify-whole-call/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-spot-modify-whole-call/verify.py --save   # rewrite
"""
import argparse,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay_spot_modify as rm
import spot_modify_scenarios as scenarios
sp,r,x,require=rm.sp,rm.r,rm.x,rm.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=r.ROOT/"src/exchange/tests/data/spot_modify_call_115.tsv"
# Conditional jumps that must change the lines when inverted: (address, scenario, why)
NAMED=[
    (0x555d4a0,"replace","byte +0x42ac == 0 lets a spot asset into arm Y (else 0x108)"),
    (0x555e637,"always","lookup tag 2 (no old order) skips the removal"),
    (0x555e867,"alo_cross","placement word 0x1a2 selects success; else the failed-placement arm"),
]
SWEPT=(0x555d440,0x58f9270)
PROBES=("replace","ask_side","alo_cross","always","minimum","checks_first","client_ids","short_quote")


def run(image,case,patches=None):
    name,users,funds,ops=case
    w=rm.SpotModifyWorld(image,patches)
    w.build([r.USERS[c] for c in users],[funds.get(c,(sp.FUNDS,sp.FUNDS)) for c in users])
    lines=[sp.header(name,users,funds)]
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
    for name in PROBES:
        try: _,lines=run(image,cases[name],patches)
        except Exception as e: return name,"stops "+type(e.__cause__ or e).__name__
        if lines!=base[name]: return name,"differs"
    return None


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
        swept[hex(f)]=dict(jumps=len(jumps),differs=sum(1 for v in rows.values() if v and v[1]=="differs"),
                          stops=sum(1 for v in rows.values() if v and v[1]!="differs"),
                          unchanged=sorted(a for a,v in rows.items() if v is None))
        print(hex(f),{k:v for k,v in swept[hex(f)].items() if k!="unchanged"},flush=True)
    return dict(named=named,swept=swept)


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true")
    ap.add_argument("--no-mutations",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    t=time.time(); out=[]; log=[]; steps=0; hit=set(); stubbed={}; ops=0; replies={}
    for case in scenarios.all_scenarios():
        w,lines=run(image,case)
        out.extend(lines); steps+=w.steps; hit|=w.real.hit|{rm.MODIFY}; ops+=len(case[3])
        for k,v in w.stubbed.items(): stubbed[k]=stubbed.get(k,0)+v
        for l in lines:
            if l.startswith("reply modify"): k=" ".join(l.split()[2:5]); replies[k]=replies.get(k,0)+1
        log.append(f"{case[0]} {len(case[3])} operations {w.steps} instructions")
    for f in (0x58f9270,0x58e1f40,0x593cad0,0x5af0be0,0x5591ce0,0x5af3990,0x58fe4d0,0x5af06d0,0x5af1960,0x3c0f840):
        require(f in hit,f"not interpreted {f:#x}")
    text="\n".join(out)+"\n"
    modifies=sum(1 for l in out if l.startswith("> modify"))
    print(len(out),"lines,",ops,"operations,",modifies,"modify calls,",steps,"instructions,",round(time.time()-t,1),"s")
    records=dict(sha256=TARGET,entry=hex(rm.MODIFY),operations=ops,modify_calls=modifies,instructions=steps,
                 vectors=hashlib.sha256(text.encode()).hexdigest(),stubs=dict(sorted(stubbed.items())),
                 modify_replies=dict(sorted(replies.items())),functions=len(hit),
                 function_digest=hashlib.sha256("".join(f"{v:x}\n" for v in sorted(hit)).encode()).hexdigest(),
                 bodies_digest=hashlib.sha256(b"".join(fde_body(image,v) for v in sorted(hit))).hexdigest(),
                 main=[dict(at=hex(f),size=len(fde_body(image,f)),sha256=hashlib.sha256(fde_body(image,f)).hexdigest())
                       for f in SWEPT])
    if a.no_mutations:
        if a.save: VECTORS.write_text(text, encoding="utf-8")
        print("vectors",records["vectors"]); print(json.dumps(records["modify_replies"])); return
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
