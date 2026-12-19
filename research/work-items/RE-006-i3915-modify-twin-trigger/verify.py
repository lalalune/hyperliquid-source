"""RE-006 (#3915). Runs the trigger-order sequences of RE-006-i3915-trigger-modify
through the node #115 modify twin 0x555f0d0 (placement copy 0x5900070, cancel
copy 0x58e0fa0) on the +0xb70 exchange copy of RE-006-i3915-modify-twin-sink,
and compares every line with the committed vectors
src/exchange/tests/data/modify_trigger_115.tsv (written by the original
0x555d440 / 0x58fc770 / 0x58e0280). Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-modify-twin-trigger/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-modify-twin-trigger/verify.py --save   # rewrite records
"""
import argparse,hashlib,importlib.util,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
WI=HERE.parent
sys.path.insert(0,str(WI/"RE-006-i3915-trigger-modify")); sys.path.insert(0,str(WI/"RE-006-i3915-modify-whole-call"))


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m


tv=load("trigger_verify",WI/"RE-006-i3915-trigger-modify/verify.py")
tw=load("twin_verify",WI/"RE-006-i3915-modify-twin-sink/verify.py")
rt=tv.rt; r,x,require=rt.r,rt.x,rt.require
pp=tw.pp

TARGET=tw.TARGET
PLACE,PLACE_TWIN=0x58fc770,0x5900070
CANCEL,CANCEL_TWIN=0x58e0280,0x58e0fa0
LOOKUP=0x58f9900  # called by both 0x555d66f and 0x555f2ff: shared, not copied
PROBES=("limit_to_trigger","trigger_to_trigger","trigger_to_limit","client_ids","cancel","cap")


class TwinTrigger(tw.Twin,rt.TriggerWorld):
    """Twin entry points and the +0xb70 copy (tw.Twin) with the trigger lanes,
    stored-order lines and `opened` of rt.TriggerWorld."""


def outcome(image,case,want,kind=TwinTrigger,patches=None):
    try: _,lines=tw.run(image,case,kind,patches)
    except Exception as e: return "stops "+str(e.__cause__ or e)[-60:]
    return "same" if lines==want else "differs"


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    require(tw.mv.CASH==tv.CASH,"same opening cash as the committed vectors")
    vectors=tv.VECTORS.read_text()
    committed=tw.blocks(vectors); cases=list(tv.scenarios.all_scenarios())
    require(len(committed)==len(cases),"one committed block per sequence")
    md=pp.Cs(pp.CS_ARCH_X86,pp.CS_MODE_64)
    table={};todo=[(tw.ORIGINAL,tw.TWIN),(PLACE,PLACE_TWIN),(CANCEL,CANCEL_TWIN)]+list(pp.ROOTS)
    while todo:
        p,q=todo.pop(0)
        if (p,q) in table: continue
        table[(p,q)]=pp.compare(image,md,p,q)
        todo+=[c for c in table[(p,q)]["calls"] if c not in table and c[0]!=c[1]]
    originals={p for p,q in table}
    require(LOOKUP not in originals,"lookup shared by both modify copies")
    t=time.time(); steps=0; seen=set(); hit=set(); ops=0; log=[]; sink=set(); tails=[]
    for case,want in zip(cases,committed):
        w,lines=tw.run(image,case,TwinTrigger)
        steps+=w.steps; seen|=w.seen; hit|=w.real.hit|{tw.TWIN}; ops+=len(case[2]); sink|=w.sink_reads
        tails+=[(case[0],tl) for tl in w.tail_exceptions]
        if lines==want: log.append(f"same {case[0]} {len(case[2])} ops {len(lines)} lines {w.steps} instructions")
        else:
            bad=next((i for i,(p,q) in enumerate(zip(lines,want)) if p!=q),min(len(lines),len(want)))
            log.append(f"DIFF {case[0]} line {bad}: twin {lines[bad:bad+1]} committed {want[bad:bad+1]}")
    same=sum(l.startswith("same") for l in log)
    for f in (tw.TWIN,PLACE_TWIN,CANCEL_TWIN,LOOKUP,0x593b2f0,0x51f9c70): require(f in seen,"%#x executed"%f)
    leaked=sorted(hex(f) for f in originals if f in seen)
    require({o for _,o in sink}<=set(tw.SINK),"sink reads within the five None words")
    named={c[0]:(c,b) for c,b in zip(cases,committed)}
    controls=[]
    def control(what,kind=TwinTrigger,patches=None,expect=lambda res:any(v!="same" for v in res.values())):
        res={p:outcome(image,*named[p],kind=kind,patches=patches) for p in PROBES}
        controls.append(dict(control=what,**res))
        require(expect(res),"control "+what)
    for at,name,why in tv.NAMED:
        if image.fde(at)[0]!=PLACE:
            # Lookup jumps (shared body): inverting them changes the twin too.
            control(f"jump {at:#x} inverted (shared lookup)",patches=tv.inverted(image,at))
            continue
        j=PLACE_TWIN+(at-PLACE)
        require(image.blob[image.offset(j):image.offset(j)+6]==image.blob[image.offset(at):image.offset(at)+6],"same jump in the copy")
        control(f"jump {j:#x} inverted (copy of {at:#x})",patches=tv.inverted(image,j))
        control(f"jump {at:#x} inverted (original only)",patches=tv.inverted(image,at),
                expect=lambda res: all(v=="same" for v in res.values()))
    class Unshifted(TwinTrigger):
        SHIFT=0
    control("fields at the original offsets",Unshifted,expect=lambda res: all(v!="same" for v in res.values()))
    log+=[f"control {c['control']}: "+"; ".join(f"{p} {c[p]}" for p in PROBES) for c in controls]
    log+=[f"sink read {o:#x} at {pc:#x}" for pc,o in sorted(sink,key=lambda t:t[1])]
    log+=[f"sequences {len(cases)} same {same} operations {ops} modify calls {vectors.count(chr(10)+'> modify')} "
          f"stored-order lines {sum(1 for l in vectors.splitlines() if l.startswith('trigger '))}",
          f"functions executed {len(hit)} instructions {steps} originals executed {leaked}",
          f"vectors sha256 {hashlib.sha256(vectors.encode()).hexdigest()}",
          f"seconds {time.time()-t:.0f}"]
    text="\n".join(log)+"\n"
    print(text,end="")
    require(same==len(cases) and not leaked,"twin matches the committed lines")
    records=dict(target=TARGET,entry=hex(tw.TWIN),original=hex(tw.ORIGINAL),shift=hex(tw.SHIFT),
                 placement=dict(original=hex(PLACE),copy=hex(PLACE_TWIN)),cancel=dict(original=hex(CANCEL),copy=hex(CANCEL_TWIN)),
                 shared_lookup=hex(LOOKUP),
                 vectors=str(tv.VECTORS.relative_to(r.ROOT)),vectors_sha256=hashlib.sha256(vectors.encode()).hexdigest(),
                 sequences=len(cases),operations=ops,instructions=steps,
                 sink_reads=[dict(read_at=hex(pc),copy_exchange_offset=hex(tw.GAP[0]+o)) for pc,o in sorted(sink,key=lambda t:t[1])],
                 fill_event_tail_exceptions=tails,
                 functions=sorted(hex(f) for f in hit),
                 pairs={f"{p:#x}":dict(copy=f"{q:#x}",kind=v["kind"],shifted=[hex(o) for o in v["shifted"]],
                                       other=[list(d) for d in v["other"]],executed=q in seen)
                        for (p,q),v in sorted(table.items())},
                 controls=controls)
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        (HERE/"records.json").write_text(body); (HERE/"replay.log").write_text(text)
    else:
        require((HERE/"records.json").read_text()==body,"record drift")
        require((HERE/"replay.log").read_text().split("seconds")[0]==text.split("seconds")[0],"log drift")
    print("ok")


if __name__=="__main__": main()
