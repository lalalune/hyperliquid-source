"""RE-006 (#3915). Runs the activation twin 0x58ef750 of node #115 whole on the
+0xb70 exchange copy of RE-006-i3915-modify-twin-sink, on the 38 sequences of
RE-006-i3915-trigger-activation, and compares every line with that packet's
committed vectors.tsv (written by the original 0x58f1c20). Stored orders are
created through the modify twin 0x555f0d0, so no function of the original
side runs. Then repeats the original's jump sweep in the copy: every jump the
original packet inverted is inverted at the same instruction of 0x58ef750 and
must give the same per-probe outcome. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-activation-twin/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-activation-twin/verify.py --save   # rewrite records
"""
import argparse,hashlib,importlib.util,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
WI=HERE.parent
for d in ("RE-006-i3915-trigger-activation","RE-006-i3915-trigger-modify","RE-006-i3915-modify-whole-call"):
    sys.path.insert(0,str(WI/d))


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m


import replay_activate as ra
import activation_scenarios as scenarios
av=load("activation_verify",WI/"RE-006-i3915-trigger-activation/verify.py")
tw=load("twin_verify",WI/"RE-006-i3915-modify-twin-sink/verify.py")
r,x,require=ra.r,ra.x,ra.require
pp=tw.pp

TARGET=tw.TARGET
ACTIVATE,ACTIVATE_TWIN=0x58f1c20,0x58ef750
PROBES=av.PROBES


class TwinActivate(tw.Twin,ra.ActivateWorld):
    """The +0xb70 copy and twin entry points (tw.Twin: modify 0x555f0d0,
    placement 0x5900070, cancel 0x58e0fa0) with the activation operation of
    ra.ActivateWorld, calling the copy 0x58ef750 with the same arguments."""
    ACTIVATE=ACTIVATE_TWIN
    def activate(self,user,oid):
        OUT=self.new(0x58,b"\xa5"*0x58); K=self.zero(32); self.words(K,oid); self.memory.put_bytes(K+8,user)
        EV=self.new(24); self.words(EV,0,8,0)
        self.call(self.ACTIVATE,(OUT,self.B,K,0,0,self.S,EV))
        return OUT,EV


class Unshifted(TwinActivate):
    SHIFT=0


def run(image,case,kind=TwinActivate,patches=None):
    name,users,ops=case
    w=kind(image,patches); w.build([r.USERS[c] for c in users],cash=av.CASH)
    lines=[f"scenario {name} {users} {av.CASH} 0"]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def outcome(image,case,want,kind=TwinActivate,patches=None):
    try: _,lines=run(image,case,kind,patches)
    except Exception: return "stops"
    return "same" if lines==want else "differs"


def instruction_map(image,a,b):
    """Address of each instruction of FDE a -> the instruction at the same index of FDE b."""
    md=pp.Cs(pp.CS_ARCH_X86,pp.CS_MODE_64)
    def addrs(f):
        s,e=image.exact_fde(f); o=image.offset(s)
        return [(i.address,i.size) for i in md.disasm(bytes(image.blob[o:o+e-s]),s)]
    A,B=addrs(a),addrs(b)
    require(len(A)==len(B),"same instruction count")
    return {p:(q,n,m) for (p,n),(q,m) in zip(A,B)}


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true")
    ap.add_argument("--no-sweep",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    vectors=av.VECTORS.read_text(encoding="utf-8")
    committed=tw.blocks(vectors); cases=list(scenarios.all_scenarios())
    require(len(committed)==len(cases),"one committed block per sequence")
    md=pp.Cs(pp.CS_ARCH_X86,pp.CS_MODE_64)
    table={};todo=[(ACTIVATE,ACTIVATE_TWIN),(tw.ORIGINAL,tw.TWIN)]+list(pp.ROOTS)
    while todo:
        p,q=todo.pop(0)
        if (p,q) in table: continue
        table[(p,q)]=pp.compare(image,md,p,q)
        todo+=[c for c in table[(p,q)]["calls"] if c not in table and c[0]!=c[1]]
    require(table[(ACTIVATE,ACTIVATE_TWIN)]["kind"]=="shifted copy","0x58ef750 is a shifted copy")
    originals={p for p,q in table}
    t=time.time(); steps=0; seen=set(); hit=set(); ops=0; log=[]; sink=set()
    for case,want in zip(cases,committed):
        w,lines=run(image,case)
        steps+=w.steps; seen|=w.seen; hit|=w.real.hit|{ACTIVATE_TWIN}; ops+=len(case[2]); sink|=w.sink_reads
        if lines==want: log.append(f"same {case[0]} {len(case[2])} ops {len(lines)} lines {w.steps} instructions")
        else:
            bad=next((i for i,(p,q) in enumerate(zip(lines,want)) if p!=q),min(len(lines),len(want)))
            log.append(f"DIFF {case[0]} line {bad}: twin {lines[bad:bad+1]} committed {want[bad:bad+1]}")
    same=sum(l.startswith("same") for l in log)
    for f in (ACTIVATE_TWIN,0x5909b30,tw.TWIN,0x5900070,0x58e0fa0): require(f in seen,"%#x executed"%f)
    leaked=sorted(hex(f) for f in originals if f in seen)
    require({o for _,o in sink}<=set(tw.SINK),"sink reads within the five None words")
    named={c[0]:(c,b) for c,b in zip(cases,committed)}
    imap=instruction_map(image,ACTIVATE,ACTIVATE_TWIN)
    def copy_of(at):
        q,n,m=imap[at]
        require(n==m and image.blob[image.offset(q):image.offset(q)+n]==image.blob[image.offset(at):image.offset(at)+n],
                "same jump bytes at %#x / %#x"%(at,q))
        return q
    controls=[]
    def control(what,kind=TwinActivate,patches=None,expect=lambda res:any(v!="same" for v in res.values())):
        res={p:outcome(image,*named[p],kind=kind,patches=patches) for p in PROBES}
        controls.append(dict(control=what,**res))
        require(expect(res),"control "+what)
        return res
    for at,probe,why in av.NAMED:
        q=copy_of(at)
        control(f"jump {q:#x} inverted (copy of {at:#x})",patches=av.inverted(image,q))
        control(f"jump {at:#x} inverted (original only)",patches=av.inverted(image,at),
                expect=lambda res: all(v=="same" for v in res.values()))
    control("fields at the original offsets",Unshifted,expect=lambda res: all(v!="same" for v in res.values()))
    log+=[f"control {c['control']}: "+"; ".join(f"{p} {c[p]}" for p in PROBES) for c in controls]
    sweep=None
    if not a.no_sweep:
        # The original's sweep rows hold only probes that did not stay the same.
        orig=json.loads((WI/"RE-006-i3915-trigger-activation/records.json").read_text(encoding="utf-8"))["mutations"]["swept"]["rows"]
        rows={}; agree=0
        for at in sorted(orig,key=lambda s:int(s,16)):
            q=copy_of(int(at,16))
            res={p:outcome(image,*named[p],patches=av.inverted(image,q)) for p in PROBES}
            got={p:v for p,v in res.items() if v!="same"}
            rows[hex(q)]=dict(original=at,outcome=got,agrees=got==orig[at]); agree+=got==orig[at]
        sweep=dict(jumps=len(orig),agree=agree,rows=rows)
        log.append(f"sweep: {agree} of {len(orig)} copied jumps give the original's per-probe outcome")
        require(agree==len(orig),"copy sweep agrees with the original sweep")
    log+=[f"sink read {o:#x} at {pc:#x}" for pc,o in sorted(sink,key=lambda t:t[1])]
    log+=[f"sequences {len(cases)} same {same} operations {ops} activations {vectors.count(chr(10)+'> activate')}",
          f"functions executed {len(hit)} instructions {steps} originals executed {leaked}",
          f"vectors sha256 {hashlib.sha256(vectors.encode()).hexdigest()}",
          f"seconds {time.time()-t:.0f}"]
    text="\n".join(log)+"\n"
    print(text,end="")
    require(same==len(cases) and not leaked,"twin matches the committed lines")
    body_of=lambda f:(lambda s,e:image.blob[image.offset(s):image.offset(s)+e-s])(*image.exact_fde(f))
    records=dict(target=TARGET,entry=hex(ACTIVATE_TWIN),original=hex(ACTIVATE),shift=hex(tw.SHIFT),
                 fde={hex(f):dict(end=hex(image.exact_fde(f)[1]),size=len(body_of(f)),sha256=hashlib.sha256(body_of(f)).hexdigest())
                      for f in (ACTIVATE,ACTIVATE_TWIN)},
                 vectors=str(av.VECTORS.relative_to(r.ROOT)),vectors_sha256=hashlib.sha256(vectors.encode()).hexdigest(),
                 sequences=len(cases),operations=ops,instructions=steps,
                 sink_reads=[dict(read_at=hex(pc),copy_exchange_offset=hex(tw.GAP[0]+o)) for pc,o in sorted(sink,key=lambda t:t[1])],
                 functions=sorted(hex(f) for f in hit),
                 pairs={f"{p:#x}":dict(copy=f"{q:#x}",kind=v["kind"],shifted=[hex(o) for o in v["shifted"]],
                                       other=[list(d) for d in v["other"]],executed=q in seen)
                        for (p,q),v in sorted(table.items())},
                 controls=controls)
    if sweep is not None: records["sweep"]=sweep
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        (HERE/"records.json").write_text(body, encoding="utf-8"); (HERE/"replay.log").write_text(text, encoding="utf-8")
    elif sweep is not None:
        require((HERE/"records.json").read_text(encoding="utf-8")==body,"record drift")
        require((HERE/"replay.log").read_text(encoding="utf-8").split("seconds")[0]==text.split("seconds")[0],"log drift")
    print("ok")


if __name__=="__main__": main()
