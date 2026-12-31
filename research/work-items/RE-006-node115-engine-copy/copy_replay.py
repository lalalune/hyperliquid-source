"""RE-006 engine copy. Runs the second placement call 0x5900070 (engine
0x5909b30, per-maker step 0x5912740) and the second cancellation 0x58e0fa0
of node #115 on every committed sequence of RE-006-node115-whole-match-call
and compares each line with src/exchange/tests/data/whole_call_115.tsv.

The copies read every exchange field from 0x7c0 up at +0xb70. The world
puts those fields there and fills the 0xb70 bytes they skip with 0xa5;
any read of those bytes stops the run.

  python3 -B research/work-items/RE-006-node115-engine-copy/copy_replay.py [--log FILE]
"""
import argparse,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import replay as r
import scenarios
import verify as v
from replay import x,require
import pairs as pp

COPY_OP,COPY_ENGINE,COPY_STEP,COPY_CANCEL=0x5900070,0x5909b30,0x5912740,0x58e0fa0
ORIGINAL=(0x58fc770,0x5901dd0,0x5911dd0,0x58e0280)
SHIFT=0xb70
GAP=(0x7c0,0x7c0+SHIFT)


class Copy(r.World):
    SHIFT=SHIFT
    ENTRY=COPY_OP
    CANCEL_ENTRY=COPY_CANCEL
    def build(self,*a,**k):
        super().build(*a,**k)
        if not self.SHIFT: return
        lo,hi=self.S+GAP[0],self.S+GAP[1]
        self.memory.put_bytes(lo,b"\xa5"*(hi-lo))
        self.gap=(lo,hi); self.gap_reads=[]
        read,bytes_at=self.memory.read,self.memory.bytes_at
        def guard(a,n):
            if a<hi and a+n>lo: raise x.Halt("read of skipped exchange bytes +%#x"%(a-self.S))
        def r2(a,n): guard(a,n); return read(a,n)
        def b2(a,n): guard(a,n); return bytes_at(a,n)
        self.memory.read=r2; self.memory.bytes_at=b2


def blocks(lines):
    out=[];cur=None
    for line in lines:
        if line.startswith("scenario "): cur=[line]; out.append(cur)
        else: cur.append(line)
    return out


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--log"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==v.TARGET,"node #115")
    committed=blocks(v.VECTORS.read_text().splitlines())
    cases=list(scenarios.all_scenarios())
    require(len(committed)==len(cases),"one committed block per sequence")
    t=time.time(); steps=0; hit=set(); ops=0; log=[]
    for case,want in zip(cases,committed):
        w,lines,_=v.run(image,case,kind=Copy)
        steps+=w.steps; hit|=w.real.hit; ops+=len(case[2])
        if lines!=want:
            bad=next(i for i,(p,q) in enumerate(zip(lines,want)) if p!=q) if len(lines)==len(want) else min(len(lines),len(want))
            log.append(f"DIFF {case[0]} line {bad}: copy {lines[bad:bad+1]} committed {want[bad:bad+1]}")
        else:
            log.append(f"same {case[0]} {len(case[2])} ops {len(lines)} lines")
    same=sum(l.startswith("same") for l in log)
    # Controls. Each must change the self-trade sequence.
    named={c[0]:(c,b) for c,b in zip(cases,committed)}
    case,want=named["self_trade"]
    class Unshifted(Copy): SHIFT=0
    def outcome(kind,patches=None):
        try: _,lines,_=v.run(image,case,patches,kind=kind)
        except Exception as e: return "stops "+str(e)[:80]
        return "same" if lines==want else "differs"
    jump=COPY_STEP+(0x5911ea4-0x5911dd0)
    require(image.blob[image.offset(jump):image.offset(jump)+2]==image.blob[image.offset(0x5911ea4):image.offset(0x5911ea4)+2],"same jump in the copy")
    controls=[("fields at the original offsets",outcome(Unshifted)),
              (f"jump {jump:#x} inverted (copy of 0x5911ea4)",outcome(Copy,v.inverted(image,jump))),
              ("jump 0x5911ea4 inverted (original only)",outcome(Copy,v.inverted(image,0x5911ea4)))]
    log+=[f"control {k}: {o}" for k,o in controls]
    require(controls[0][1]!="same" and controls[1][1]!="same" and controls[2][1]=="same","controls")
    # The entries are called directly; their callees must appear.
    for f in (COPY_ENGINE,COPY_STEP): require(f in hit,"copy %#x executed"%f)
    leaked=sorted(hex(f) for f in ORIGINAL if f in hit)
    log+=[f"sequences {len(cases)} same {same} operations {ops} lines {sum(map(len,committed))}",
          f"functions executed {len(hit)} instructions {steps} originals executed {leaked}",
          f"vectors sha256 {hashlib.sha256(v.VECTORS.read_bytes()).hexdigest()}",
          f"seconds {time.time()-t:.0f}"]
    table=pp.pairs(image)
    run_pairs=[(a,b,r["kind"]) for (a,b),r in sorted(table.items()) if b in hit or b in (COPY_OP,COPY_CANCEL)]
    log+=[f"pair {a:#x} {b:#x} executed: {k}" for a,b,k in run_pairs]
    require(all(k!="different length" for _,_,k in run_pairs),"executed pairs are copies")
    text="\n".join(log)+"\n"
    if a.log:
        Path(a.log).with_name("records.json").write_text(json.dumps(dict(
            target=v.TARGET,entries=[hex(COPY_OP),hex(COPY_CANCEL)],
            vectors=str(v.VECTORS.relative_to(r.ROOT)),
            vectors_sha256=hashlib.sha256(v.VECTORS.read_bytes()).hexdigest(),
            sequences=len(cases),operations=ops,instructions=steps,
            functions=sorted(hex(f) for f in hit),
            pairs={f"{p:#x}":dict(copy=f"{q:#x}",kind=t["kind"],shifted=[hex(o) for o in t["shifted"]],
                                  executed=q in hit or q in (COPY_OP,COPY_CANCEL))
                   for (p,q),t in sorted(table.items())},
            controls=dict(controls)),indent=1, sort_keys=True)+"\n")
    print(text,end="")
    if a.log: Path(a.log).write_text(text)
    require(same==len(cases) and not leaked,"copy matches the committed lines")
    return hit

if __name__=="__main__": main()
