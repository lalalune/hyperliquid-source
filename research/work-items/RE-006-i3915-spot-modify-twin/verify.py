"""RE-006 (#3915). Runs the spot arm (Y) of the modify twin 0x555f0d0 of node
#115 whole on the +0xb70 exchange copy and compares every line with the
committed vectors of RE-006-i3915-spot-modify-whole-call
(src/exchange/tests/data/spot_modify_call_115.tsv).

The copy reads every exchange field from 0x7c0 up at +0xb70 (spot books
+0x3ad8 -> +0x4648, band +0x4220 -> +0x4d90, open-order counts, the
clearinghouse); the spot fields below 0x7c0 (+0x80 spot clearinghouse and
its +0x510 map, +0x90 pairs, +0xa8 tokens, +0x378 halts, +0x3f0 users) are
shared. The 0xb70 skipped bytes are filled with 0xa5 and any read of them
stops the run, except five words set to 0x8000000000000000, the None niche
of RE-006-i3915-modify-twin-sink. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-spot-modify-twin/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-spot-modify-twin/verify.py --save   # rewrite records
"""
import argparse,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
WI=HERE.parent
sys.path.insert(0,str(WI/"RE-006-i3915-spot-modify-whole-call"))
import replay_spot_modify as rm
import spot_modify_scenarios as scenarios
sp,r,x,require=rm.sp,rm.r,rm.x,rm.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=r.ROOT/"src/exchange/tests/data/spot_modify_call_115.tsv"
TWIN,ORIGINAL=0x555f0d0,0x555d440
SHIFT=0xb70
NONE=0x8000000000000000
SINKS=(0x3b0,0x478,0x540,0x6d0,0x9f0)
# Arm Y callees of the original and of the twin (RE-006-node115-modify-cancel-replace).
ORIGINAL_ONLY=(0x58e1f40,0x5af0be0,0x5591ce0,0x5af3990,0x58fe4d0,0x5905cf0,0x5af06d0,0x593cad0)
TWIN_ONLY=(0x58e1400,0x5af0760,0x558bb80,0x5af2180,0x58fabd0,0x590da50,0x5af0640)
# Jumps of the original's NAMED list, moved by the twin's displacement.
NAMED=((0x555d4a0,"replace"),(0x555e637,"always"),(0x555e867,"alo_cross"))


class TwinSpot(rm.SpotModifyWorld):
    SHIFT=SHIFT; ENTRY=0x58fabd0; MODIFY=TWIN
    SENTINELS={o:NONE for o in SINKS}
    def build(self,users,funds):
        super().build(users,funds)
        lo,hi=self.S+0x7c0,self.S+0x7c0+SHIFT
        self.memory.put_bytes(lo,b"\xa5"*(hi-lo))
        for o,v in self.SENTINELS.items(): self.words(lo+o,v)
        allowed={lo+o for o in self.SENTINELS}; self.sink_reads=set(); self.last=None
        read,bytes_at=self.memory.read,self.memory.bytes_at
        def guard(a,n):
            if a<hi and a+n>lo:
                if a in allowed and n==8: self.sink_reads.add((self.last.va,a-lo)); return
                raise x.Halt("read of skipped exchange bytes +%#x at %#x"%(a-self.S,self.last.va))
        self.memory.read=lambda a,n:(guard(a,n),read(a,n))[1]
        self.memory.bytes_at=lambda a,n:(guard(a,n),bytes_at(a,n))[1]
    def step(self,row):
        self.last=row; return super().step(row)


class Unshifted(rm.SpotModifyWorld):
    """Control: the twin on the world of the original (fields at the original offsets)."""
    MODIFY=TWIN


def run(image,case,kind=TwinSpot,patches=None):
    name,users,funds,ops=case
    w=kind(image,patches); w.build([r.USERS[c] for c in users],[funds.get(c,(sp.FUNDS,sp.FUNDS)) for c in users])
    lines=[sp.header(name,users,funds)]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def blocks(text):
    out=[]
    for line in text.splitlines():
        if line.startswith("scenario "): out.append([line])
        else: out[-1].append(line)
    return out


def outcome(image,case,want,kind=TwinSpot,patches=None):
    try: _,lines=run(image,case,kind,patches)
    except Exception as e: return "stops "+str(e.__cause__ or e)[-70:]
    return "same" if lines==want else "differs"


def inverted(image,at):
    op=image.blob[image.offset(at)]
    if 0x70<=op<=0x7f: return {at:op^1}
    second=image.blob[image.offset(at)+1]
    require(op==0x0f and 0x80<=second<=0x8f,f"not a conditional jump {at:#x}")
    return {at+1:second^1}


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    t=time.time()
    cases=list(scenarios.all_scenarios()); want=blocks(VECTORS.read_text(encoding="utf-8"))
    require(len(cases)==len(want),"scenario count")
    same=0; hit=set(); sinks=set(); steps=0; ops=0
    for case,b in zip(cases,want):
        w,lines=run(image,case); hit|=w.real.hit|{TWIN}; sinks|=w.sink_reads; steps+=w.steps; ops+=len(case[3])
        require(lines==b,"twin differs in "+case[0]); same+=1
    for f in ORIGINAL_ONLY: require(f not in hit,f"original callee executed {f:#x}")
    for f in TWIN_ONLY: require(f in hit,f"twin callee not executed {f:#x}")
    print(f"twin 0x555f0d0: {same} of {len(cases)} sequences, {ops} operations print the committed lines; {steps} instructions, {round(time.time()-t,1)} s")
    readers=sorted({(va,off) for va,off in sinks})
    rows=[dict(at=hex(va),fde=hex(image.fde(va)[0]),field=hex(off)) for va,off in readers]
    print("sink reads",rows)
    byname={c[0]:c for c in cases}; base={b[0].split()[1]:b for b in want}
    controls={}
    controls["unshifted_world"]=outcome(image,byname["replace"],base["replace"],Unshifted)
    require(controls["unshifted_world"]!="same","unshifted control")
    for off in sorted({o for _,o in readers}):
        class Set(TwinSpot): SENTINELS={**TwinSpot.SENTINELS,off:0}
        res={n:outcome(image,byname[n],base[n],Set) for n in ("always","alo_cross","partial")}
        controls[f"sink {off:#x} = 0"]=res
        require(any(v!="same" for v in res.values()),f"sink {off:#x} unobserved")
    named=[]
    d=TWIN-ORIGINAL
    for at,name in NAMED:
        twin_at=at+d
        require(image.blob[image.offset(at)]==image.blob[image.offset(twin_at)],f"jump moved {at:#x}")
        res=outcome(image,byname[name],base[name],TwinSpot,inverted(image,twin_at))
        require(res!="same",f"undetected {twin_at:#x}")
        named.append(dict(at=hex(twin_at),original=hex(at),scenario=name,outcome=res))
    controls["named_jumps"]=named
    for k,v in controls.items(): print(k,v)
    def body(f):
        s,e=image.exact_fde(f); return image.blob[image.offset(s):image.offset(s)+e-s]
    records=dict(sha256=TARGET,entry=hex(TWIN),shift=hex(SHIFT),sequences=same,operations=ops,instructions=steps,
                 vectors=hashlib.sha256(VECTORS.read_bytes()).hexdigest(),functions=len(hit),
                 function_digest=hashlib.sha256("".join(f"{v:x}\n" for v in sorted(hit)).encode()).hexdigest(),
                 twin=dict(at=hex(TWIN),size=len(body(TWIN)),sha256=hashlib.sha256(body(TWIN)).hexdigest()),
                 sink_reads=rows,controls=controls)
    text=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save: (HERE/"records.json").write_text(text, encoding="utf-8"); (HERE/"replay.log").write_text("\n".join(f"{v:#x}" for v in sorted(hit))+"\n", encoding="utf-8")
    else: require((HERE/"records.json").read_text(encoding="utf-8")==text,"record drift")
    print("ok")


if __name__=="__main__":
    main()
