"""RE-006 (#3915). Runs the modify twin 0x555f0d0 of node #115 whole on the
+0xb70 exchange copy and compares every line with the committed vectors of
RE-006-i3915-modify-whole-call (src/exchange/tests/data/modify_call_115.tsv).

The copies read every exchange field from 0x7c0 up at +0xb70 and keep their
own value in the 0xb70 bytes this skips (copy exchange +0x7c0..+0x1330).
The journal copy 0x593b2f0 hands that value to the consumer 0x51f9c70
(the original 0x593a7a0 hands exchange +0xb9b to 0x5b65890, which never
reads it). The world fills the 0xb70 bytes with 0xa5 and stops on any read,
except five words set to 0x8000000000000000 (the None niche the consumer
tests). Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-modify-twin-sink/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-modify-twin-sink/verify.py --save   # rewrite records
"""
import argparse,hashlib,importlib.util,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
WI=HERE.parent
sys.path.insert(0,str(WI/"RE-006-i3915-modify-whole-call"))
import replay_modify as rm
import modify_scenarios as scenarios
r,x,require=rm.r,rm.x,rm.require


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m


mv=load("modify_verify",WI/"RE-006-i3915-modify-whole-call/verify.py")
pp=load("engine_pairs",WI/"RE-006-node115-engine-copy/pairs.py")

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TWIN,ORIGINAL=0x555f0d0,0x555d440
SHIFT=0xb70
GAP=(0x7c0,0x7c0+SHIFT)
NONE=0x8000000000000000
# Offset in the copy's own value (copy exchange +0x7c0) -> the instruction that
# tests it against the None niche ("xor eax,eax; cmp rax,[x]" + jo/jno, or
# "cmp [x], r15" with r15 = 1<<63) and the conditional jump that follows.
SINK={0x3b0:(0x51f9dc7,0x51f9dcb),0x478:(0x51f9dae,0x51f9dba),0x540:(0x51f9e98,0x51f9e9f),
      0x6d0:(0x51cee40,0x51cee47),0x9f0:(0x51f9d04,0x51f9d0b)}
PROBES=("replace","alo_cross","always")


class Twin(rm.ModifyWorld):
    SHIFT=SHIFT; ENTRY=0x5900070; CANCEL_ENTRY=0x58e0fa0; MODIFY=TWIN
    SENTINELS={o:NONE for o in SINK}
    def build(self,users,**k):
        r.World.build(self,users,**k)
        self.tail_exceptions=[]
        dex=self.zero(0x200); self.words(dex,1,self.B,1)
        self.words(self.S+self.field(0x3ac0),1,dex,1)
        self.words(self.S+self.field(0x4220),x.to_bits(rm.BAND))
        lo,hi=self.S+GAP[0],self.S+GAP[1]
        self.memory.put_bytes(lo,b"\xa5"*(hi-lo))
        for off,v in self.SENTINELS.items(): self.words(lo+off,v)
        allowed={lo+o for o in self.SENTINELS}
        self.sink_reads=set(); self.last=None
        read,bytes_at=self.memory.read,self.memory.bytes_at
        def guard(a,n):
            if a<hi and a+n>lo:
                if a in allowed and n==8: self.sink_reads.add((self.last.va,a-lo)); return
                raise x.Halt("read of skipped exchange bytes +%#x at %#x"%(a-self.S,self.last.va))
        def r2(a,n): guard(a,n); return read(a,n)
        def b2(a,n): guard(a,n); return bytes_at(a,n)
        self.memory.read=r2; self.memory.bytes_at=b2
    def step(self,row):
        self.last=row; return super().step(row)
    def modify(self,user,key,row,always):
        R=self.zero(0x70); U=self.new(20,user); K=self.zero(24)
        if isinstance(key,bytes): self.memory.put_bytes(K,b"\1"+key)
        else: self.words(K+8,key)
        O=self.new(56,row)
        self.call(self.MODIFY,(R,self.S,U,K,O,always))
        return R


def run(image,case,kind=Twin,patches=None):
    name,users,ops=case
    w=kind(image,patches); w.build([r.USERS[c] for c in users],cash=mv.CASH)
    lines=[mv.header(name,users)]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def blocks(text):
    out=[];cur=None
    for line in text.splitlines():
        if line.startswith("scenario "): cur=[line]; out.append(cur)
        else: cur.append(line)
    return out


def outcome(image,case,want,kind=Twin,patches=None):
    try: _,lines=run(image,case,kind,patches)
    except Exception as e: return "stops "+str(e.__cause__ or e)[-60:]
    return "same" if lines==want else "differs"


def drop_rdi_unread(image):
    """0x5b65890 (consumer of the original journal 0x593a7a0): every read of
    rdi follows 'mov rdi, r14' at 0x5b65a79 in one straight run, so the
    pointer it receives (exchange +0xb9b) is never read."""
    from capstone import Cs,CS_ARCH_X86,CS_MODE_64
    from capstone.x86 import X86_REG_RDI,X86_REG_EDI,X86_REG_DI,X86_REG_DIL
    md=Cs(CS_ARCH_X86,CS_MODE_64); md.detail=True
    s,e=image.exact_fde(0x5b65890); o=image.offset(s)
    ins=list(md.disasm(bytes(image.blob[o:o+e-s]),s))
    R={X86_REG_RDI,X86_REG_EDI,X86_REG_DI,X86_REG_DIL}
    reads=[i.address for i in ins if R&set(i.regs_access()[0])]
    targets={int(i.op_str,16) for i in ins if i.mnemonic.startswith("j") and i.op_str.startswith("0x")}
    require(reads==[0x5b65a7c,0x5b65a88,0x5b65a8d],"rdi reads in 0x5b65890")
    require(not any(0x5b65a79<t<=0x5b65a8d for t in targets),"straight run 0x5b65a79..0x5b65a8d")
    return dict(fde=[hex(s),hex(e)],rdi_reads=[hex(a) for a in reads],defined_at="0x5b65a79")


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    vectors=mv.VECTORS.read_text()
    committed=blocks(vectors); cases=list(scenarios.all_scenarios())
    require(len(committed)==len(cases),"one committed block per sequence")
    # Function pairs reached from the modify twin (shifted copies, plus calls that differ).
    md=pp.Cs(pp.CS_ARCH_X86,pp.CS_MODE_64)
    table={};todo=[(ORIGINAL,TWIN)]+list(pp.ROOTS)
    while todo:
        p,q=todo.pop(0)
        if (p,q) in table: continue
        table[(p,q)]=pp.compare(image,md,p,q)
        todo+=[c for c in table[(p,q)]["calls"] if c not in table and c[0]!=c[1]]
    originals={p for p,q in table}
    t=time.time(); steps=0; hit=set(); seen=set(); ops=0; log=[]; sink=set(); tails=[]
    for case,want in zip(cases,committed):
        w,lines=run(image,case)
        steps+=w.steps; hit|=w.real.hit|{TWIN}; seen|=w.seen; ops+=len(case[2]); sink|=w.sink_reads
        tails+=[(case[0],tl) for tl in w.tail_exceptions]
        if lines==want: log.append(f"same {case[0]} {len(case[2])} ops {len(lines)} lines {w.steps} instructions")
        else:
            bad=next((i for i,(p,q) in enumerate(zip(lines,want)) if p!=q),min(len(lines),len(want)))
            log.append(f"DIFF {case[0]} line {bad}: twin {lines[bad:bad+1]} committed {want[bad:bad+1]}")
    same=sum(l.startswith("same") for l in log)
    leaked=sorted(hex(f) for f in originals if f in hit)
    for f in (TWIN,0x5900070,0x5909b30,0x593b2f0,0x51f9c70,0x51cee20): require(f in seen,"copy %#x executed"%f)
    leaked=sorted(hex(f) for f in originals if f in seen)
    require({o for _,o in sink}==set(SINK) and sink=={(pc,o) for o,(pc,_) in SINK.items()},"sink reads")
    # Controls on the probe sequences.
    named={c[0]:(c,b) for c,b in zip(cases,committed)}
    controls=[]
    def control(what,kind=Twin,patches=None,expect=lambda o:o!="same"):
        res={p:outcome(image,*named[p],kind=kind,patches=patches) for p in PROBES}
        controls.append(dict(control=what,**res))
        require(expect(res),"control "+what)
    for off,(pc,jcc) in sorted(SINK.items()):
        class Missing(Twin): SENTINELS={o:NONE for o in SINK if o!=off}
        control(f"sentinel +{off:#x} absent",Missing,
                expect=lambda res,pc=pc,off=off: any(f"+{GAP[0]+off:#x} at {pc:#x}" in v for v in res.values()))
        class Some(Twin): SENTINELS={**{o:NONE for o in SINK},off:0}
        control(f"sentinel +{off:#x} = 0",Some,expect=lambda res: any(v!="same" for v in res.values()))
        control(f"jump {jcc:#x} inverted",patches=mv.inverted(image,jcc),expect=lambda res: any(v!="same" for v in res.values()))
    for at,name,why in mv.NAMED:
        j=TWIN+(at-ORIGINAL)
        require(image.blob[image.offset(j):image.offset(j)+6]==image.blob[image.offset(at):image.offset(at)+6],"same jump in the twin")
        control(f"jump {j:#x} inverted (twin copy of {at:#x})",patches=mv.inverted(image,j),
                expect=lambda res: any(v!="same" for v in res.values()))
        control(f"jump {at:#x} inverted (original only)",patches=mv.inverted(image,at),
                expect=lambda res: all(v=="same" for v in res.values()))
    class Unshifted(Twin):
        SHIFT=0
    control("fields at the original offsets",Unshifted,expect=lambda res: all(v!="same" for v in res.values()))
    static=drop_rdi_unread(image)
    require(image.relative().get(0x64ebc08)==0x51cee20,"slot 0x64ebc08 -> 0x51cee20")
    log+=[f"control {c['control']}: "+"; ".join(f"{p} {c[p]}" for p in PROBES) for c in controls]
    log+=[f"sink read {o:#x} at {pc:#x}" for pc,o in sorted(sink,key=lambda t:t[1])]
    log+=[f"sequences {len(cases)} same {same} operations {ops} modify calls {vectors.count(chr(10)+'> modify')}",
          f"functions executed {len(hit)} instructions {steps} originals executed {leaked}",
          f"vectors sha256 {hashlib.sha256(vectors.encode()).hexdigest()}",
          f"seconds {time.time()-t:.0f}"]
    text="\n".join(log)+"\n"
    print(text,end="")
    require(same==len(cases) and not leaked,"twin matches the committed lines")
    records=dict(target=TARGET,entry=hex(TWIN),original=hex(ORIGINAL),shift=hex(SHIFT),
                 vectors=str(mv.VECTORS.relative_to(r.ROOT)),vectors_sha256=hashlib.sha256(vectors.encode()).hexdigest(),
                 sequences=len(cases),operations=ops,instructions=steps,
                 sink={f"{o:#x}":dict(copy_exchange_offset=hex(GAP[0]+o),value=hex(NONE),read_at=hex(pc),jump=hex(j))
                       for o,(pc,j) in sorted(SINK.items())},
                 fill_event_tail_exceptions=tails,
                 functions=sorted(hex(f) for f in hit),
                 pairs={f"{p:#x}":dict(copy=f"{q:#x}",kind=v["kind"],shifted=[hex(o) for o in v["shifted"]],
                                       other=[list(d) for d in v["other"]],executed=q in seen)
                        for (p,q),v in sorted(table.items())},
                 controls=controls,original_consumer=static)
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        (HERE/"records.json").write_text(body); (HERE/"replay.log").write_text(text)
    else:
        require((HERE/"records.json").read_text()==body,"record drift")
        require((HERE/"replay.log").read_text().split("seconds")[0]==text.split("seconds")[0],"log drift")
    print("ok")


if __name__=="__main__": main()
