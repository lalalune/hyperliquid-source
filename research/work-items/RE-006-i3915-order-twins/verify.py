"""RE-006 (#3915). Runs the builder-fee, activation-minimum, trailing-modify and
stored-order scan sequences through node #115's order calls on the +0xb70 exchange copy: modify
0x555f0d0, placement 0x5900070, cancel 0x58e0fa0, activation 0x58ef750,
trailing placement 0x5568a80 and scan 0x591b240. Every line must equal the committed vectors, which
the originals wrote. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-order-twins/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-order-twins/verify.py --save   # rewrite records
"""
import argparse,hashlib,importlib.util,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
WI=HERE.parent


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path); m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m


sys.path.insert(0,str(WI/"RE-006-i3915-builder-orders"))
import replay_builder as rb
sys.path.insert(0,str(WI/"RE-006-i3915-modify-whole-call"))
tw=load("twin_verify",WI/"RE-006-i3915-modify-twin-sink/verify.py")
sys.path.insert(0,str(WI/"RE-006-i3915-trailing-scan"))
import replay_scan as rs
r,x,require=rb.r,rb.x,rb.require

TARGET=tw.TARGET
SETS=("RE-006-i3915-builder-orders","RE-006-i3915-activation-minimum","RE-006-i3915-trailing-modify","RE-006-i3915-trailing-scan")
# original -> copy. The lookup 0x58f9900 is shared by both sides.
PAIRS={0x555d440:0x555f0d0,0x58fc770:0x5900070,0x58e0280:0x58e0fa0,0x58f1c20:0x58ef750,0x5569000:0x5568a80,
       0x591c1e0:0x591b240,0x5901dd0:0x5909b30,0x5919fc0:0x5919780}


class Twins(tw.Twin,rb.BuilderWorld):
    """The +0xb70 copy and entries of tw.Twin with the operations of BuilderWorld."""
    def build(self,users,**k):
        tw.Twin.build(self,users,**k)
        self.words(self.S+self.field(0xa60),rb.rt.CAP); self.fee=None; self.sides={}
    def activate(self,user,oid):
        OUT=self.new(0x58,b"\xa5"*0x58); K=self.zero(32); self.words(K,oid); self.memory.put_bytes(K+8,user)
        EV=self.new(24); self.words(EV,0,8,0)
        self.call(PAIRS[0x58f1c20],(OUT,self.B,K,0,0,self.S,EV)); self.out=OUT
        return OUT,EV
    def trail(self,user,mode,amount,lots,act,sell,ro):
        R=self.new(0x70,b"\xa5"*0x70); U=self.new(20,user); Q=self.zero(0x30)
        self.words(Q,mode,amount,self.q(self.B+0x110),lots,act); self.memory.put_bytes(Q+0x28,bytes([sell,ro]))
        self.call(PAIRS[0x5569000],(R,self.S,U,Q))
        return R


class ScanTwins(Twins,rs.ScanWorld):
    """Twins with the operations `mark`, `scan` and `sweep` of ScanWorld."""
    def scan(self):
        keep=rs.SCAN; rs.SCAN=PAIRS[keep]
        try: return super().scan()
        finally: rs.SCAN=keep


class Unshifted(Twins):
    SHIFT=0


def run(image,header,ops,kind=Twins,patches=None):
    _,name,users,cash,*_=header.split()
    w=kind(image,patches); w.build([r.USERS[c] for c in users],cash=int(cash))
    lines=[header]
    for op in ops:
        lines.append(op)
        try: lines.extend(w.transact(op[2:]))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def operations(block):
    """The operations of a block. `sweep` prints one `> activate` line for
    each order that its scan selected; those are results, not operations."""
    out=[]; nested=0
    for i,l in enumerate(block):
        if not l.startswith("> "): continue
        if nested: require(l.startswith("> activate "),"activation of a sweep"); nested-=1; continue
        out.append(l)
        if l=="> sweep" and block[i+1]!="reply scan none": nested=len(block[i+1].split())-5
    return out


def outcome(image,block,kind=Twins,patches=None):
    try: _,lines=run(image,block[0],operations(block),kind,patches)
    except RuntimeError: return "stops"
    return "same" if lines==block else "differs"


def copied(image,at):
    """The instruction of the copy at the same index as `at` in its original."""
    p=image.fde(at)[0]; q=PAIRS[p]; md=tw.pp.Cs(tw.pp.CS_ARCH_X86,tw.pp.CS_MODE_64)
    def rows(f):
        s,e=image.exact_fde(f); o=image.offset(s)
        return [(i.address,bytes(i.bytes)) for i in md.disasm(bytes(image.blob[o:o+e-s]),s)]
    A,B=rows(p),rows(q); require(len(A)==len(B),"same instruction count")
    i=[a for a,_ in A].index(at); return B[i]


# Conditional jumps named by the three packets, by their address in the original.
JUMPS={"RE-006-i3915-builder-orders":[(0x555dd44,"modify"),(0x58f21c2,"trigger_market")],
       "RE-006-i3915-activation-minimum":[(0x590297f,"rest_199"),(0x5902858,"close_ro_market")],
       "RE-006-i3915-trailing-scan":[(0x591c82f,"sell_follows"),(0x591cb7d,"sell_follows"),(0x591c7dd,"triggers")]}
# begin_block 0x54a9c70 -> 0x54cfa90 -> the scan copy: call instructions, read not run.
CALLS=[(0x54b1f18,0x54a9c70,0x54cfa90),(0x54d1055,0x54cfa90,0x591b240)]
KIND={"RE-006-i3915-trailing-scan":ScanTwins}


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    for at,inside,to in CALLS:
        b=image.blob[image.offset(at):image.offset(at)+5]
        require(b[0]==0xe8 and at+5+int.from_bytes(b[1:],"little",signed=True)==to and image.fde(at)[0]==inside,f"call at {at:#x}")
    t=time.time(); seen=set(); steps=0; log=[]; sets={}; blocks={}; sink=set()
    for s in SETS:
        text=(WI/s/"vectors.tsv").read_text(); rows=tw.blocks(text); same=ops=0
        for b in rows:
            todo=operations(b); name=b[0].split()[1]; blocks[s,name]=b
            w,lines=run(image,b[0],todo,KIND.get(s,Twins)); seen|=w.seen; steps+=w.steps; ops+=len(todo); sink|=w.sink_reads
            if lines==b: same+=1
            else:
                bad=next((i for i,(p,q) in enumerate(zip(lines,b)) if p!=q),min(len(lines),len(b)))
                log.append(f"DIFF {s} {name} line {bad}: copy {lines[bad:bad+1]} original {b[bad:bad+1]}")
        sets[s]=dict(sequences=len(rows),same=same,operations=ops,vectors=hashlib.sha256(text.encode()).hexdigest())
        print(s,sets[s],round(time.time()-t),"s",flush=True)
    for l in log: print(l[:600])
    require(not log,"the copies print the committed lines")
    require(set(PAIRS.values())<=seen|{0x555f0d0},"copies executed: "+str([hex(v) for v in PAIRS.values() if v not in seen]))
    require(not set(PAIRS)&seen,"no original executed")
    require({o for _,o in sink}<=set(tw.SINK),"sink reads within the five None words")
    controls=[]
    for s,rows in JUMPS.items():
        for at,name in rows:
            j,raw=copied(image,at); own=image.blob[image.offset(at):image.offset(at)+len(raw)]
            k=int(raw[0]==0x0f)  # near form: the condition is in the second byte
            require(raw[:k+1]==own[:k+1] and raw[k]>>4==(8 if k else 7),f"conditional jump {at:#x}")
            flip=lambda v:{v+k:raw[k]^1}
            got=dict(at=hex(at),copy=hex(j),sequence=name,copy_inverted=outcome(image,blocks[s,name],KIND.get(s,Twins),flip(j)),
                     original_inverted=outcome(image,blocks[s,name],KIND.get(s,Twins),flip(at)))
            require(got["copy_inverted"]!="same" and got["original_inverted"]=="same","control "+str(got)); controls.append(got)
    got=outcome(image,blocks[SETS[0],"modify"],Unshifted); require(got!="same","unshifted fields"); controls.append(dict(fields="original offsets",result=got))
    records=dict(target=TARGET,pairs={hex(k):hex(v) for k,v in PAIRS.items()},sets=sets,instructions=steps,functions=len(seen),controls=controls)
    print(controls,steps,len(seen),round(time.time()-t),"s")
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save: (HERE/"records.json").write_text(body)
    else: require((HERE/"records.json").read_text()==body,"record drift")
    print("ok")


if __name__=="__main__": main()
