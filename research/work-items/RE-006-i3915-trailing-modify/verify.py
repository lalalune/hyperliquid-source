"""RE-006 (#3915). `modify` (0x555d440) naming a stored trailing order, run whole
in tools/x86_115.py on the world of RE-006-i3915-trailing-activation. Writes
vectors.tsv and checks the controls. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-trailing-modify/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-trailing-modify/verify.py --save   # rewrite
"""
import argparse,collections,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"research/work-items/RE-006-i3915-trailing-activation"))
import replay_trailing as rt
sys.path.insert(0,str(HERE))
import scenarios
r,x,require=rt.r,rt.x,rt.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"
COPY=ROOT/"src/exchange/tests/data/modify_trailing_115.tsv"
CASH=100_000_000
MODIFY=0x555d440; LOOKUP=0x58f9900
PROBES=("fraction_sell","waiting_buy","flags","reduce_only","mixed","rested_always")
# The test under study, as bytes: cmp dword [rax],2 / je 0x58f9bc7 / mov rbx,[rsp+0x10] /
# jmp 0x58f9f0e, and the refusal it reaches: mov word [rbx+0x10],0x3c / mov qword [rbx+8],3.
CODE=[(0x58f9bac,"833802 7416 488b5c2410 e953030000"),(0x58f9f0e,"66c743103c00 48c7430803000000")]


def run(image,case,patches=None):
    name,users,ops=case
    w=rt.TrailingWorld(image,patches); w.build([r.USERS[c] for c in users],cash=CASH)
    lines=[f"scenario {name} {users} {CASH} 0"]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def inverted(image,at):
    op=image.blob[image.offset(at)]
    if 0x70<=op<=0x7f: return {at:op^1}
    second=image.blob[image.offset(at)+1]
    require(op==0x0f and 0x80<=second<=0x8f,f"not a conditional jump {at:#x}")
    return {at+1:second^1}


def is_jcc(image,a):
    b=image.blob[image.offset(a)]
    return 0x70<=b<=0x7f or (b==0x0f and 0x80<=image.blob[image.offset(a)+1]<=0x8f)


def groups(lines):
    """[operation, reply, state lines] per operation, in order."""
    out=[]
    for l in lines:
        if l.startswith("> "): out.append([l[2:],None,[]])
        elif l.startswith("reply "): out[-1][1]=l
        elif not l.startswith(("scenario ","fill ","order ","status ","change ","event ")): out[-1][2].append(l)
    return out


def trailing_refusals(lines):
    """Every modify whose named ID is a stored trailing order of the same user.
    Requires status 0x3c and unchanged state, or a conversion status raised
    before the lookup. Returns the reply counts by `always`."""
    seen=collections.Counter(); state=[]
    for op,reply,after in groups(lines):
        f=op.split()
        if f[0]=="modify" and any(l.split()[:3]==["trailing",f[1],f[2]] for l in state):
            require(after==state,f"state changed by {op}")
            seen[f"{reply.split()[2]} always={f[8 if len(f)<=8 else 9]}"]+=1
        if after: state=after
    return seen


def mutations(image):
    cases={c[0]:c for c in scenarios.all_scenarios()}
    base={}; executed=set()
    for name in PROBES:
        w,base[name]=run(image,cases[name]); executed|=set(w.cache)
    start,end=image.exact_fde(LOOKUP); rows={}
    for at in sorted(a for a in executed if start<=a<end and is_jcc(image,a)):
        out={}
        for name in PROBES:
            try: _,lines=run(image,cases[name],inverted(image,at))
            except Exception: out[name]="stops"; continue
            if lines!=base[name]: out[name]="differs"
        rows[hex(at)]=out
    # The trailing test itself: with 0x58f9baf inverted the modification must go through.
    _,lines=run(image,cases["fraction_sell"],inverted(image,0x58f9baf))
    first=next(g for g in groups(lines) if g[0].startswith("modify"))
    require(first[1]!="reply modify 0x3c" and rows["0x58f9baf"].get("fraction_sell"),"trailing test inverted")
    return dict(jumps=len(rows),rows=rows,trailing_test_inverted=first[1],
                differs=sum("differs" in v.values() for v in rows.values()),
                stops_only=sum(bool(v) and "differs" not in v.values() for v in rows.values()),
                unchanged=sorted(a for a,v in rows.items() if not v))


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    for at,code in CODE:
        want=bytes.fromhex(code); o=image.offset(at)
        require(image.blob[o:o+len(want)]==want,f"bytes at {at:#x}")
    t=time.time(); out=[]; steps=0; hit=set(); ops=0; refused=collections.Counter()
    for case in scenarios.all_scenarios():
        w,lines=run(image,case)
        out+=lines; steps+=w.steps; hit|=w.real.hit|{MODIFY,rt.REST}; ops+=len(case[2]); refused.update(trailing_refusals(lines))
    require({LOOKUP,0x5a21510,0x5919fc0,0x58fc770}<=hit,"lookup and placements interpreted")
    require(refused["0x3c always=0"] and refused["0x3c always=1"],"both forms of always")
    text="\n".join(out)+"\n"
    replies=collections.Counter(" ".join(l.split()[1:3]) for l in out if l.startswith("reply modify"))
    records=dict(sha256=TARGET,entry=hex(MODIFY),lookup=hex(LOOKUP),operations=ops,instructions=steps,functions=len(hit),
                 modify_replies=dict(sorted(replies.items())),trailing_named=dict(sorted(refused.items())),
                 vectors=hashlib.sha256(text.encode()).hexdigest(),mutations=mutations(image))
    print({k:v for k,v in records.items() if k!="mutations"},{k:v for k,v in records["mutations"].items() if k!="rows"},round(time.time()-t,1),"s")
    body=json.dumps(records,indent=1,sort_keys=True)+"\n"
    if a.save:
        for f in (VECTORS,COPY): f.write_text(text)
        (HERE/"records.json").write_text(body)
    else:
        for f in (VECTORS,COPY): require(f.read_text()==text,f"vector drift {f}")
        require((HERE/"records.json").read_text()==body,"record drift")
    print("ok",records["vectors"])


if __name__=="__main__":
    main()
