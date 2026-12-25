"""RE-006 (#3915). The $10 minimum of an activated order: node #115's activation
0x58f1c20 with its engine 0x5901dd0, run whole in tools/x86_115.py. Writes
vectors.tsv and checks the controls. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-activation-minimum/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-activation-minimum/verify.py --save   # rewrite
"""
import argparse,hashlib,json,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"RE-006-i3915-builder-orders"))
import replay_builder as rb
sys.path.insert(0,str(HERE))
import scenarios
r,x,require=rb.r,rb.x,rb.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"
COPY=ROOT/"src/exchange/tests/data/activation_minimum_115.tsv"
CASH=100_000_000
ENGINE,FULL_CLOSE,FULL_CLOSE_SLOT=0x5901dd0,0x44881b0,0x64e5a98
REFUSED="reply activate error 1 4024000000000000"
# Changes that must alter the lines: (address, old, new, scenario, what).
CHANGES=[
    (0x5902979,"483d7f969800","483d80969800","sell_market_50000_200","refuse a value of exactly 10,000,000"),
    (0x590297f,"776e","eb6e","rest_199","skip the minimum"),
    (0x5902912,"7733","eb33","sell_market_50000_200","value a crossing sell at its own price"),
    (0x5902945,"7305","9090","buy_market_49000_204","value a crossing buy at its own price"),
    (0x5902858,"746f","eb6f","close_ro_market","never exempt a full close"),
]


def run(image,case,patches=None):
    name,users,ops=case
    w=rb.BuilderWorld(image,patches); w.build([r.USERS[c] for c in users],cash=CASH)
    lines=[f"scenario {name} {users} {CASH} 0"]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    raw=lambda at,n:image.blob[image.offset(at):image.offset(at)+n]
    require(all(image.fde(c[0])[0]==ENGINE for c in CHANGES),"controls lie in the engine")
    t=time.time(); out=[]; steps=0; ops=0; hit=set(); base={}; cases={c[0]:c for c in scenarios.all_scenarios()}
    for case in cases.values():
        w,lines=run(image,case); base[case[0]]=lines
        out+=lines; steps+=w.steps; hit|=w.real.hit; ops+=len(case[2])
    require({ENGINE,FULL_CLOSE}<=hit,"engine and full-close test interpreted")
    changes=[]
    for at,old,new,name,what in CHANGES:
        old,new=bytes.fromhex(old),bytes.fromhex(new)
        require(raw(at,len(old))==old,f"bytes at {at:#x}: {raw(at,len(old)).hex()}")
        try: _,lines=run(image,cases[name],{at+i:v for i,v in enumerate(new)}); got="differs" if lines!=base[name] else None
        except RuntimeError: got="stops"
        require(got,f"undetected {at:#x} {name}")
        changes.append(dict(at=hex(at),old=old.hex(),new=new.hex(),scenario=name,what=what,result=got))
    text="\n".join(out)+"\n"; replies=[l for l in out if l.startswith("reply activate")]
    records=dict(sha256=TARGET,entry="0x58f1c20",engine=hex(ENGINE),scenarios=len(cases),operations=ops,activations=len(replies),
                 below_minimum=replies.count(REFUSED),activated=sum(l.startswith("reply activate ok") for l in replies),
                 instructions=steps,functions=len(hit),changes=changes,vectors=hashlib.sha256(text.encode()).hexdigest())
    print({k:v for k,v in records.items() if k!="changes"},[(c["at"],c["scenario"],c["result"]) for c in changes],round(time.time()-t,1),"s")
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
