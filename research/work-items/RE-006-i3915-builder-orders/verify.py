"""RE-006 (#3915). Orders with a builder fee through node #115's placement
0x58fc770, modify 0x555d440, cancel 0x58e0280 and activation 0x58f1c20, run
whole in tools/x86_115.py. Writes vectors.tsv and checks the controls. Nothing
is executed natively.

  python3 -B research/work-items/RE-006-i3915-builder-orders/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-builder-orders/verify.py --save   # rewrite
"""
import argparse,collections,hashlib,json,struct,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE))
import replay_builder as rb
sys.path.insert(0,str(HERE))
import scenarios
r,x,require=rb.r,rb.x,rb.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"
COPY=ROOT/"src/exchange/tests/data/builder_orders_115.tsv"
CASH=100_000_000
PLACE,MODIFY,CANCEL,ACTIVATE=0x58fc770,0x555d440,0x58e0280,0x58f1c20
FEES,QUOTE,CLONE=0x44859a0,0x3c15ba0,0x5b45a00
# Calls this packet names: (parent, call, callee).
EDGES=[(MODIFY,0x555ddc5,CLONE),(MODIFY,0x555df7a,0x5593810),(MODIFY,0x555d66f,0x58f9900)]
# Changes that must alter the lines: (address, old, new, scenario, what).
CHANGES=[
    (0x555dcc2,"7421","eb21","modify","skip the removal of the old order"),
    (0x555dd44,"7564","9090","modify","never copy the old order's builder"),
    (0x555dd44,"7564","9090","modify_shares","never copy it, with a share list"),
    (0x555dd44,"7564","9090","trigger_market","never copy a stored order's builder"),
    (0x58f21c2,"753b","9090","trigger_market","activation: take a trigger's builder (Core +0x58) as absent"),
    (0x58f21c2,"753b","9090","capacity_trigger_100","activation: the same, in the margin test"),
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


def blob(image,at,n):
    o=image.offset(at); return image.blob[o:o+n]


def paid_rule(lines):
    """Every fee record with a builder pays trunc(fee / 100000.0 * notional) in
    binary64, to the carried recipient with the carried shares. Returns the
    number of records checked and how many differ from the exact integer floor."""
    fills=[]; seen=short=0
    for l in lines:
        if l.startswith("> "): fills=[]
        elif l.startswith("fill "): fills.append(int(l.split()[11]))
        elif l.startswith("paid "):
            f=l.split(); j,who,fee,shares,got=int(f[1]),f[3],int(f[4]),f[5],f[7:]
            if got==["-"]: continue
            require((got[0],got[2])==(who,shares),"paid to the carried builder")
            exact=fills[j]*fee//100000; seen+=1
            require(int(got[1])==int(fee/100000.0*fills[j]),l)
            short+=int(got[1])!=exact
    return seen,short


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    for parent,at,callee in EDGES:
        raw=blob(image,at,5)
        require(image.fde(at)[0]==parent and raw[0]==0xe8 and at+5+struct.unpack("<i",raw[1:])[0]==callee,f"call {at:#x}")
    t=time.time(); out=[]; steps=0; ops=0; hit=set(); base={}; cases={c[0]:c for c in scenarios.all_scenarios()}
    for case in cases.values():
        w,lines=run(image,case); base[case[0]]=lines
        out+=lines; steps+=w.steps; hit|=w.real.hit; ops+=len(case[2])
    require({FEES,QUOTE,CLONE,0x58f9900,0x5901dd0,0x5911dd0}<=hit,"engine, fees and clone interpreted")
    changes=[]
    for at,old,new,name,what in CHANGES:
        old,new=bytes.fromhex(old),bytes.fromhex(new)
        require(blob(image,at,len(old))==old,f"bytes at {at:#x}")
        try: _,lines=run(image,cases[name],{at+i:v for i,v in enumerate(new)}); got="differs" if lines!=base[name] else None
        except RuntimeError as e: got="stops"
        require(got,f"undetected {at:#x} {name}")
        changes.append(dict(at=hex(at),old=old.hex(),new=new.hex(),scenario=name,what=what,result=got))
    text="\n".join(out)+"\n"; seen,short=paid_rule(out)
    count=lambda p:sum(l.startswith(p) for l in out)
    records=dict(sha256=TARGET,entries=[hex(v) for v in (PLACE,MODIFY,CANCEL,ACTIVATE)],scenarios=len(cases),operations=ops,
                 placements=count("> place"),modifies=count("> modify"),activations=count("> activate"),fills=count("fill "),
                 sides_with_builder=count("paid "),fee_records_paid=seen,below_integer_floor=short,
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
