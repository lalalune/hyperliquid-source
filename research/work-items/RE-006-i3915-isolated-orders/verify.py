"""RE-006 (#3915). Orders on an isolated position through node #115's placement
0x58fc770, modify 0x555d440, cancel 0x58e0280 and activation 0x58f1c20, run whole
in tools/x86_115.py, and again through the +0xb70 copies. Writes vectors.tsv and
checks the controls. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-isolated-orders/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-isolated-orders/verify.py --save   # rewrite
"""
import argparse,hashlib,importlib.util,json,multiprocessing,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE))
import replay_isolated as ri
sys.path.insert(0,str(HERE))
import scenarios
spec=importlib.util.spec_from_file_location("order_twins",HERE.parent/"RE-006-i3915-order-twins/verify.py")
ot=importlib.util.module_from_spec(spec); spec.loader.exec_module(ot)
r,x,require=ri.r,ri.x,ri.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"
COPY=ROOT/"src/exchange/tests/data/isolated_orders_115.tsv"
CASH=100_000_000
LIMITS,FILL,CHARGE=0x447fe90,0x44859a0,0x4202346
# Rejection reason -> status of the order: 27 bytes each. The activations read
# the first table, the placements the second.
ACTIVATION_STATUS,PLACEMENT_STATUS=0x93867f,0x93869a
READS={0x58f365d:ACTIVATION_STATUS,0x58f118d:ACTIVATION_STATUS,0x58fd25b:PLACEMENT_STATUS,0x5900b5b:PLACEMENT_STATUS}
# Changes that must alter the lines: (address, old, new, scenario, what).
CHANGES=[
    (0x58f365d,"488d0d1b5004fb","488d0d365004fb","trigger_short_i","activation: use the placement's status table"),
    (0x44802e2,"0f95c0","31c090","hold_limit_2000_10","limits: cross margin without the cap at +0x509"),
    (0x44804cb,"7547","9090","flip_limit_10_50000","limits: release the initial margin, not the balance of the position"),
    (0x448061d,"4c0f44e8","4989c590","loss_25_48300_300","limits: loss test on the total, as for a cross position"),
    (0x4480629,"7853","9090","alone_48200_200_0","limits: never take the losing branch"),
    (0x420234a,"4c0f45e9","0f1f4000","taker","fill: take the fee from the cross balance"),
]


class IsolatedTwins(ot.Twins,ri.IsolatedWorld):
    """The +0xb70 copy and entries of RE-006-i3915-order-twins."""
    def build(self,users,**k):
        ot.Twins.build(self,users,**k); self.second_market()


def run(image,case,patches=None,kind=ri.IsolatedWorld):
    name,users,ops=case
    w=kind(image,patches); w.build([r.USERS[c] for c in users],cash=CASH)
    lines=[f"scenario {name} {users} {CASH} 0 markets={ri.CROSS_CAP}"]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def both(case):
    w,lines=run(IMAGE,case); t,other=run(IMAGE,case,kind=IsolatedTwins)
    return lines,w.steps,w.real.hit,other==lines,t.steps,t.real.hit


def main():
    global IMAGE
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=IMAGE=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    raw=lambda at,n:bytes(image.blob[image.offset(at):image.offset(at)+n])
    for at,table in READS.items():
        code=raw(at,7); require(code[:3]==b"\x48\x8d\x0d" and at+7+int.from_bytes(code[3:],"little",signed=True)==table,f"table at {at:#x}")
    mine,placed=raw(ACTIVATION_STATUS,27),raw(PLACEMENT_STATUS,27)
    require({i:(p,q) for i,(p,q) in enumerate(zip(mine,placed)) if p!=q}=={3:(5,19),4:(6,20)},"the tables differ for reasons 3 and 4")
    t=time.time(); cases={c[0]:c for c in scenarios.all_scenarios()}; ops=sum(len(c[2]) for c in cases.values())
    with multiprocessing.get_context("fork").Pool(8) as pool: rows=pool.map(both,cases.values(),1)
    base=dict(zip(cases,(v[0] for v in rows))); out=[l for v in rows for l in v[0]]
    hit=set().union(*(v[2] for v in rows)); twin=set().union(*(v[5] for v in rows))
    require({LIMITS,FILL,0x5901dd0}<=hit,"limits, fill and engine interpreted")
    require(all(v[3] for v in rows),"the copies print the same lines: "+str([n for n,v in zip(cases,rows) if not v[3]]))
    require(0x5909b30 in twin and not set(ot.PAIRS)&twin,"only the copies run")
    changes=[]
    for at,old,new,name,what in CHANGES:
        old,new=bytes.fromhex(old),bytes.fromhex(new)
        require(raw(at,len(old))==old and len(old)==len(new),f"bytes at {at:#x}")
        try: _,lines=run(image,cases[name],{at+i:v for i,v in enumerate(new)}); got="differs" if lines!=base[name] else None
        except RuntimeError: got="stops"
        print(hex(at),name,got,flush=True)
        changes.append(dict(at=hex(at),old=old.hex(),new=new.hex(),scenario=name,what=what,result=got))
    require(all(c["result"]=="differs" for c in changes),"undetected change")
    text="\n".join(out)+"\n"; count=lambda p:sum(l.startswith(p) for l in out)
    isolated=sum(l.startswith("user ") and len(l.split())==11 and l.split()[7]=="1" and l.split()[6]!="0" for l in out)
    records=dict(sha256=TARGET,scenarios=len(cases),operations=ops,placements=count("> place"),modifies=count("> modify"),
                 activations=count("> activate"),fills=count("fill "),state_lines_with_an_open_isolated_position=isolated,
                 refused_reason_3=count("reply error 3")+count("reply activate error 3"),refused_reason_4=count("reply error 4")+count("reply activate error 4"),
                 instructions=sum(v[1] for v in rows),functions=len(hit),twin_instructions=sum(v[4] for v in rows),twin_sequences_equal=len(rows),
                 activation_status=list(mine),placement_status=list(placed),changes=changes,vectors=hashlib.sha256(text.encode()).hexdigest())
    print({k:v for k,v in records.items() if k!="changes"},round(time.time()-t,1),"s")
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
