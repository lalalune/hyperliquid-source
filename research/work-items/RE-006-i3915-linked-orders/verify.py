"""RE-006 (#3915). Linked perpetual orders (parent, peer, children) through node
#115's placement 0x58fc770, modify 0x555d440, cancel 0x58e0280 and activation
0x58f1c20, run whole in tools/x86_115.py, and again through the +0xb70 copies.
Writes vectors.tsv and checks the controls. Nothing is executed natively.

  python3 -B research/work-items/RE-006-i3915-linked-orders/verify.py          # check
  python3 -B research/work-items/RE-006-i3915-linked-orders/verify.py --save   # rewrite
"""
import argparse,hashlib,importlib.util,json,multiprocessing,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE))
import replay_linked as rl
sys.path.insert(0,str(HERE))
import scenarios
spec=importlib.util.spec_from_file_location("order_twins",HERE.parent/"RE-006-i3915-order-twins/verify.py")
ot=importlib.util.module_from_spec(spec); spec.loader.exec_module(ot)
r,x,require=rl.r,rl.x,rl.require

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=HERE/"vectors.tsv"
COPY=ROOT/"src/exchange/tests/data/linked_orders_115.tsv"
CASH=100_000_000
ENGINE,ACTIVATE,CAP=0x5901dd0,0x58f1c20,0x5495210
# Changes that must alter the lines: (address, old, new, scenario, what).
CHANGES=[
    (0x54952bf,"7547","9090","cap_9000","capacity: count the activated order against the cap as any other"),
    (0x58f391e,"e83d30ffff","0f1f440000","peer_flat","refused activation: leave the peer linked to the order that is gone"),
    (0x58f6498,"41b90b000000","41b902000000","peer_stop","fill: cancel the peer with code 2, not 11"),
    (0x58f649e,"e8dd9dfeff","0f1f440000","peer_stop","fill: do not cancel the peer"),
    (0x58f3c41,"7435","9090","peer_client","activation: drop the client-ID entry also when the order rests"),
    (0x58f3c7c,"743c","9090","parent_own_maker_rests","activation: take the order off the count again after its parent took it"),
]


class LinkedTwins(ot.ScanTwins,rl.LinkedWorld):
    """The +0xb70 copy and entries of RE-006-i3915-order-twins. The two link
    functions take the book, whose layout does not differ."""


def run(image,case,patches=None,kind=rl.LinkedWorld):
    name,users,ops=case
    w=kind(image,patches); w.build([r.USERS[c] for c in users],cash=CASH)
    lines=[f"scenario {name} {users} {CASH} 0"]
    for op in ops:
        lines.append("> "+op)
        try: lines.extend(w.transact(op))
        except Exception as e: raise RuntimeError(f"{name}: {op}: {e!r}") from e
    return w,lines


def both(case):
    w,lines=run(IMAGE,case); t,other=run(IMAGE,case,kind=LinkedTwins)
    return lines,w.steps,w.real.hit,other==lines,t.steps,t.real.hit


def main():
    global IMAGE
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); a=ap.parse_args()
    image=IMAGE=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    raw=lambda at,n:bytes(image.blob[image.offset(at):image.offset(at)+n])
    t=time.time(); every=list(scenarios.all_scenarios()); cases={c[0]:c for c in every}; require(len(cases)==len(every),"names")
    ops=sum(len(c[2]) for c in every)
    with multiprocessing.get_context("fork").Pool(8) as pool: rows=pool.map(both,every,1)
    base=dict(zip(cases,(v[0] for v in rows))); out=[l for v in rows for l in v[0]]
    hit=set().union(*(v[2] for v in rows)); twin=set().union(*(v[5] for v in rows))
    require({ENGINE,CAP}<=hit,"engine and capacity check interpreted")
    require(all(v[3] for v in rows),"the copies print the same lines: "+str([n for n,v in zip(cases,rows) if not v[3]]))
    require(ot.PAIRS[ENGINE] in twin and not set(ot.PAIRS)&twin,"only the copies run")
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
    code=lambda c:sum(l.startswith("status ") and l.split(" {")[0].split(" |")[0].split()[-1]==str(c) for l in out)
    records=dict(sha256=TARGET,scenarios=len(cases),operations=ops,placements=count("> place"),modifies=count("> modify"),cancels=count("> cancel"),
                 activations=count("> activate"),activations_refused=count("reply activate error"),fills=count("fill "),link_lines=count("link "),
                 records_with_children=sum(l.startswith("status ") and "{" in l for l in out),
                 closed_by_code={str(c):code(c) for c in (1,2,3,5,9,10,11)},
                 instructions=sum(v[1] for v in rows),functions=len(hit),twin_instructions=sum(v[4] for v in rows),twin_sequences_equal=len(rows),
                 changes=changes,vectors=hashlib.sha256(text.encode()).hexdigest())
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
