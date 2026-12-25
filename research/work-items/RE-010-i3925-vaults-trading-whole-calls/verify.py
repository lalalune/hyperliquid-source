"""RE-010 #3925. Vaults of node #115 that trade.

Interprets orders, createVault, vaultTransfer, vaultDistribute and vaultModify on
persistent state and writes the target's lines to
src/hl-node/tests/data/vault_trading_115.tsv.

  python3 -B verify.py          # check the vectors and records
  python3 -B verify.py --sweep  # also invert every executed branch of six functions
  --save                        # rewrite the vectors and records
"""
import argparse,collections,hashlib,importlib.util,json,multiprocessing,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import trading as t
from trading import x,require
import trading_scenarios as scenarios
spec=importlib.util.spec_from_file_location("lifecycle_verify",HERE.parent/"RE-010-i3925-vaults-lifecycle-whole-calls/verify.py")
base=importlib.util.module_from_spec(spec); spec.loader.exec_module(base)
ROOT,REST=HERE.parents[2],base.REST
VECTORS=ROOT/"src/hl-node/tests/data/vault_trading_115.tsv"
# The withdrawal handler, its gate, its settlement, the distribution, the close
# order and the leverage of the withdrawable amount.
SWEPT=(0x2c3f5e0,0x44ab4a0,0x44af2f0,0x44a97b0,0x23e3b40,0x446bdd0)

def run(image,case,patches=None,seen=None,limit=None,World=t.World):
    name,accounts,price,cap,routes,ops=case
    w=World(image,patches); made=w.made
    if limit: w.step_limit=limit
    who,show=w.who,w.show
    rates=[(who(a),x.to_float(int(b,16))) for a,b in (v.split(":") for v in routes.split())]
    w.open({who(a):int(b) for a,b in (v.split(":") for v in accounts.split())},rates,REST,x.to_float(int(price,16)),0,cap)
    lines=["\t".join(["scenario",name,price,str(cap),routes,REST[:1].hex(),accounts])]
    before=w.state(show); lines+=before
    for op in ops:
        lines.append("> "+op); f=op.split("\t"); held=w.money(); w.calls=[]
        tag=w.apply(f)
        if tag is None: continue
        lines.append("reply\t"+tag); lines+=w.calls
        require(not w.logs,"overflow"); after=w.state(show)
        lines+=["-"+v for v in before if v not in after]+["+"+v for v in after if v not in before]
        require(w.money()==held and not any(w.sizes().values()),f"{name}: {op}: conservation"); before=after
        if seen is not None: seen[f[0]+" "+("ok" if tag in ("1a2","ok") or f[0]=="create" else tag)]+=1
    return w,lines
def probe(image,cases,lines,patches,World=t.World):
    """The first sequence that notices the patch and how, or None."""
    for case in cases:
        try: _,out=run(image,case,patches,limit=600_000,World=World)
        except Exception as e: return "conservation" if "conservation" in str(e) else "stops"
        if out!=lines[case[0]]: return "differs"

def sweep(image,cases,swept,World=t.World):
    cases=list(cases); lines={}; seen=set(); out={}
    for case in cases:
        w,lines[case[0]]=run(image,case,World=World); seen|=set(w.cache)
    for f in swept:
        start,end=image.exact_fde(f); rows={}
        for at in sorted(a for a in seen if start<=a<end):
            if base.inverted(image,at): rows[hex(at)]=None
        with multiprocessing.get_context("fork").Pool(4) as pool:
            rows=dict(zip(rows,pool.starmap(probe,[(image,cases,lines,base.inverted(image,int(at,16)),World) for at in rows],chunksize=2)))
        count=collections.Counter(v or "unchanged" for v in rows.values())
        out[hex(f)]=dict(jumps=len(rows),**dict(sorted(count.items())),unchanged_at=[a for a,v in rows.items() if v is None])
        print(hex(f),len(rows),dict(count),flush=True)
    return out

def main(here=HERE,vectors=VECTORS,cases=scenarios,swept=SWEPT,World=t.World):
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); ap.add_argument("--sweep",action="store_true"); a=ap.parse_args()
    image=x.load_image(); require(hashlib.sha256(image.blob).hexdigest()==base.TARGET,"node #115")
    began=time.time(); out=[]; steps=ops=0; hit=set(); stubs=collections.Counter(); seen=collections.Counter()
    for case in cases.all_scenarios():
        w,lines=run(image,case,seen=seen,World=World)
        out+=lines; steps+=w.steps; ops+=len(case[5]); hit|=w.real.hit; stubs.update(w.stubbed)
    text="\n".join(out)+"\n"
    print(ops,"operations,",steps,"instructions,",round(time.time()-began,1),"s")
    record=dict(sha256=base.TARGET,vectors=hashlib.sha256(text.encode()).hexdigest(),operations=ops,instructions=steps,
        replies=dict(sorted(seen.items())),calls={k:sum(v.startswith(k+"\t") for v in out) for k in ("cancel","close")},
        stubs=dict(sorted(stubs.items())),functions=[hex(v) for v in sorted(hit)],
        bodies=hashlib.sha256(b"".join(base.body(image,v) for v in sorted(hit))).hexdigest(),
        swept_bodies={hex(f):dict(size=len(base.body(image,f)),sha256=hashlib.sha256(base.body(image,f)).hexdigest()) for f in swept})
    path=here/"records.json"; old=json.loads(path.read_text()) if path.exists() else {}
    record["sweep"]=sweep(image,cases.directed(),swept,World) if a.sweep else old.get("sweep")
    if a.save: vectors.write_text(text); path.write_text(json.dumps(record,indent=1)+"\n")
    else:
        require(vectors.read_text()==text,"vector drift"); require(old==json.loads(json.dumps(record)),"record drift")
    print("ok",record["vectors"])

if __name__=="__main__": main()
