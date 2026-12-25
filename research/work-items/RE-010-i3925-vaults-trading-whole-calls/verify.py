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

def run(image,case,patches=None,seen=None,limit=None):
    name,accounts,price,cap,routes,ops=case
    w=t.World(image,patches); made=[]
    if limit: w.step_limit=limit
    def who(text): return made[int(text[1:])] if text[0]=="v" else bytes.fromhex(text)*20
    def show(key): return "v%d"%made.index(key) if key in made else "%02x"%key[0]
    rates=[(who(a),x.to_float(int(b,16))) for a,b in (v.split(":") for v in routes.split())]
    w.open({who(a):int(b) for a,b in (v.split(":") for v in accounts.split())},rates,REST,x.to_float(int(price,16)),0,cap)
    lines=["\t".join(["scenario",name,price,str(cap),routes,REST[:1].hex(),accounts])]
    before=w.state(show); lines+=before
    def cash(): return sum(w.s(a+0x48) for a in w.index_rows(w.CH+0x60,0x98))
    def sizes(): return sum(w.s(p+0x18) for a in w.index_rows(w.CH+0x60,0x98) for p in w.ring_rows(a,72))
    for op in ops:
        lines.append("> "+op); f=op.split("\t"); held=cash(); w.calls=[]
        if f[0]=="clock": w.at(*map(int,f[1:])); continue
        if f[0]=="mark": w.mark(int(f[1])); continue
        if f[0]=="spot": w.spot(who(f[1]),int(f[2])); continue
        if f[0]=="order": tag=w.order(who(f[1]),*map(int,f[2:]))
        elif f[0]=="create":
            _,user,usd,fee,nonce,title,text=f
            tag=w.create(who(user),title.encode(),text.encode(),int(usd),int(fee),int(nonce)); made.append(tag); tag=tag.hex()
        else: tag="%x"%getattr(w,f[0])(who(f[1]),who(f[2]),*map(int,f[3:]))
        lines.append("reply\t"+tag); lines+=w.calls
        require(not w.logs,"overflow"); after=w.state(show)
        lines+=["-"+v for v in before if v not in after]+["+"+v for v in after if v not in before]
        require(cash()==held and sizes()==0,f"{name}: {op}: conservation"); before=after
        if seen is not None: seen[f[0]+" "+("ok" if tag in ("1a2","ok") or f[0]=="create" else tag)]+=1
    return w,lines
def probe(image,cases,lines,patches):
    """The first sequence that notices the patch and how, or None."""
    for case in cases:
        try: _,out=run(image,case,patches,limit=600_000)
        except Exception as e: return "conservation" if "conservation" in str(e) else "stops"
        if out!=lines[case[0]]: return "differs"

def sweep(image):
    cases=list(scenarios.directed()); lines={}; seen=set(); out={}
    for case in cases:
        w,lines[case[0]]=run(image,case); seen|=set(w.cache)
    for f in SWEPT:
        start,end=image.exact_fde(f); rows={}
        for at in sorted(a for a in seen if start<=a<end):
            if base.inverted(image,at): rows[hex(at)]=None
        with multiprocessing.get_context("fork").Pool(4) as pool:
            rows=dict(zip(rows,pool.starmap(probe,[(image,cases,lines,base.inverted(image,int(at,16))) for at in rows],chunksize=2)))
        count=collections.Counter(v or "unchanged" for v in rows.values())
        out[hex(f)]=dict(jumps=len(rows),**dict(sorted(count.items())),unchanged_at=[a for a,v in rows.items() if v is None])
        print(hex(f),len(rows),dict(count),flush=True)
    return out

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); ap.add_argument("--sweep",action="store_true"); a=ap.parse_args()
    image=x.load_image(); require(hashlib.sha256(image.blob).hexdigest()==base.TARGET,"node #115")
    began=time.time(); out=[]; steps=ops=0; hit=set(); stubs=collections.Counter(); seen=collections.Counter()
    for case in scenarios.all_scenarios():
        w,lines=run(image,case,seen=seen)
        out+=lines; steps+=w.steps; ops+=len(case[5]); hit|=w.real.hit; stubs.update(w.stubbed)
    text="\n".join(out)+"\n"
    print(ops,"operations,",steps,"instructions,",round(time.time()-began,1),"s")
    record=dict(sha256=base.TARGET,vectors=hashlib.sha256(text.encode()).hexdigest(),operations=ops,instructions=steps,
        replies=dict(sorted(seen.items())),calls={k:sum(v.startswith(k+"\t") for v in out) for k in ("cancel","close")},
        stubs=dict(sorted(stubs.items())),functions=[hex(v) for v in sorted(hit)],
        bodies=hashlib.sha256(b"".join(base.body(image,v) for v in sorted(hit))).hexdigest(),
        swept_bodies={hex(f):dict(size=len(base.body(image,f)),sha256=hashlib.sha256(base.body(image,f)).hexdigest()) for f in SWEPT})
    path=HERE/"records.json"; old=json.loads(path.read_text()) if path.exists() else {}
    record["sweep"]=sweep(image) if a.sweep else old.get("sweep")
    if a.save:
        VECTORS.parent.mkdir(exist_ok=True); VECTORS.write_text(text); path.write_text(json.dumps(record,indent=1)+"\n")
    else:
        require(VECTORS.read_text()==text,"vector drift"); require(old==json.loads(json.dumps(record)),"record drift")
    print("ok",record["vectors"])

if __name__=="__main__": main()
