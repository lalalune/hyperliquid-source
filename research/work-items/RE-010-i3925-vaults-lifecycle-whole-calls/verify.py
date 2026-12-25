"""RE-010 #3925. Vault lifecycles through the handlers of node #115.

Interprets the createVault, vaultTransfer, vaultDistribute and vaultModify arms
on persistent state and writes the target's lines to
src/action-dispatch/tests/data/vault_lifecycle_115.tsv.

  python3 -B verify.py          # check the vectors, records and controls
  python3 -B verify.py --sweep  # also invert every executed branch of nine functions
  --save                        # rewrite the vectors and records
"""
import argparse,collections,hashlib,json,multiprocessing,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import lifecycle as l
from lifecycle import x,require
import vault_scenarios as scenarios
ROOT=HERE.parents[2]
TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTORS=ROOT/"src/action-dispatch/tests/data/vault_lifecycle_115.tsv"
REST=bytes([9]*20)

def run(image,case,patches=None,seen=None,limit=None):
    name,accounts,price,mode,routes,ops=case
    w=l.World(image,patches); made=[]
    if limit: w.step_limit=limit
    def who(text): return made[int(text[1:])] if text[0]=="v" else bytes.fromhex(text)*20
    def show(key): return "v%d"%made.index(key) if key in made else "%02x"%key[0] if key==key[:1]*20 else key.hex()
    rates=[(who(a),x.to_float(int(b,16))) for a,b in (v.split(":") for v in routes.split())]
    balances={who(a):int(b) for a,b in (v.split(":") for v in accounts.split())}
    w.open(balances,rates,REST,x.to_float(int(price,16)),mode)
    lines=["\t".join(["scenario",name,price,str(mode),routes,REST[:1].hex(),accounts])]
    before=w.state(show); lines+=before
    for op in ops:
        lines.append("> "+op); f=op.split("\t"); S=w.b(w.S,0x9000); CH=w.b(w.CH,0x510); logs=len(w.logs)
        held=sum(w.s(a+0x48) for a in w.index_rows(w.CH+0x60,0x98)); due=0; tag=None
        if f[0]=="clock": w.at(*map(int,f[1:])); continue
        if f[0]=="gain":
            due=int(f[2]); w.words(w.cash_row(who(f[1]))+0x48,w.s(w.cash_row(who(f[1]))+0x48)+due)
        elif f[0]=="create":
            _,user,usd,fee,nonce,title,text=f
            tag=w.create(who(user),title.encode(),text.encode(),int(usd),None if fee=="-" else int(fee),int(nonce))
            if isinstance(tag,bytes): made.append(tag); lines.append("reply\t"+tag.hex())
            else: lines.append("reply\t%x"%tag)
        else:
            user,vault=who(f[1]),who(f[2])
            tag=getattr(w,f[0])(user,vault,*map(int,f[3:])); lines.append("reply\t%x"%tag)
        lines+=["overflow\t%x"%v for v in w.logs[logs:]]
        after=w.state(show)
        lines+=["-"+v for v in before if v not in after]+["+"+v for v in after if v not in before]
        # The balances of everyone keep their sum: fees, payouts and commissions only move it.
        rows=[w.s(a+0x48) for a in w.index_rows(w.CH+0x60,0x98)]
        require(sum(rows)==held+due,f"{name}: {op}: conservation {sum(rows)-held-due}")
        if tag is not None:
            ok=isinstance(tag,bytes) or tag==l.OK
            words=[i for i in range(0,0x9000,4) if S[i:i+4]!=w.b(w.S+i,4)]
            ch=[i for i in range(0,0x510,8) if CH[i:i+8]!=w.b(w.CH+i,8)]
            # A refusal changes no word of the exchange but the clock of the last transfer.
            if not ok:
                require(not ch and set(words)<=({0x42a0,0x42a4,0x42a8} if f[0]=="transfer" else set()),f"{name}: {op}: refused {words} {ch}")
                require([v for v in before if v[:4]!="last"]==[v for v in after if v[:4]!="last"],f"{name}: {op}: refused rows")
            if seen is not None:
                key=f[0]+(" ok" if ok else " %x"%tag); seen["replies"][key]+=1
                if ok: seen["words"].setdefault(f[0],set()).update([hex(v) for v in words]+["dex+"+hex(v) for v in ch])
        before=after
    return w,lines

# Handlers, valuation, share update, share split, settlement and the arms.
SWEPT=(0x2c3d6a0,0x2c3f5e0,0x2bddac0,0x2bde430,0x44ae810,0x44ad9e0,0x44ab4a0,0x44af2f0,0x44a97b0)

def body(image,at):
    start,end=image.exact_fde(at); return image.blob[image.offset(start):image.offset(start)+end-start]

def inverted(image,at):
    """Patch that inverts the conditional jump at this address, or None."""
    a,b=image.blob[image.offset(at):image.offset(at)+2]
    return {at:a^1} if 0x70<=a<=0x7f else {at+1:b^1} if a==0x0f and 0x80<=b<=0x8f else None

def probe(image,cases,base,patches):
    """The first sequence that notices the patch and how, or None."""
    for case in cases:
        try: _,lines=run(image,case,patches,limit=400_000)
        except Exception as e: return "conservation" if "conservation" in str(e) else "refusal" if ": refused" in str(e) else "stops"
        if lines!=base[case[0]]: return "differs"

def sweep(image):
    cases=[c for c in scenarios.directed() if c[0]!="many"]; base={}; seen=set(); out={}
    for case in cases:
        w,base[case[0]]=run(image,case); seen|=set(w.cache)
    for f in SWEPT:
        start,end=image.exact_fde(f); rows={}
        for at in sorted(a for a in seen if start<=a<end):
            if inverted(image,at): rows[hex(at)]=None
        with multiprocessing.get_context("fork").Pool(4) as pool:
            work=[(image,cases,base,inverted(image,int(at,16))) for at in rows]
            rows=dict(zip(rows,pool.starmap(probe,work,chunksize=4)))
        count=collections.Counter(v or "unchanged" for v in rows.values())
        out[hex(f)]=dict(jumps=len(rows),**dict(sorted(count.items())),unchanged_at=[a for a,v in rows.items() if v is None])
        print(hex(f),len(rows),dict(count),flush=True)
    return out

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--save",action="store_true"); ap.add_argument("--sweep",action="store_true"); a=ap.parse_args()
    image=x.load_image(); require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    t=time.time(); out=[]; steps=ops=0; hit=set(); stubs=collections.Counter(); seen=dict(replies=collections.Counter(),words={})
    for case in scenarios.all_scenarios():
        w,lines=run(image,case,seen=seen)
        out+=lines; steps+=w.steps; ops+=len(case[5]); hit|=w.real.hit; stubs.update(w.stubbed)
    text="\n".join(out)+"\n"
    print(ops,"operations,",steps,"instructions,",round(time.time()-t,1),"s")
    record=dict(sha256=TARGET,vectors=hashlib.sha256(text.encode()).hexdigest(),operations=ops,instructions=steps,
        replies=dict(sorted(seen["replies"].items())),stubs=dict(sorted(stubs.items())),
        words={k:sorted(v) for k,v in sorted(seen["words"].items())},functions=[hex(v) for v in sorted(hit)],
        bodies=hashlib.sha256(b"".join(body(image,v) for v in sorted(hit))).hexdigest(),
        swept_bodies={hex(f):dict(size=len(body(image,f)),sha256=hashlib.sha256(body(image,f)).hexdigest()) for f in SWEPT})
    path=HERE/"records.json"; old=json.loads(path.read_text()) if path.exists() else {}
    record["sweep"]=sweep(image) if a.sweep else old.get("sweep")
    if a.save:
        VECTORS.parent.mkdir(exist_ok=True); VECTORS.write_text(text); path.write_text(json.dumps(record,indent=1)+"\n")
    else:
        require(VECTORS.read_text()==text,"vector drift"); require(old==json.loads(json.dumps(record)),"record drift")
    print("ok",record["vectors"])

if __name__=="__main__": main()
