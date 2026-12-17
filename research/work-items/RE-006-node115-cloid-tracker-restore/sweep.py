"""RE-006 cloid tracker restore: which conditional jumps decide the tracker
after `cancel A 101` in sequence newest_cancelled. Every conditional jump in
the functions (FDEs) that the cancellation executes, and that the two
placements before it do not, is inverted alone; the sequence is rerun to the
cancellation. Prints the jumps whose inversion leaves the earlier lines
unchanged but changes the tracker after the cancellation.

  python3 -B research/work-items/RE-006-node115-cloid-tracker-restore/sweep.py > sweep.log
"""
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE)); sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import probe
import replay as r
import verify as v

image=r.x.load_image(); case=probe.CASES[0]
w1,_,_=v.run(image,case,upto=1); w2,base,_=v.run(image,case,upto=2)
fdes=sorted({image.fde(a) for a in set(w2.cache)-set(w1.cache)})
def jump(a):
    o=image.blob[image.offset(a)]
    return 0x70<=o<=0x7f or (o==0x0f and 0x80<=image.blob[image.offset(a)+1]<=0x8f)
jumps=sorted(a for a in w2.cache if jump(a) and any(s<=a<e for s,e in fdes))
cut=max(i for i,l in enumerate(base) if l.startswith("> "))
clients=lambda ls,k: [l for l in ls[k:] if l.startswith("client")]
print("functions",len(fdes),"jumps",len(jumps))
print("baseline after cancel:",clients(base,cut) or "no entry")
stops=same=other=0
for a in jumps:
    try: _,got,_=v.run(image,case,v.inverted(image,a),upto=2)
    except Exception: stops+=1; continue
    k=max(i for i,l in enumerate(got) if l.startswith("> "))
    if got==base: same+=1
    elif got[:cut]==base[:cut] and clients(got,k)!=clients(base,cut):
        print(hex(a),"fde",hex(image.fde(a)[0]),"tracker",clients(got,k),
              "rest",[l.split()[5].split(",")[0] for l in got[k:] if l.startswith("level")])
    else: other+=1
print("stops",stops,"unchanged",same,"other changes",other)
