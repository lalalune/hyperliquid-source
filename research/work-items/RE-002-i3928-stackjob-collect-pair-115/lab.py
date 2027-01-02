"""Registry window (component, label, shard) holding each hex address, and its RE-001 owner row (run from the repository root)."""
import json,glob,gzip,sys,bisect

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


W=[]
for f in glob.glob('research/byte-windows/*.json'):
    for w in json.load(open(f), object_pairs_hook=_strict_object_pairs_264_2334).get('windows',[]):
        if w.get('target')=='node115': W.append((w['start'],w['end'],w.get('component'),w.get('label','')[:90],f.split('/')[-1]))
W.sort()
O={}
for line in gzip.open('research/work-items/RE-001-node115-function-owners/owners.tsv.gz','rt'):
    p=line.rstrip('\n').split('\t')
    try: O[int(p[0],16)]=p[4:7]
    except: pass
S=[w[0] for w in W]
for a in sys.argv[1:]:
    a=int(a,16); i=bisect.bisect_right(S,a)-1
    hit=W[i] if i>=0 and W[i][0]<=a<W[i][1] else None
    print(hex(a), hit[2:] if hit else '-', O.get(a,''))
