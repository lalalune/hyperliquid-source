"""Negative controls: relocation destinations of a registered abci window versus a same-size relocation-qualified FDE."""
import sys,pathlib,json
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools')); sys.path.insert(0,str(HERE.parent/'RE-009-node115-abci-maintenance-identity'))
import byte_progress as bp
from dispatch import Target, operands

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


W=bp.load_registry(ROOT)['windows']; byid={w['id']:w for w in W}
starts={}
for w in W: starts.setdefault(w['start'],[]).append(w['id'])
t=Target()
def relocs(w):
  r=w['relocations']
  d=json.load(open(ROOT/r['path']), object_pairs_hook=_strict_object_pairs_266_0034)
  for p in r['pointer']: d=d[p]
  return d
wid=sys.argv[1]; copy=int(sys.argv[2],16); w=byid[wid]
rl=relocs(w)
def dec(s):
  b=t.body(s); return {o:v for o,(i,v) in operands(t.disassemble(s,b),s,s+len(b)).items()}
a=dec(w['start']); b=dec(copy)
for r in rl:
  o=r['offset']; va,vb=a.get(o),b.get(o)
  if va is None or vb is None: print(o,r['kind'],'undecoded',va,vb); continue
  ga,gb=t.relative.get(va),t.relative.get(vb)
  tag='same' if va==vb else ('gotsame' if ga and ga==gb else '')
  print(o,r['kind'],hex(va),hex(vb),tag, (hex(ga) if ga else ''),(hex(gb) if gb else ''), starts.get(vb,''), len(t.body(va)) if va in t.fdes else '', len(t.body(vb)) if vb in t.fdes else '')
