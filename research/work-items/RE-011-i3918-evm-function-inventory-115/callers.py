#!/usr/bin/env python3
"""Print the caller tree (direct calls, address-taken references, vtables) of node #115 functions, with the
component/dependency and label each registered window has in this checkout. Usage: callers.py HEX... (D=depth)."""
import sys,os,pickle,json,glob
from pathlib import Path
P=Path(__file__).resolve().parent; R=P.parents[2]; sys.path.insert(0,str(P)); os.chdir(R)
C=os.environ.get('CALLERS_CACHE','')
if C and os.path.exists(C):
    callers,starts=pickle.load(open(C,'rb'))
else:
    import inventory
    F,cl=inventory.F_and_callers()
    callers={k:set(v) for k,v in cl.items()}
    starts=sorted(f[0] for f in F.functions)
    if C: pickle.dump((callers,starts),open(C,'wb'))
import bisect

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


W={}
for f in sorted(glob.glob('research/byte-windows/*.json'))+['research/byte-windows.json']:
    d=json.load(open(f), object_pairs_hook=_strict_object_pairs_266_0034); ws=d['windows'] if isinstance(d,dict) and 'windows' in d else d
    if isinstance(ws,list):
        for w in ws:
            if w.get('target')=='node115': W[w['start']]=w
def fn(a):
    i=bisect.bisect_right(starts,a)-1; return starts[i]
def lab(a):
    w=W.get(a); return (w['component']+'/'+str(w.get('dependency'))+' '+w['label'][:80]) if w else 'UNREG'
def show(a,depth=2,ind=''):
    print(ind+hex(a),lab(a))
    if depth==0: return
    for c in sorted(callers.get(a,()))[:12]:
        show(fn(c) if c not in W else c,depth-1,ind+'  ')
for x in sys.argv[1:]:
    show(int(x,16),int(os.environ.get('D','2')))
