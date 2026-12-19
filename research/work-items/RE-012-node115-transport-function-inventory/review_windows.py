"""Registered node115 window (component, dependency, id, label) covering each address.
Usage, from the repository root: python3 research/work-items/RE-012-node115-transport-function-inventory/review_windows.py 0xADDR ...
"""
import json,glob,sys,bisect
W=[]
for f in glob.glob('research/byte-windows/*.json')+['research/byte-windows.json']:
    d=json.load(open(f))
    ws=d['windows'] if isinstance(d,dict) else d
    for w in ws:
        if w.get('target','node115')=='node115' and 'start' in w: W.append((w['start'],w['end'],w.get('component'),w.get('dependency',''),w.get('label','')[:110],w['id']))
W.sort()
S=[w[0] for w in W]
for a in sys.argv[1:]:
    v=int(a,16); i=bisect.bisect_right(S,v)-1
    if i>=0 and W[i][0]<=v<W[i][1]: w=W[i]; print(a,hex(w[0]),w[2],w[3],w[5],'|',w[4])
    else: print(a,'unregistered')
