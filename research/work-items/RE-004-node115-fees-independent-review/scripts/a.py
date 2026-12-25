import json,sys
sys.path.insert(0,'tools')
from byte_progress import load_registry
from pathlib import Path
import collections
p=json.load(open("research/progress.json"))
for c in p['components']:
    d=c if isinstance(c,dict) else {'id':c,**p['components'][c]}
    if d.get('id')=='fees': 
        e=d.get('evidence'); d={**d,'evidence':len(e) if e else e}; print(json.dumps(d,indent=1)[:3000])
r=load_registry(Path('.'))
print(r.keys())
W=[w for w in r['windows'] if w.get('component')=='fees']
print(len(W),W[0].keys())
fp=[w for w in W if not w.get('dependency')]
print(len(fp),sum(w['target']['length'] if 'target' in w and 'length' in w['target'] else 0 for w in fp))
print(collections.Counter(w.get('comparison_mode') for w in fp), collections.Counter(str(w.get('dependency')) for w in W))
json.dump(W,open('work/r/W.json','w'))
print(json.dumps(W[0],indent=1)[:3000])
print(json.dumps(fp[-1],indent=1)[:3000])
