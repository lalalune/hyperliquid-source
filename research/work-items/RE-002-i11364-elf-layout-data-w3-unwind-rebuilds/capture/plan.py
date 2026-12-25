"""MIT. RE-002 #11364 w3 wave 6 plan: prior_candidate chains of every open function, as work/w13/chains.json."""
import importlib.util, json, sys, re
from collections import Counter
from pathlib import Path
ROOT=Path(__file__).resolve().parents[4]
spec=importlib.util.spec_from_file_location('ch',Path(__file__).resolve().parents[1]/'chains.py')
C=importlib.util.module_from_spec(spec); spec.loader.exec_module(C)
X=C.X
t=X.unwind.load_target()
todo=X.open_functions(t)
windows={w['start']:w for w in X.registry('research/byte-windows.json','windows') if w.get('target')=='node115'}
size=Counter(); cnt=Counter(); per={}
for s,p in todo.items():
    ch=C.chain(windows.get(s))
    for q in ch:
        size[q]+=X.compare.record_bytes(t,s)[0]; cnt[q]+=1
    per[s]=ch
json.dump({hex(s):c for s,c in per.items()},open(ROOT/'work/w13/chains.json','w'))
rows=[]
for q,b in size.most_common():
    d=ROOT/'research/work-items'/q
    py=sorted(x.name for x in d.glob('*.py'))
    log=d/'offline.log'
    cmds=[l[2:].strip() for l in log.read_text(errors='replace').splitlines() if l.startswith('$ ')] if log.exists() else []
    rows.append(dict(packet=q,bytes=b,n=cnt[q],crates=bool(X.crates(q)),py=py,cmds=cmds[:4],rs=len(list(d.glob('*.rs'))),buildsh=(d/'build.sh').exists()))
json.dump(rows,open(ROOT/'work/w13/plan.json','w'),indent=0)
print(len(todo),'open')
for r in rows[:50]: print(r['bytes'],r['n'],r['packet'],r['crates'],r['rs'],r['buildsh'],r['py'],r['cmds'][:2])
