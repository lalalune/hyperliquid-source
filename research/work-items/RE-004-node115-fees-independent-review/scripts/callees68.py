import json,csv,collections
from info import *
d=json.load(open('research/work-items/RE-004-node115-fees-mapped-inventory/records.json'))
def find(o,p=''):
    if isinstance(o,dict):
        for k,v in o.items():
            if 'callee' in k.lower() or 'uncompared' in k.lower(): print(p+'/'+k,type(v).__name__,len(v) if hasattr(v,'__len__') else v)
            find(v,p+'/'+k)
find(d)
inv=[l.split('\t') for l in open('research/work-items/RE-004-node115-fees-mapped-inventory/inventory.tsv').read().splitlines()]
print(inv[0]); rows=[int(r[0],16) for r in inv[1:] if r[0].startswith('0x')]
print(len(rows))
A={a for a,v in own.items() if any(c=='fees' and d is None for c,d,e,i in v)}
print('inventory-270 rows now:',collections.Counter(o(a) for a in rows))
print('270 rows neither fees nor registered:',[hex(a) for a in rows if a not in own])
m=[a for a in rows if a not in own]; print('missing mapped rows',[(hex(a),END[a]-a) for a in m],sum(END[a]-a for a in m))
c=json.load(open('research/work-items/RE-004-node115-fees-callee-owners/records.json'))
L=next(v for v in c.values() if isinstance(v,list) and v and isinstance(v[0],dict))
print(list(c),len(L)); 
if L: print(L[0])
now=collections.Counter(); left=[]
for x in L:
    a=x.get('start'); a=int(a,16) if isinstance(a,str) else a
    now[o(a)]+=1
    if a not in own: left.append((hex(a),END[a]-a,x.get('class'),x.get('owner'),len(callers.get(a,())),[hex(y)+':'+o(y) for y in sorted(callers.get(a,()))][:3]))
print('50 callees now',now); print('still unregistered',len(left),sum(l[1] for l in left)); [print('  ',*l) for l in left]
# derived code of fees types tagged as a dependency
ev={int(k,16):v for k,v in json.load(open('work/r/ev.json')).items()}
dep=[a for a,v in ev.items() if any(s.startswith('type') for s in v) and a in own and own[a][0][1]]
fp=[a for a,v in ev.items() if any(s.startswith('type') for s in v) and a in A and END[a]-a!=25]
print('serde readers naming a fees type: first-party',len(fp),sum(END[a]-a for a in fp),'dependency-tagged',len(dep),sum(END[a]-a for a in dep))
for a in sorted(dep): print('  ',hex(a),END[a]-a,o(a),ev[a][0][:40])
