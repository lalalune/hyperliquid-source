"""Count bytes of the stored bodies equal to node 115 and differences outside relocation fields (run from the repository root)."""
import json,sys
D='research/work-items/RE-002-i3920-p01-half-row-fold-plain/'
d=json.load(open(D+'records.json')); blob=open(D+'bodies.bin','rb').read()
node=open('artifacts/node/115/hl-node','rb').read()
import subprocess
out=subprocess.check_output(['readelf','-SW','artifacts/node/115/hl-node']).decode()
for l in out.splitlines():
    if ' .text ' in l:
        p=l.split(']')[1].split(); va=int(p[2],16); off=int(p[3],16)
tot=eq=0
for r in d['records']:
    n=r['end']-r['start']; a=node[off+r['start']-va:off+r['end']-va]; b=blob[r['source_offset']:r['source_offset']+n]
    mask=set(); [mask.update(range(x['offset'],x['offset']+4)) for x in r['relocations']]
    e=sum(1 for i in range(n) if a[i]==b[i]); diff=[i for i in range(n) if a[i]!=b[i] and i not in mask]
    print('%#x %d B raw-equal %d outside-relocation diffs %d' % (r['start'],n,e,len(diff))); tot+=n; eq+=e
print('total', tot, 'raw-equal', eq)
