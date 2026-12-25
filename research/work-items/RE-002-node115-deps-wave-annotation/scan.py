"""Best same-length compiled body for each listed #115 FDE.

scan.py PACKET BUILD LIST: PACKET is a directory with a census.py of the deps-wave kind, BUILD its build.sh output,
LIST a file with one FDE start address per line.
"""
import sys,runpy,json
from collections import defaultdict
pk=sys.argv[1]; build=sys.argv[2]; lst=sys.argv[3]
g=runpy.run_path(pk+'/census.py',run_name='x')
g["functions"].__globals__["require"]=lambda c,m: None if c else (_ for _ in ()).throw(ValueError(m))
data,text,loc,frames,shift=g["image"]()
want=[int(l.split()[0],16) for l in open(lst) if l.strip()]
want={a:frames[a] for a in want}
bylen=defaultdict(list)
for a,b in want.items(): bylen[b-a].append(a)
best={}
for (body,rels),names in g['functions'](build).items():
    for a in bylen.get(len(body),()):
        tgt=data[a+shift:a+shift+len(body)]
        try: res=g['compare'](body,tgt,g['fields'](rels))
        except ValueError: continue
        own=sorted(n for n,u in names)
        key=(res['relocation_qualified'],res['raw_equal_bytes'])
        if a not in best or key>best[a][0]: best[a]=(key,own[0][:90],sorted(set(u for n,u in names)))
for a in sorted(want):
    print(hex(a),want[a]-a,best.get(a,'no same-length body'))
