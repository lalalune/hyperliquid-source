"""stdfix.py: gives every std function of a capture the body that the published rlibs of rustc 1.95.0 hold as a second form (a link with ThinLTO may keep
either). caps/ -> caps2/"""
import gzip, json, sys
from pathlib import Path
import cap
from cap import D as V, lib, objects
std=[objects.Object(n,d) for p in cap.STD for n,d in objects.archive(p) if d[:4]==b'\x7fELF']
out=V/'caps2'; out.mkdir(exist_ok=True)
def remap(d,m):
    if d[0]=='fn': return ['fn',m[d[1]]]
    if d[0]=='got': return ['got',d[1],remap(d[2],m)]
    if d[0]=='obj': return [d[0],d[1],[[o,remap(x,m)] for o,x in d[2]]]
    return d
for p in sorted((V/'caps').glob('*.json.gz')):
    q=out/p.name
    if q.exists() and q.stat().st_mtime>p.stat().st_mtime: continue
    d=json.loads(gzip.open(p).read()); c=cap.Graph([],std); n=len(d['fns']); m=list(range(n)); k=0
    for i,f in enumerate(d['fns']):
        hit=c.globals.get(f[0])
        if hit:
            o,j=hit; s=o.syms[j]
            if s[1]==2 and o.secs[s[3]][2]&objects.EXEC: c.level=0; m[i]=n+c.function(o,s)[1]; k+=1
    c.drain(); shift=[x+n for x in range(len(c.fns))]
    for i,f in enumerate(d['fns']): f.append(m[i] if m[i]!=i else None)
    d['fns']+=[[f[0],f[1],f[2],f[3] and [[o,kk,remap(x,shift)] for o,kk,x in f[3]],f[4],None] for f in c.fns]
    q.write_bytes(gzip.compress(json.dumps(d, sort_keys=True).encode(),6)); print(d['tag'],k,len(c.fns),flush=True)
