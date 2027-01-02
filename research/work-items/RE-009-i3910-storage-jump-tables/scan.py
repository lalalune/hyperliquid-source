"""Data references of the first-party storage code windows that no data window covers (read-only scan)."""
import sys, json, collections, bisect
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "RE-009-i3910-storage-function-inventory"))
from inventory import F_and_callers, registry, ROOT
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


F,C=F_and_callers(); reg=registry()
elf=ELFFile(open(ROOT/'artifacts/node/115/hl-node','rb'))
secs=[(s.name,s['sh_addr'],s['sh_addr']+s['sh_size']) for s in elf.iter_sections() if s['sh_addr']]
sec=lambda a: next((n for n,lo,hi in secs if lo<=a<hi),'?')
idx=json.load(open(ROOT/'research/data-windows.json'), object_pairs_hook=_strict_object_pairs_265_0004)
dws=list(idx.get('data_windows',[]))+list(idx.get('windows',[]))
for s in idx.get('shards',[]):
    d=json.load(open(ROOT/s), object_pairs_hook=_strict_object_pairs_265_0004); dws+=d.get('data_windows',[])
iv=sorted((w['address'], w['address']+w['size'], w.get('component')) for w in dws if w.get('target','node115')=='node115' and 'address' in w)
starts=[a for a,_,_ in iv]
def cov(a):
    i=bisect.bisect_right(starts,a)-1
    return iv[i] if i>=0 and iv[i][0]<=a<iv[i][1] else None
mine=[va for va,w in reg.items() if w['component']=='storage' and not w.get('dependency')]
refs=collections.defaultdict(set)
for va in mine:
    f=F.by.get(va)
    if not f: continue
    for _,k,t in f[5]:
        s=sec(t)
        if s in ('.rodata','.data.rel.ro','.data','.bss','.tdata','.tbss'):
            refs[t].add(va)
unc=collections.Counter(); unb=collections.Counter(); cv=collections.Counter()
rows=[]
for t,us in refs.items():
    c=cov(t); s=sec(t)
    if c: cv[(s,c[2])]+=1
    else: unc[s]+=1; rows.append((s,t,len(us),min(us)))
print('data windows', len(iv), 'storage fp windows', len(mine), 'distinct data refs', len(refs))
print('covered', sorted(cv.items()))
print('uncovered', sorted(unc.items()))
for r in sorted(rows):
    if r[0] == '.rodata':
        print('%s 0x%x users=%d e.g.0x%x' % r)
