"""Owner-table functions with owner unknown and no registered window that have at least one direct (E8/E9) caller
owned by transport (registered window component or owner-table owner). Run from the repository root:
python3 research/work-items/RE-012-node115-transport-function-inventory/unknown_callers.py
"""
import sys,struct,gzip,bisect,collections,json,glob
from elftools.elf.elffile import ELFFile
B='artifacts/node/115/hl-node'
data=open(B,'rb').read(); e=ELFFile(open(B,'rb'))
t=e.get_section_by_name('.text'); T0=t['sh_addr']; tb=data[t['sh_offset']:t['sh_offset']+t['sh_size']]
own={}
for l in gzip.open('research/work-items/RE-001-node115-function-owners/owners.tsv.gz','rt'):
    p=l.rstrip('\n').split('\t')
    if p[0].startswith('0x'): own[int(p[0],16)]=p
starts=sorted(own)
W=[]
for f in glob.glob('research/byte-windows/*.json')+['research/byte-windows.json']:
    d=json.load(open(f)); ws=d['windows'] if isinstance(d,dict) else d
    for w in ws:
        if w.get('target')=='node115' and 'start' in w: W.append((w['start'],w['end'],w['component'],w.get('dependency','')))
W.sort(); WS=[w[0] for w in W]
def win(va):
    i=bisect.bisect_right(WS,va)-1
    return W[i] if i>=0 and W[i][0]<=va<W[i][1] else None
def fn(va):
    i=bisect.bisect_right(starts,va)-1; return starts[i] if i>=0 else None
def ownerof(s):
    w=win(s)
    if w: return w[2]+('/'+w[3] if w[3] else '')
    o=own[s][5]; return o
S=set(starts); callers=collections.defaultdict(set)
n=len(tb)
for op in (0xe8,0xe9):
    i=tb.find(bytes([op]))
    while i!=-1 and i+5<=n:
        tg=T0+i+5+struct.unpack_from('<i',tb,i+1)[0]
        if tg in S:
            c=fn(T0+i)
            if c is not None and c!=tg: callers[tg].add(c)
        i=tb.find(bytes([op]),i+1)
out=[]
for s in starts:
    p=own[s]
    if win(s) or not (p[5] in ('unknown','') or p[4]=='unknown'): continue
    cs=callers.get(s,set())
    if not cs: continue
    os_={ownerof(c) for c in cs}
    if any('transport' in o for o in os_):
        out.append((s,int(p[2]),len(cs),p[4],sorted(os_)))
for r in out: print(hex(r[0]),*r[1:],sep='\t')
print('n',len(out),'bytes',sum(r[1] for r in out))
