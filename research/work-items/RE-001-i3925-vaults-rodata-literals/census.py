"""Census: RIP-relative data references of vaults-owned functions (inventory.tsv) against data windows.

Usage: census.py [--without-packet]  (from the repository root)
"""
import sys,json,glob,capstone,collections
sys.path.insert(0,'research/work-items/RE-001-i3925-vaults-holding-value')
import packet
from elftools.elf.elffile import ELFFile
t=packet.Target()
e=ELFFile(open('artifacts/node/115/hl-node','rb'))
secs=[(s.name,s['sh_addr'],s['sh_addr']+s['sh_size']) for s in e.iter_sections() if s['sh_addr']]
def sec(a):
    hits=[(x-s,n) for n,s,x in secs if s<=a<x]
    return min(hits)[1] if hits else None
cov=[]
for f in glob.glob('research/data-windows/*.json'):
    d=json.load(open(f))
    for k in ('windows','data_windows'):
        for w in d.get(k,[]):
            a=w.get('address')
            if '--without-packet' in sys.argv and 'RE-001-i3925-vaults-rodata-literals' in (w.get('evidence') or ''): continue
            if a is None: continue
            cov.append((a,a+w['size'],w.get('component')))
cov.sort()
import bisect
starts=[c[0] for c in cov]
def covered(a):
    i=bisect.bisect_right(starts,a)-1
    return cov[i] if i>=0 and cov[i][0]<=a<cov[i][1] else None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
rows=[l.rstrip('\n').split('\t') for l in open('research/work-items/RE-001-i3925-vaults-function-inventory/inventory.tsv')][1:]
refs=collections.defaultdict(set)
for r in rows:
    if r[3]!='vaults': continue
    s,e2=int(r[0],16),int(r[1],16)
    for i in md.disasm(t.read(s,e2-s),s):
        for op in i.operands:
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
                a=i.address+i.size+op.mem.disp
                n=sec(a)
                if n in ('.rodata','.data.rel.ro','.data','.bss','.tbss','.tdata'): refs[a].add(r[0])
st=collections.Counter(); unc=[]
for a,fs in sorted(refs.items()):
    c=covered(a); n=sec(a)
    st[(n,'cov:'+str(c[2]) if c else 'uncovered')]+=1
    if not c: unc.append((a,n,sorted(fs)))
for k,v in sorted(st.items(),key=str): print(k,v)
print('uncovered',len(unc))
