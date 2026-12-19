import sys,gzip,bisect,struct,re
from elftools.elf.elffile import ELFFile
import capstone
E='artifacts/node/115/hl-node'
f=open(E,'rb');elf=ELFFile(f)
secs=[(s['sh_addr'],s['sh_addr']+s['sh_size'],s['sh_offset'],s.name) for s in elf.iter_sections() if s['sh_addr'] and s['sh_type']!='SHT_NOBITS']
data=open(E,'rb').read()
REL={}
_r=elf.get_section_by_name('.rela.dyn')
for r in _r.iter_relocations():
    if r['r_info_type']==8: REL[r['r_offset']]=r['r_addend']
def ptr(va):
    return REL.get(va, struct.unpack('<Q',rd(va,8))[0])
def loc(t):
    p=ptr(t);ln=struct.unpack('<Q',rd(t+8,8))[0]
    if sec(p)=='.rodata' and 0<ln<300:
        b=rd(p,ln)
        if all(32<=c<127 for c in b): return b.decode()+':'+str(struct.unpack('<I',rd(t+16,4))[0])
    return None
def rd(va,n):
    for a,b,o,nm in secs:
        if a<=va<b: return data[o+va-a:o+va-a+n]
    return b''
def sec(va):
    for a,b,o,nm in secs:
        if a<=va<b: return nm
own=[]
for l in gzip.open('research/work-items/RE-001-node115-function-owners/owners.tsv.gz','rt'):
    p=l.rstrip('\n').split('\t')
    if p[0].startswith('0x'): own.append((int(p[0],16),int(p[1],16),p))
own.sort();starts=[o[0] for o in own]
def owner(va):
    i=bisect.bisect_right(starts,va)-1
    if i>=0 and own[i][0]<=va<own[i][1]: p=own[i][2];return '%s %s/%s %s'%(p[0],p[4],p[5],p[6])
    return '?'
def s(va):
    b=rd(va,80);m=re.match(rb'[\x20-\x7e]{4,}',b)
    return m.group().decode() if m else None
def show(a,b):
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=False
    calls=set();refs=set()
    for i in md.disasm(rd(a,b-a),a):
        if i.mnemonic in('call','jmp') and i.op_str.startswith('0x'):
            t=int(i.op_str,16)
            if not(a<=t<b): calls.add((i.address,t))
        m=re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]',i.op_str)
        if m:
            t=i.address+i.size+(int(m.group(2),16)*(1 if m.group(1)=='+' else -1));refs.add((i.address,t))
    for at,t in sorted(calls): print('call',hex(at),hex(t),owner(t))
    for at,t in sorted(refs):
        st=s(t);extra=''
        if not st and sec(t) in('.data.rel.ro','.rodata'):
            extra=loc(t) or ''
            if not extra and sec(ptr(t))=='.text': extra='vt/fn '+owner(ptr(t))
        print('ref ',hex(at),hex(t),sec(t),repr(st[:70]) if st else '',extra)
def callers(t):
    txt=[x for x in secs if x[3]=='.text'][0];a0,b0,o0,_=txt;blob=data[o0:o0+b0-a0]
    out=[]
    for m in re.finditer(rb'[\xe8\xe9]',blob):
        i=m.start();va=a0+i
        r=struct.unpack('<i',blob[i+1:i+5])[0]
        if va+5+r==t: out.append(va)
    return out
cmd=sys.argv[1]
if cmd=='show':
    a=int(sys.argv[2],16);print('owner',owner(a));i=bisect.bisect_right(starts,a)-1;show(a,own[i][1])
elif cmd=='callers':
    for t in sys.argv[2:]:
        t=int(t,16)
        for c in callers(t): print(hex(t),'<-',hex(c),owner(c))
elif cmd=='owner':
    for t in sys.argv[2:]: print(owner(int(t,16)))
