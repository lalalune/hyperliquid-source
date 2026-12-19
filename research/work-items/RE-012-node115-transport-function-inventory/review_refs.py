"""Callers (E8/E9), callees and referenced strings/Locations of owner-table functions in node 115.
Usage, from the repository root: python3 research/work-items/RE-012-node115-transport-function-inventory/review_refs.py 0xSTART ...  (needs git lfs pull and artifacts/node/115/hl-node)
"""
import sys, struct, gzip, bisect, re
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
B='artifacts/node/115/hl-node'
data=open(B,'rb').read(); e=ELFFile(open(B,'rb'))
segs=[(s['p_vaddr'],s['p_offset'],s['p_filesz']) for s in e.iter_segments() if s['p_type']=='PT_LOAD']
def off(va):
    for v,o,n in segs:
        if v<=va<v+n: return o+va-v
def rd(va,n):
    o=off(va)
    return data[o:o+n] if o is not None else b''
own={}
for l in gzip.open('research/work-items/RE-001-node115-function-owners/owners.tsv.gz','rt'):
    p=l.rstrip('\n').split('\t')
    if p[0].startswith('0x'): own[int(p[0],16)]=p
starts=sorted(own)
def fn(va):
    i=bisect.bisect_right(starts,va)-1
    return own[starts[i]] if i>=0 else None
md=Cs(CS_ARCH_X86,CS_MODE_64)
text=e.get_section_by_name('.text'); T0=text['sh_addr']; Toff=text['sh_offset']; TN=text['sh_size']
tb=data[Toff:Toff+TN]
def callers(t):
    res=[]
    for op in (b'\xe8',b'\xe9'):
        i=tb.find(op)
        while i!=-1 and i+5<=TN:
            if T0+i+5+struct.unpack('<i',tb[i+1:i+5])[0]==t: res.append(T0+i)
            i=tb.find(op,i+1)
    return res
def lab(q): return (q[0]+' '+q[5]+' '+q[8]) if q else '?'
def show(va):
    p=own[va]; s=int(p[0],16); e_=int(p[1],16)
    print('==',p[0],p[2],p[4],p[5],p[6],p[8])
    for c in callers(s): print('  caller',hex(c),lab(fn(c)))
    seen=set()
    for ins in md.disasm(rd(s,e_-s),s):
        if ins.mnemonic in('call','jmp') and ins.op_str.startswith('0x'):
            t=int(ins.op_str,16)
            if not(s<=t<e_) and t not in seen:
                seen.add(t); print('  callee',hex(t),lab(fn(t)))
        m=re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]',ins.op_str)
        if m:
            t=ins.address+ins.size+(int(m.group(2),16)*(1 if m.group(1)=='+' else -1))
            b=rd(t,64); txt=b.split(b'\x00')[0]
            if len(txt)>=4 and all(32<=c<127 for c in txt[:20]): print('  ref',hex(t),repr(txt[:70]))
            elif ins.mnemonic=='lea' and len(b)>=16:
                pp,ln=struct.unpack('<QQ',b[:16]); sb=rd(pp,min(ln,90)) if 0<ln<300 else b''
                if sb and all(32<=c<127 for c in sb): print('  loc',hex(t),repr(sb))
for a in sys.argv[1:]: show(int(a,16))
