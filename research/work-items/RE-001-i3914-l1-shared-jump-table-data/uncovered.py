"""RE-001 #3914: list .rodata jump tables addressed by registered l1-shared code windows (lea rip + movsxd [reg+idx*4]
within 8 instructions) that no node115 data window covers. Run from the repository root; reads #115 as data.
"""
import json,glob,io,re,sys
from elftools.elf.elffile import ELFFile
import capstone

def _strict_object_pairs_263_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


data=open('artifacts/node/115/hl-node','rb').read()
elf=ELFFile(io.BytesIO(data))
segs=[(s['p_vaddr'],s['p_offset'],s['p_filesz']) for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
def rd(va,n):
    for v,o,z in segs:
        if v<=va<v+z: return data[o+va-v:o+va-v+n]
ro=elf.get_section_by_name('.rodata'); ra,rb=ro['sh_addr'],ro['sh_addr']+ro['sh_size']
wins=[]
for f in glob.glob('research/byte-windows/*.json'):
    for w in json.load(open(f), object_pairs_hook=_strict_object_pairs_263_2304).get('windows',[]):
        if w.get('target')=='node115': wins.append((w['start'],w['end'],w.get('component'),w['id']))
dw=[]
for f in glob.glob('research/data-windows/*.json'):
    for w in json.load(open(f), object_pairs_hook=_strict_object_pairs_263_2304).get('data_windows',[]):
        if w.get('target','node115')=='node115' and 'address' in w: dw.append((w['address'],w['address']+w['size'],w['id']))
def covered(a):
    return [i for s,e,i in dw if s<=a<e]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
seen={}
for s,e,c,i in sorted(wins):
    if c!='l1-shared': continue
    ins=list(md.disasm(rd(s,e-s),s))
    for k,x in enumerate(ins):
        if x.mnemonic!='lea': continue
        m=re.search(r'\[rip ([+-]) (0x[0-9a-f]+)\]',x.op_str)
        if not m: continue
        t=x.address+x.size+int(m.group(2),16)*(1 if m.group(1)=='+' else -1)
        if not(ra<=t<rb): continue
        reg=x.op_str.split(',')[0]
        if any(y.mnemonic=='movsxd' and ('['+reg+' +') in y.op_str and '*4' in y.op_str for y in ins[k+1:k+8]):
            seen.setdefault(t,[]).append((s,i))
tot=0
for t,u in sorted(seen.items()):
    cv=covered(t)
    if not cv:
        tot+=1; print(hex(t),' '.join('%x:%s'%(s,i) for s,i in u))
print('tables',len(seen),'uncovered',tot)
