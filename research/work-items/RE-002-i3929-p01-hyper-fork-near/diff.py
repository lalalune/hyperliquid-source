import json,capstone,sys

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


P='research/work-items/RE-002-i3929-p01-hyper-fork-near/'
d=json.load(open(P+'census.json'), object_pairs_hook=_strict_object_pairs_264_2334); B=open(P+'bodies.bin','rb').read()
sys.path.insert(0,'tools')
from elf_index import sections
data=open('artifacts/node/115/hl-node','rb').read()
tx=[s for s in sections(data) if s['name']=='.text'][0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
for r in d['records']:
    if r['relocation_qualified']: continue
    s,n=r['start'],r['bytes']
    t=data[tx['offset']+s-tx['address']:][:n]; b=B[r['source_offset']:][:n]
    import re
    def nz(i):
        op=i.op_str
        if (i.mnemonic[0]=='j' or i.mnemonic=='call') and op.startswith('0x'): op='REL'
        return i.mnemonic+' '+re.sub(r'rip [-+] 0x[0-9a-f]+','rip',op)
    T=[(i.address,i.mnemonic,i.op_str,nz(i)) for i in md.disasm(t,0)]
    U=[(i.address,i.mnemonic,i.op_str,nz(i)) for i in md.disasm(b,0)]
    print('==',hex(s),n,'target insns',len(T),'build insns',len(U))
    import difflib
    sm=difflib.SequenceMatcher(None,[x[3] for x in T],[x[3] for x in U],autojunk=False)
    for tag,i1,i2,j1,j2 in sm.get_opcodes():
        if tag=='equal': continue
        print(' target',[('+%#x'%x[0],x[1],x[2]) for x in T[i1:i2]][:4]); print(' build ',[('+%#x'%x[0],x[1],x[2]) for x in U[j1:j2]][:4])
