"""Mnemonic near-miss listing: near.py <deps dir> <start:bytes,...> (run from the repository root)."""
import sys,glob,difflib,subprocess,re
import capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
B='artifacts/node/115/hl-node'; data=open(B,'rb').read()
out=subprocess.check_output(['readelf','-SW',B]).decode()
for l in out.splitlines():
    if ' .text ' in l:
        f=l.split(']')[1].split(); TA=int(f[2],16); TO=int(f[3],16)
def tb(a,n): return data[TO+a-TA:TO+a-TA+n]
def mn(b): return [i.mnemonic for i in D.disasm(b,0)]
targets=[(int(x.split(':')[0],16),int(x.split(':')[1])) for x in sys.argv[2].split(',')]
funcs=[]
for p in sorted(glob.glob(sys.argv[1]+'/*.rcgu.o')):
    if open(p,"rb").read(4)!=b"\x7fELF": continue
    e=ELFFile(open(p,"rb"))
    st=e.get_section_by_name('.symtab')
    if not st: continue
    for s in st.iter_symbols():
        if s['st_info']['type']=='STT_FUNC' and s['st_size']>0 and isinstance(s['st_shndx'],int):
            sec=e.get_section(s['st_shndx'])
            funcs.append((s['st_size'],s.name,p,sec.data()[s['st_value']:s['st_value']+s['st_size']]))
print(len(funcs),'functions')
for a,n in targets:
    tm=mn(tb(a,n)); res=[]
    for sz,name,p,b in funcs:
        if abs(sz-n)<=max(0.12*n,8):
            m=mn(b); sm=difflib.SequenceMatcher(None,tm,m,autojunk=False)
            if sm.real_quick_ratio()<0.7: continue
            res.append((round(sm.ratio(),3),sz,name[:110],p.split('/')[-1][-30:]))
    res.sort(reverse=True)
    print(hex(a),n,res[:3])
