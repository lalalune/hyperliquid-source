import sys, glob, os, pickle, difflib, capstone
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
def mn(b,a=0): return [i.mnemonic for i in md.disasm(b,a)]
def load(objdir):
    pk=objdir.rstrip('/')+'.pkl'
    if os.path.exists(pk): return pickle.load(open(pk,'rb'))
    out=[]
    for p in sorted(glob.glob(objdir+'/*.o')):
        if open(p,'rb').read(4)!=b'\x7fELF': continue
        e=ELFFile(open(p,'rb')); st=e.get_section_by_name('.symtab')
        for s in st.iter_symbols():
            if s['st_info']['type']!='STT_FUNC' or s['st_size']==0 or s['st_shndx'] in ('SHN_UNDEF','SHN_ABS'): continue
            sec=e.get_section(s['st_shndx']); d=sec.data()[s['st_value']:s['st_value']+s['st_size']]
            out.append((s.name,os.path.basename(p),len(d),d,mn(d)))
    pickle.dump(out,open(pk,'wb')); return out
T=open('artifacts/node/115/hl-node','rb'); E=ELFFile(T); tx=E.get_section_by_name('.text')
def tb(a,n): T.seek(tx['sh_offset']+a-tx['sh_addr']); return T.read(n)
if __name__=='__main__':
    bodies=load(sys.argv[1]); k=int(os.environ.get('K','3'))
    for arg in sys.argv[2:]:
        a,n=arg.split(':'); a=int(a,16); n=int(n); tm=mn(tb(a,n),a)
        c=[x for x in bodies if abs(x[2]-n)<=n*0.15]
        r=sorted(((difflib.SequenceMatcher(None,tm,x[4],autojunk=False).ratio(),x[2],x[0][:90]) for x in c),reverse=True)[:k]
        for s,l,nm in r: print(hex(a),n,'%.3f'%s,l,nm)
