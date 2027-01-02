"""Compare one compiled function (symbol substring) with #115 bytes at an address, byte by byte. Usage: cmpsym.py OBJECTS ADDR LEN NAME. MIT."""
import sys,glob
from elftools.elf.elffile import ELFFile
B='artifacts/node/115/hl-node'
a=int(sys.argv[2],16); n=int(sys.argv[3])
f=open(B,'rb'); e=ELFFile(f); t=e.get_section_by_name('.text'); f.seek(a-t['sh_addr']+t['sh_offset']); node=f.read(n)
for p in sorted(glob.glob(sys.argv[1]+'/*.o')):
    e2=ELFFile(open(p,'rb')); st=e2.get_section_by_name('.symtab')
    if not st: continue
    for s in st.iter_symbols():
        if s['st_info']['type']=='STT_FUNC' and sys.argv[4] in s.name and s['st_shndx']!='SHN_UNDEF':
            b=e2.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
            d=sum(1 for i in range(min(len(b),n)) if b[i]!=node[i])
            print('compiled', s['st_size'], 'bytes; #115', n, 'bytes; first difference at +0x%x;' % next((i for i in range(min(len(b),n)) if b[i]!=node[i]), -1), d, 'of', min(len(b),n), 'aligned bytes differ')
