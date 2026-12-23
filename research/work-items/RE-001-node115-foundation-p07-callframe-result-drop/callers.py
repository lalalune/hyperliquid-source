import sys,struct,numpy as np
from elftools.elf.elffile import ELFFile
f=open('artifacts/node/115/hl-node','rb');e=ELFFile(f);t=e.get_section_by_name('.text')
f.seek(t['sh_offset']);b=np.frombuffer(f.read(t['sh_size']),dtype=np.uint8);base=t['sh_addr']
idx=np.nonzero((b==0xe8)|(b==0xe9))[0]; idx=idx[idx<len(b)-5]
rel=b[idx+1].astype(np.int64)|(b[idx+2].astype(np.int64)<<8)|(b[idx+3].astype(np.int64)<<16)|(b[idx+4].astype(np.int64)<<24)
rel=np.where(rel>=2**31,rel-2**32,rel); dst=base+idx+5+rel
for a in sys.argv[1:]:
    A=int(a,16); h=idx[dst==A]+base
    print(a,len(h),' '.join(hex(x) for x in h[:30]))
