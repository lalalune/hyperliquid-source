import sys,re
from elftools.elf.elffile import ELFFile
e=ELFFile(open('artifacts/node/115/hl-node','rb')); t=e.get_section_by_name('.text')
d=t.data(); base=t['sh_addr']
import numpy as np
a=np.frombuffer(d,dtype=np.uint8)
for tg in sys.argv[1:]:
    tg=int(tg,16)
    for op in (0xe8,0xe9):
        idx=np.nonzero(a[:-5]==op)[0]
        rel=(a[idx+1].astype(np.int64)|(a[idx+2].astype(np.int64)<<8)|(a[idx+3].astype(np.int64)<<16)|(a[idx+4].astype(np.int64)<<24))
        rel=np.where(rel>=2**31,rel-2**32,rel)
        hit=idx[(base+idx+5+rel)==tg]
        print(hex(tg),hex(op),[hex(base+i) for i in hit][:20])
