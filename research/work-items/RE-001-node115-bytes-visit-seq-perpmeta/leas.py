import sys
from elftools.elf.elffile import ELFFile
import numpy as np
e=ELFFile(open('artifacts/node/115/hl-node','rb')); t=e.get_section_by_name('.text'); d=np.frombuffer(t.data(),dtype=np.uint8); base=t['sh_addr']
rel=d[3:].astype(np.int64); 
r=(d[3:-4].astype(np.int64)|(d[4:-3].astype(np.int64)<<8)|(d[5:-2].astype(np.int64)<<16)|(d[6:-1].astype(np.int64)<<24))
r=np.where(r>=2**31,r-2**32,r)
idx=np.arange(len(r))
for tg in sys.argv[1:]:
    tg=int(tg,16)
    hit=idx[(base+idx+7+r)==tg]
    print(hex(tg),[hex(base+i) for i in hit][:30], len(hit))
