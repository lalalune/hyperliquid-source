import sys,numpy as np
from elftools.elf.elffile import ELFFile
f=open("artifacts/node/115/hl-node","rb"); e=ELFFile(f)
t=e.get_section_by_name(".text"); data=np.frombuffer(t.data(),dtype=np.uint8); base=t["sh_addr"]
n=len(data)-5
r=(data[1:n+1].astype(np.int64)|(data[2:n+2].astype(np.int64)<<8)|(data[3:n+3].astype(np.int64)<<16)|(data[4:n+4].astype(np.int64)<<24))
r=np.where(r>=2**31,r-2**32,r)
addr=np.arange(n,dtype=np.int64)+base
dest=addr+5+r
isop=(data[:n]==0xe8)|(data[:n]==0xe9)
for a in sys.argv[1:]:
    T=int(a,16); idx=np.nonzero(isop&(dest==T))[0]
    print(a,[hex(base+i) for i in idx][:20])
