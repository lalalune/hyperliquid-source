"""List direct E8 rel32 call sites in node 115 of each hex address given (text vaddr = file offset + 0x1000)."""
import sys,numpy as np
B='artifacts/node/115/hl-node'
d=np.fromfile(B,dtype=np.uint8)
idx=np.nonzero(d==0xe8)[0]
idx=idx[idx+5<len(d)]
rel=(d[idx+1].astype(np.int64)|(d[idx+2].astype(np.int64)<<8)|(d[idx+3].astype(np.int64)<<16)|(d[idx+4].astype(np.int64)<<24))
rel=np.where(rel>=2**31,rel-2**32,rel)
dst=idx+5+rel
for a in sys.argv[1:]:
    t=int(a,16)-0x1000
    print(a,[hex(x+0x1000) for x in idx[dst==t]])
