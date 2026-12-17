import hashlib, struct, sys
from pathlib import Path
import numpy as np
f = (Path(__file__).resolve().parents[4] / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(f).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
phoff=struct.unpack_from("<Q",f,32)[0]; phn=struct.unpack_from("<H",f,56)[0]
tg=[int(a,16) for a in sys.argv[1:]]
for i in range(phn):
    t,fl,o,va,pa,fs,ms,al=struct.unpack_from("<IIQQQQQQ",f,phoff+56*i)
    if t!=1 or not fl&1: continue
    b=np.frombuffer(f[o:o+fs],dtype=np.uint8)
    idx=np.nonzero(b[:-5]==0xe8)[0]
    d=np.frombuffer(f[o:o+fs+8],dtype=np.uint8)
    rel=(d[idx+1].astype(np.int64)|(d[idx+2].astype(np.int64)<<8)|(d[idx+3].astype(np.int64)<<16)|(d[idx+4].astype(np.int64)<<24))
    rel=np.where(rel>=2**31,rel-2**32,rel)
    dst=va+idx+5+rel
    for t0 in tg:
        for k in idx[dst==t0]: print(hex(t0),"<-",hex(va+k))
