"""rip-relative lea sites that address each Chain name table, with their FDE."""
import sys,struct
from pathlib import Path
HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[2]; sys.path.insert(0,str(HERE)); sys.path.insert(0,str(ROOT/'tools'))
import verify as v
from fde_extents import fde_extents
import numpy as np
d=(ROOT/'artifacts/node/115/hl-node').read_bytes(); e=v.Elf(d)
t=next(s for s in e.s if s['name']=='.text')
buf=np.frombuffer(d[t['offset']:t['offset']+t['size']],dtype=np.uint8)
n=len(buf)-4
disp=(buf[:n].astype(np.int64)|(buf[1:n+1].astype(np.int64)<<8)|(buf[2:n+2].astype(np.int64)<<16)|(buf[3:n+3].astype(np.int64)<<24))
disp=np.where(disp>=2**31,disp-2**32,disp)
va=t['address']+np.arange(n)+4+disp
fdes=sorted((f['start'],f['end']) for f in fde_extents(d)[1])
import bisect
starts=[a for a,b in fdes]
for tab in [0x458700,0x64ab968,0x64b1120,0x63fa528,0x6479890,0x648e198]:
  hits=np.nonzero(va==tab)[0]
  out=[]
  for h in hits:
    site=t['address']+int(h)
    if d[t['offset']+int(h)-2]!=0x8d: continue
    j=bisect.bisect_right(starts,site)-1
    out.append((hex(site),hex(fdes[j][0]) if j>=0 and fdes[j][0]<=site<fdes[j][1] else None))
  print(hex(tab),len(out),'lea sites',sorted({f for _,f in out}))
