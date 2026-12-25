#!/usr/bin/env python3
"""Callers of a GOT slot in node 115 and the crate Locations of their functions (Refs 11389).

Usage: python3 got_callers.py SLOT [SLOT ...]; LIST=1 also lists callers whose only Locations are tokio.
Reads the ELF, owners.tsv.gz and the helpers of RE-002-i11389-remaining-owners/owners.py.
"""
import os
from pathlib import Path
os.chdir(Path(__file__).resolve().parents[3])
import sys,os,bisect,gzip,collections,numpy as np
import importlib.util
spec=importlib.util.spec_from_file_location('ow','research/work-items/RE-002-i11389-remaining-owners/owners.py')
argv=sys.argv; sys.argv=[argv[0]]
ow=importlib.util.module_from_spec(spec); spec.loader.exec_module(ow)
t=[s for s in ow.secs if s['name']=='.text'][0]
b=np.frombuffer(ow.raw[t['offset']:t['offset']+t['size']],dtype=np.uint8); n=len(b)-4
d=(b[:n].astype(np.int64)|(b[1:n+1].astype(np.int64)<<8)|(b[2:n+2].astype(np.int64)<<16)|(b[3:n+3].astype(np.int64)<<24))
d=np.where(d>=2**31,d-2**32,d); tgt=t['address']+np.arange(n)+4+d
rows=[l.rstrip('\n').split('\t') for l in gzip.open('research/work-items/RE-001-node115-function-owners/owners.tsv.gz','rt')][1:]
fn=sorted((int(r[0],16),int(r[1],16),r[5]) for r in rows); fs=[f[0] for f in fn]
for T in argv[1:]:
    T=int(T,16); idx=[i for i in np.nonzero(tgt==T)[0] if b[i-2]==0xff and b[i-1] in (0x15,0x25)]
    funcs=collections.Counter()
    for i in idx:
        a=t['address']+i; j=bisect.bisect_right(fs,a)-1
        if j>=0 and fn[j][0]<=a<fn[j][1]: funcs[fn[j][:2]]+=1
    cc=collections.Counter(); ex={}
    for (s,e) in funcs:
        L=ow.locations(s,e-s)
        for c in sorted({x[1] for x in L if x[0]=='crate'}): cc[c]+=1; ex.setdefault(c,hex(s))
        if any(x[0]=='fp' for x in L): cc['<first-party>']+=1
        if not L: cc['<no location>']+=1
    print(hex(T),'sites',len(idx),'functions',len(funcs))
    for c,k in cc.most_common(25): print(' ',k,c,ex.get(c,''))

def paths(a,n):
    out=set()
    for ins in ow.md.disasm(ow.rd(a,n),a):
        for op in ins.operands:
            if op.type==ow.capstone.x86.X86_OP_MEM and op.mem.base==ow.capstone.x86.X86_REG_RIP:
                tt=ins.address+ins.size+op.mem.disp; bb=ow.rd(tt,24)
                if not bb: continue
                p,l,line,col=ow.struct.unpack('<QQII',bb); p=ow.rel.get(tt,p)
                if 4<l<300 and 0<line<100000:
                    sb=ow.rd(p,l)
                    if sb and all(32<=c<127 for c in sb): out.add(sb.decode().split('/z_vendor/')[-1]+':'+str(line))
    return out
if os.environ.get('LIST'):
    k=0
    for (s,e) in sorted(funcs):
        L=ow.locations(s,e-s)
        if L and all(x[0]=='crate' and x[1]=='tokio' for x in L):
            print(hex(s),e-s,sorted(paths(s,e-s))[:4]); k+=1
    print('tokio-only',k)
