#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reproduce the bounded candidate selection without changing shared evidence."""
import sys
sys.dont_write_bytecode=True
from pathlib import Path
from bisect import bisect_left
from collections import defaultdict
root=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(root/'research/work-items/RE-001-node115-exact-copy-registration'))
from search import Image,load_registry
im=Image();ws=[w for w in load_registry(root)['windows'] if w['target']=='node115']
peers=[w for w in ws if (w['component']=='vaults' or 'collateral' in w.get('label','').lower()) and im.frames.get(w['start'])==w['end']]
spans=sorted((w['start'],w['end']) for w in ws if w.get('comparison_mode')!='extent-mismatch')
starts=[s for s,e in spans];ends=[];m=0
for s,e in spans:m=max(m,e);ends.append(m)
def key(a,loose):
    if not loose:
        r=im.refs(a);return r[0],tuple(x[:2] for x in r[1])
    b=bytearray(im.read(a,im.frames[a]-a))
    for i in im.md.disasm(bytes(b),a):
        for o,n in [(i.imm_offset,i.imm_size),(i.disp_offset,i.disp_size)]:
            if n:b[i.address-a+o:i.address-a+o+n]=bytes(n)
    return bytes(b)
for loose in (False,True):
    pp=[w for w in peers if not loose or 25<w['end']-w['start']<500]
    keys=defaultdict(list)
    for w in pp:keys[key(w['start'],loose)].append(w)
    ns={w['end']-w['start'] for w in pp};count=0
    for a,b in im.frames.items():
        i=bisect_left(starts,b)
        if b-a not in ns or (i and ends[i-1]>a):continue
        for w in keys.get(key(a,loose),[])[:1]:
            count+=1;print('loose' if loose else 'strict',hex(a),b-a,hex(w['start']),w['id'])
    print('loose' if loose else 'strict','candidate addresses',count)
