"""Static caller walk for the bracketed-residual review (offline; reads the pinned node #115 image only).

Usage: python3 research/work-items/RE-015-node115-info-api-mapped-inventory/caller_walk.py VA [VA ...]
       python3 .../caller_walk.py --rip SLOT   (every rip-relative rel32 that addresses SLOT)
For each VA: its registered component, every .text E8 (call) / E9 (jmp) rel32 site that targets it, mapped
to the containing .eh_frame FDE start and that FDE's registered component, and up to 5 file offsets that hold
the VA as an 8-byte little-endian value.
"""
import os
from pathlib import Path

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


ROOT = Path(__file__).resolve().parents[3]
os.chdir(ROOT)
import sys,json,glob,bisect,struct
import numpy as np
sys.path.insert(0,"tools")
from elf_index import unwind_index
data=open("artifacts/node/115/hl-node","rb").read()
secs,ents=unwind_index(data)
starts=[e["start"] for e in ents]
text=next(s for s in secs if s["name"]==".text")
b=np.frombuffer(data,dtype=np.uint8,offset=text["offset"],count=text["size"])
n=len(b)-5
rel=b[1:n+1].astype(np.int64)|(b[2:n+2].astype(np.int64)<<8)|(b[3:n+3].astype(np.int64)<<16)|(b[4:n+4].astype(np.int64)<<24)
rel=np.where(rel>=1<<31,rel-(1<<32),rel)
idx=np.arange(n)
tgt=text["address"]+idx+5+rel
op=b[:n]
win=[]
for f in glob.glob("research/byte-windows/*.json")+["research/byte-windows.json"]:
    for w in json.load(open(f), object_pairs_hook=_strict_object_pairs_267_0104).get("windows",[]):
        if w.get("target")=="node115": win.append((w["start"],w["end"],w["component"],w["id"]))
win.sort(); ws=[w[0] for w in win]
def comp(va):
    i=bisect.bisect_right(ws,va)-1
    return win[i][2] if i>=0 and win[i][0]<=va<win[i][1] else "-"
def fde(va):
    return starts[bisect.bisect_right(starts,va)-1]
if sys.argv[1:2] == ["--rip"]:
    # every rel32 whose rip-relative target (end of field + disp) is SLOT; prints field VA, 3 bytes before, FDE
    slot = int(sys.argv[2], 16)
    for i in np.nonzero(tgt == slot)[0]:
        a = text["address"] + int(i) + 1
        print(hex(a), data[text["offset"] + int(i) - 2:text["offset"] + int(i) + 1].hex(), "fde", hex(fde(a)), comp(fde(a)))
    sys.exit(0)
targets=[int(a,16) for a in sys.argv[1:]]
for t in targets:
    m=np.nonzero(((op==0xe8)|(op==0xe9))&(tgt==t))[0]
    cs=sorted({(fde(text["address"]+int(i)),"call" if op[i]==0xe8 else "jmp") for i in m})
    pk=struct.pack("<Q",t); ptr=[]; p=data.find(pk)
    while p>=0 and len(ptr)<5: ptr.append(hex(p)); p=data.find(pk,p+1)
    print(hex(t),comp(t),"callers:",[(hex(c),k,comp(c)) for c,k in cs][:8],"ptrs:",ptr)
