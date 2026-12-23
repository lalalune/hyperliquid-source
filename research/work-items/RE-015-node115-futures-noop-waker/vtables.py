"""RE-015 / issue 3909: list every #115 .data.rel.ro vtable of the futures_task NOOP_WAKER_VTABLE shape.

A vtable qualifies when its four RELATIVE words are [clone, f, f, f], f is a single ret byte and clone is
'lea rax,[rip+vtable]; xor edx,edx; ret'. Static read of artifacts/node/115/hl-node only.
"""
from pathlib import Path
import struct
d=open(next(p for p in Path(__file__).resolve().parents if (p / "tools/fde_extents.py").exists()) / "artifacts/node/115/hl-node","rb").read()
off=0x6be8; n=0x163cc8//24
rel={}
for k in range(n):
    o,i,a=struct.unpack_from("<QQq",d,off+24*k); rel[o]=a
def b(v,l): return d[v-0x1000:v-0x1000+l] if v<0x63f3000 else None
for o,a in sorted(rel.items()):
    f=[rel.get(o+8*j) for j in range(4)]
    if None in f: continue
    if f[1]==f[2]==f[3] and b(f[1],1)==b"\xc3":
        c=b(f[0],10)
        if c and c[:3]==b"\x48\x8d\x05" and c[7:]==b"\x31\xd2\xc3":
            tgt=f[0]+7+struct.unpack_from("<i",c,3)[0]
            print(hex(o),hex(f[0]),hex(f[1]),"selfref" if tgt==o else hex(tgt))
