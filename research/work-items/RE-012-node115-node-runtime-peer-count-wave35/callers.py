"""Direct call sites (E8 rel32) in the #115 .text that target each given address. Static scan; nothing runs."""
import sys,struct,subprocess,re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
B=open(ROOT / 'artifacts/node/115/hl-node','rb').read()
out=subprocess.run(['readelf','-SW',str(ROOT / 'artifacts/node/115/hl-node')],capture_output=True,text=True, check=True).stdout
m=[l for l in out.splitlines() if ' .text ' in l][0].replace('[ ','[').split()
va,off,size=int(m[3],16),int(m[4],16),int(m[5],16)
T=[int(a,16) for a in sys.argv[1:]]
for t in T:
    hits=[]
    for mm in re.finditer(b'\xe8',B[off:off+size]):
        i=mm.start(); r,=struct.unpack_from('<i',B,off+i+1)
        if va+i+5+r==t: hits.append(hex(va+i))
    print(hex(t),hits[:20])
