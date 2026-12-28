"""Direct rel32 call/jmp sites in #115 .text that reach each hex address given (run from the repository root)."""
import sys,struct,subprocess,re
B='artifacts/node/115/hl-node'
data=open(B,'rb').read()
out=subprocess.run(['readelf','-SW',B],capture_output=True,text=True, check=True).stdout
m=[l for l in out.splitlines() if ' .text ' in l][0].split()
i=m.index('.text'); va=int(m[i+2],16); off=int(m[i+3],16); sz=int(m[i+4],16)
code=data[off:off+sz]
T=set(int(a,16) for a in sys.argv[1:])
res={t:[] for t in T}
for op in (b'\xe8',b'\xe9'):
    at=code.find(op)
    while at!=-1:
        t=va+at+5+struct.unpack_from('<i',code,at+1)[0]
        if t in T: res[t].append(hex(va+at))
        at=code.find(op,at+1)
for t in res: print(hex(t),res[t][:20])
