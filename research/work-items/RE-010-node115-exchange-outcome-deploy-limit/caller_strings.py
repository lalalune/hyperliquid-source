#!/usr/bin/env python3
"""Print direct calls and printable .rodata literals referenced by node 115 FDEs given as START:SIZE (static read)."""
import subprocess,sys,re,struct
b=open('artifacts/node/115/hl-node','rb').read()
phoff,=struct.unpack_from('<Q',b,0x20);n,=struct.unpack_from('<H',b,0x38)
segs=[struct.unpack_from('<IIQQQQQQ',b,phoff+i*56) for i in range(n)]
def rd(va,k):
    for t,fl,off,v,pa,fs,ms,al in segs:
        if t==1 and v<=va<v+fs: return b[off+va-v:off+va-v+k]
    return b''
for a in sys.argv[1:]:
    s,n=a.split(':'); s=int(s,16); n=int(n)
    out=subprocess.run(['objdump','-d','--no-show-raw-insn','--start-address=%d'%s,'--stop-address=%d'%(s+n),'artifacts/node/115/hl-node'],capture_output=True,text=True).stdout
    calls=re.findall(r'call\s+([0-9a-f]+) ',out); jmps=re.findall(r'jmp\s+([0-9a-f]+) <',out)
    leas=re.findall(r'# ([0-9a-f]+) <',out)
    strs=[]
    for l in set(leas):
        x=rd(int(l,16),40)
        if x and all(32<=c<127 for c in x[:4]): strs.append(x[:40].split(b'\0')[0][:40])
    tail=[hex(int(j,16)) for j in jmps if not (s<=int(j,16)<s+n)]
    print(hex(s),n,'calls',sorted(set(calls)),'tailjmp',tail,'strs',strs[:6])
