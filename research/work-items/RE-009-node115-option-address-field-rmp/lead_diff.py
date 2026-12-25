"""Instruction diff of the best same-length body in a deps-wave probe build against one node 115 FDE.
Usage: lead_diff.py PACKET_DIR BUILD_DIR ADDRESS (run from the packet directory of that probe)"""
import sys,runpy
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
pk,build,addr=sys.argv[1],sys.argv[2],int(sys.argv[3],16)
g=runpy.run_path(pk+'/census.py',run_name='x')
g['functions'].__globals__['require']=lambda c,m: None if c else (_ for _ in ()).throw(ValueError(m))
data,text,loc,frames,shift=g['image']()
n=frames[addr]-addr; tgt=data[addr+shift:addr+shift+n]
best=None
for (body,rels),names in g['functions'](build).items():
    if len(body)!=n: continue
    try: r=g['compare'](body,tgt,g['fields'](rels))
    except ValueError: continue
    k=r['raw_equal_bytes']
    if not best or k>best[0]: best=(k,body,rels,sorted(names)[0][0])
k,body,rels,name=best; print(name,k)
md=Cs(CS_ARCH_X86,CS_MODE_64)
a=list(md.disasm(bytes(body),0)); b=list(md.disasm(bytes(tgt),addr))
for x,y in zip(a,b):
    if x.bytes!=y.bytes: print(hex(x.address),x.mnemonic,x.op_str,'|',y.mnemonic,y.op_str)
