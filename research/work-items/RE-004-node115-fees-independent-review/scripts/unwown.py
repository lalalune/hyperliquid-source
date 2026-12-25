"Compare the CFA program and LSDA recorded in the packets of six fees windows with the node's own bytes."
import sys,json,struct
sys.path.insert(0,'work/r')
from elfown import Elf
E=Elf(); F={f[0]:f for f in E.fdes()}; W='research/work-items/'
def u32(a): return struct.unpack('<I',E.rd(a,4))[0]
bad=0
for p in ('RE-002-node115-state-rmp-records','RE-004-node115-pretty-rate-records','RE-004-node115-fees-schedule-cancel-core','RE-004-node115-fees-solvency-leaf'):
    for m in json.load(open(W+p+'/records.json'))['models']:
        a=int(m['address'],16)
        if a not in (0x28b6790,0x28b87e0,0x2c2cb40,0x3876290,0x3c1c2d0,0x3c1d830): continue
        s,e,fde,cie,lsda=F[a]; b=E.rd(fde,u32(fde)+4); want=bytes.fromhex(m['cfi']); L=bytes.fromhex(m['lsda'])
        i=b.find(want); tail=b[i+len(want):] if i>=0 else None
        # the program starts after pc begin, range and the augmentation data, and only DW_CFA_nop follows it
        c=i==4+4+4+4+1+b[16] and set(tail)<={0}; l=(lsda is None and not L) or (lsda is not None and E.rd(lsda,len(L))==L)
        bad+=not(c and l); print(hex(a),p,'cfa',c,'lsda',l,len(L))
print('different',bad)
