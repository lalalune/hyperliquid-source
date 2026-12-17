"""Static basic-block projection of the ready caller. No native execution."""
import hashlib
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v
sys.path.insert(0, str(root/'research/work-items/RE-012-node115-local-status-round'))
from projection import path
from bole_rate115 import Machine, HEAP_BASE, RAX, RBX, RBP, R15, load_image

im = load_image()
elf = v.Elf(im.blob)
print(v.DIGEST, v.capstone.__version__)
_, fdes, _ = v.fde_extents(im.blob)
bounds = {f['start']: f['end'] for f in fdes}
code = {}
from projection import F, SP, S, V, RSP, RSI
from bole_rate115 import RDI, R12
for start in (0x2ad7140,0x2360050,0x2486360,0x2cad810,0x2933eb0):
    end = bounds[start]
    print('FDE',hex(start),hex(end),'file',hex(elf.off(start)),
          hashlib.sha256(elf.read(start,end-start)).hexdigest())
    code.update(v.decode(elf,start,end))
for lo,hi in [(0x2ad718c,0x2ad71f5),(0x2360050,0x2360173),
              (0x2ad7770,0x2ad77a5),(0x2ad7a5e,0x2ad7a76),
              (0x2486360,0x2486437),(0x24864c7,0x248650a),(0x24865b0,0x24865ec),(0x2486718,0x248673e),(0x2cad856,0x2cad900),
              (0x2933ebb,0x2933f56),(0x2934034,0x293403b),
              (0x2ad7ac4,0x2ad7af7),(0x2ad7c98,0x2ad7cf2),
              (0x2adbcb6,0x2adbd0e)]:
    for pc in sorted(a for a in code if lo<=a<hi):
        i=code[pc]
        print(hex(pc),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
for pc,dst in [(0x2ad71ca,0x2360050),(0x2ad71f0,0x2ad7790),
               (0x2ad778b,0x2486360),(0x2ad7793,0x2cad810),
               (0x2cad8ae,0x2933eb0)]:
    assert code[pc].operands[0].imm==dst

def project(roots,words,patch):
    m=Machine(im,patch)
    r,w,g=m.regs,m.memory.write,m.memory.read
    r[RSP]=SP
    used=0
    out=[]
    for attempt in range(len(roots)+1):
        if attempt%len(roots)==0:
            for j,x in enumerate((len(roots),V,0,len(roots))):
                w(F+8*j,8,x)
            for j,x in enumerate(roots):
                w(V+4*j,4,x)
        r[RDI]=F
        pc=path(m,0x2cad856,0x2cad881,0x2cad910)
        if pc==0x2cad881:
            pc=0x2cad890
            while pc!=0x2cad8fc:
                path(m,pc,0x2cad8ae)
                from bole_rate115 import R13,R14
                saved={k:r[k] for k in [RBP,R12,R13,R14,R15,RBX]}
                w(SP,8,S)
                w(S+0x110,8,0)
                for j,x in enumerate(words[used:used+32]):
                    w(S+16+8*j,8,x)
                r[RSP]=SP-64
                path(m,0x2933ebb,0x293403b)
                used+=g(S+0x110,8)//2
                r[RSP]=SP
                # Restore callee-saved registers for the shuffle loop.
                for k,x in saved.items():
                    r[k]=x
                pc=path(m,0x2cad8b3,0x2cad890,0x2cad8fc)
        r[RBX]=F
        path(m,0x2ad7798,0x2ad7af7)
        out.append((g(F+0x50,4),used))
    return out
import random
rng=random.Random(3927)
cases=[]
for n in range(1,9):
    roots=[int.from_bytes(bytes([192,0,2,x]),'little') for x in [4,9,7,4,5,6,8,10][:n]]
    for prefix in [[0]*40,[2**64-1,0]*40,[1<<63]*40]+[[rng.getrandbits(64) for _ in range(80)] for _ in range(6)]:
        words=prefix+[0]*40
        rows=project(roots,words,{})
        assert sorted(x for x,_ in rows[:-1])==sorted(roots)
        cases.append((roots,words,rows))
        print('case',n,*words[:rows[-1][1]],'=',*(f'{ip}:{used}' for ip,used in rows))
for addr,new in [(0x2ad7af3,0x4a),(0x2cad8f9,0x02),(0x2cad8eb+3,0x7a),(0x2ad7ae6+3,0x20)]:
    print('patch',hex(addr),hex(elf.read(addr,1)[0]),hex(new),flush=True)
    changed=sum(project(a,b,{addr:new})!=c for a,b,c in cases if len(a)>=3)
    assert changed
    print('different',changed,'of',sum(len(a)>=3 for a,b,c in cases))
