from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import sys

assert __debug__
b = Path('artifacts/node/115/hl-node').read_bytes()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
def ins(v):
    return next(cs.disasm(b[v-4096:v-4096+15], v))

def imm(v):
    op = ins(v).operands[-1]
    assert op.type == 2
    return op.imm

def disp(v):
    return ins(v).operands[-1].mem.disp

for v, dest in [(0x7d7b94,0x46de4ca),(0x7d8c1c,0x46f289a)]:
    raw = b[v+400:v+404]
    assert v+int.from_bytes(raw,'little',signed=True)==dest
    print(hex(v+400),raw.hex(),hex(dest))
p = 0x46f28c4+disp(0x46f28bd)
prefix = b[p+1:p+1+b[p]]
p += 1+len(prefix)
assert b[p]==192
suffix = b[p+2:p+2+b[p+1]]
print(prefix,suffix)
with open(sys.argv[1],'w') as out:
    for i,v,load in [(7,0x38e76f0,0x38e79bf),(8,0x38e8e40,0x38e910f)]:
        off = 0x646e4e0-8192+i*32
        key = b[off:off+20]
        assert imm(v+0x75)==0x3896ec0
        assert imm(v+0x2e8+(i==7))==100
        magic,shift,stride,divisor = map(imm,[v+0x146,v+0x14f,v+0x159,v+0x270])
        lane = disp(load)
        print(key.hex(),hex(magic),shift,stride,divisor,lane)
        ids = [*range(30002), 2**32-1, *[j*10000+k for j in range(4,429497,73) for k in (-1,0,1)]]
        for asset in ids:
            group = asset*magic >> shift
            index = asset-group*divisor
            error = (prefix+str(asset).encode()+suffix).decode()
            pos = 0x2000+group*stride+96*index+lane
            # Synthetic lengths at +16 are 2, 0, 4. Each group has separate rows.
            if group<3 and index<[2,0,4][group]:
                answer = str(int.from_bytes(bytes((pos+k)%251 for k in range(8)),'little'))
            else:
                answer = error
            print(key.hex(),asset,answer,file=out)
