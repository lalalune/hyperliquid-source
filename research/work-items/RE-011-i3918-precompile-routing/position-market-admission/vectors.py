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
assert imm(0x38beda4) == 100
magic, shift, stride, divisor = map(imm,[0x38bec1b,0x38bec28,0x38bec38,0x38bec58])
print(hex(magic), shift, stride, divisor)
with open(sys.argv[1],"w") as out:
    for slot, call, desc in [(0,0x38e139a,0x79f560),(1,0x38e44d2,0x79f980)]:
        assert imm(call)==0x38bebf0
        off = 0x646e4e0-8192+32*slot
        key = b[off:off+20]
        bits = int(b[desc+13:desc+15])
        print(key.hex(), bits)
        ids = [*range(65537),2**32-1,*[j*divisor+k for j in range(7,429497,101) for k in (-1,0,1)]]
        for asset in ids:
            group = asset*magic >> shift
            index = asset-group*divisor
            # Match the fixture by address, with different limits for each row.
            if asset >= 1<<bits:
                answer = "Invalid input"
            elif group<3 and index<{0:2,1296:0,2592:4}[group*stride]:
                answer = "external"
            else:
                answer = (prefix+str(asset).encode()+suffix).decode()
            print(key.hex(),asset,answer,file=out)
