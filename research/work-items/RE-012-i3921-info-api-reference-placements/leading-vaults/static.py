"""Read only file bytes, reconstruct the two SIMD predicates on synthetic rows."""
import hashlib, json, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

assert __debug__
raw = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
log = lambda *args: print(*args, file=sys.stderr)
log("RE-012 #3921 #115", digest)
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
frames = {int(l.split()[0],16):l for l in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]}
def trace(start, *ranges):
    line = frames[start]
    log(line)
    stop = int(line.split()[1],16)
    code = list(cs.disasm(raw[start-4096:stop-4096],start))
    assert code[-1].address + code[-1].size == stop
    for i in code:
        if any(a <= i.address < b for a,b in ranges):
            log(hex(i.address),i.bytes.hex(),i.mnemonic + (" "+i.op_str if i.op_str else ""))
    return {i.address:i for i in code}

guard = trace(0x2a55b20,(0x2a55c45,0x2a55c6d),(0x2a55ebc,0x2a55ed3),(0x2a56177,0x2a5617c))
c = trace(0x23703e0,(0x2370434,0x23704f1),(0x2370660,0x23706ff),(0x2370785,0x23707c9))
wrapper = trace(0x2efa530,(0x2efa581,0x2efa586))
array = trace(0x2eb4cf0,(0x2eb4d17,0x2eb4d80),(0x2eb4db5,0x2eb4db9))
obj = trace(0x2ed8b10,(0x2ed8b2c,0x2ed8b86),(0x2ed8bac,0x2ed8bbd))
for m,site,target in [(guard,0x2a55ece,0x23703e0),(guard,0x2a56177,0x23703e0),
                      (wrapper,0x2efa581,0x2eb4cf0),(array,0x2eb4d31,0x2ed8b10),
                      (array,0x2eb4d76,0x2ed8b10),(obj,0x2ed8b5c,0x2ec45d0),
                      (obj,0x2ed8b81,0x2ebc990)]:
    assert m[site].mnemonic == 'call' and m[site].operands[0].imm == target
def field(site,size):
    i = obj[site]
    p = site+i.size+i.operands[1].mem.disp
    value = raw[p:p+obj[size].operands[1].imm].decode()
    log(hex(p),value)
    return value
addr,name = field(0x2ed8b4b,0x2ed8b57),field(0x2ed8b6d,0x2ed8b79)
def select(base, row, invert=None):
    i = [c[a] for a in sorted(c) if base <= a < base+65]
    assert [x.mnemonic for x in i] == ['movdqu','movdqu','pcmpeqb','movd','movd','pcmpeqb','pand','pmovmskb','cmp','jne','cmp','jne']
    def offset(k,j=1):
        return i[k].operands[j].mem.disp
    a,b = offset(0),offset(3)
    head = row[a:a+16]
    tail = row[b:b+4]+bytes(12)
    mask = sum((x == y == 0) << k for k,(x,y) in enumerate(zip(head,tail)))
    return ((mask == i[8].operands[1].imm) ^ (invert == 9)) and (
        (row[offset(10,0)] == i[10].operands[1].imm) ^ (invert == 11))
out = []
for j in range(25):
    print(j,200,json.dumps(out,ensure_ascii=False,separators=(',',':'), sort_keys=True))
    if j == 24: break
    row = bytearray(184)
    if j < 20: row[160+j] = 1
    row[180] = int(j == 20)
    for start in [0x2370468,0x237067c]:
        assert select(start,row) == (j >= 21)
        if j == 21:
            for branch in [9,11]:
                assert not select(start,row,branch)
                log("inverted branch rejected",hex(start),branch)
    if select(0x2370468,row):
        out.append({addr:'0x'+bytes([255-j]*20).hex(),name:{21:'A\n"雪\b',22:''}.get(j,'test')})
print('invalid 422\ninvalid 422')
