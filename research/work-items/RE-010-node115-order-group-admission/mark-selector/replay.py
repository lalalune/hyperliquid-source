"""Project static operands and table entries. No target execution."""
import capstone as cs
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
import struct
import subprocess
import sys

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #115", digest, cs.__version__, sys.version)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for a,b in [(0x517b85b,0x517b875),(0x517b897,0x517b913),(0x517ba3c,0x517ba66),
            (0x517babc,0x517bae0),(0x517bb18,0x517bb20),(0x517bb66,0x517bbe7),
            (0x517bcb1,0x517bcd9),(0x517bd9f,0x517be10),(0x517c012,0x517c022),
            (0x5aed7f0,0x5aed87b)]:
    for i in md.disasm(data[a-4096:b-4096],a):
        assert i.address == a
        print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)
        code[a] = i
        a += i.size
    assert a == b

def imm(a, name):
    i = code[a]
    assert i.mnemonic == name and i.operands[-1].type == cs.CS_OP_IMM
    return i.operands[-1].imm

assert imm(0x517bb70,"call") == 0x5aed7f0
assert imm(0x517be0b,"call") == 0x5b00f70
assert imm(0x517bb84,"jae") == 0x517c012
assert imm(0x5aed813,"jae") == 0x5aed837
assert imm(0x517bcbf,"jbe") == 0x517bd9f
assert code[0x517bda2].mnemonic == "cmova"
assert code[0x517bdae].mnemonic == "cmovbe"
lea = code[0x517bbc8]
table = lea.address + lea.size + lea.operands[1].mem.disp
assert table == 0x91d1ec
raw = data[table:table+20]
targets = [table+x for x in struct.unpack("<5i",raw)]
print(hex(table), raw.hex(), list(map(hex,targets)))
scale = imm(0x517b8f7,"imul")
mul = imm(0x5aed7f8,"movabs")
shift = 64 + imm(0x5aed808,"shr")
assert mul == imm(0x517b897,"movabs") and shift == 64+imm(0x517b8af,"shr")
# Reciprocal error times any u64 is less than one remainder unit.
assert 0 <= (mul*scale - (1<<shift)) * (2**64-1) < 1<<shift
stride = (1+code[0x517bb97].operands[1].mem.scale)<<imm(0x517bb9b,"shl")
off = code[0x517bba6].operands[1].mem.disp
marks = bytearray([0x31]) * 960000
for j in range(10000):
    struct.pack_into("<Q",marks,j*96+32,200+j)
cases = list(product([0,1,9999,10000,10001,19999,99899999,99900000,2**64-1],
                     [0,1,2,10000,2**64-1],[0,1,2,9999,10000],
                     [1,200,201,10199,2**32],[0,1,3],
                     [(x,2) for x in range(6)]+[(0,0),(100,1),(200,1)]))
inputs = b''.join(struct.pack("<5QBB",*c,*pair) for *c,pair in cases)
actual = subprocess.check_output([sys.argv[1]],input=inputs)
def reference(mult=mul, displacement=off, jump=targets, status=imm(0x517bccf,"mov"),
              step=stride, weight=imm(0x517bbdd,"mov"), inclusive=True):
    out = bytearray()
    for asset,n,length,price,lots,(selector,kind) in cases:
        dex = (asset*mult)>>shift
        local = asset-dex*scale
        result = bytearray([0xab])*112
        fields = bytearray(68)
        if dex >= n:
            tag = 0
        elif local >= length:
            tag = 1
        else:
            mark = struct.unpack_from("<Q",marks,local*step+displacement)[0]
            if kind != imm(0x517bbab,"cmp"):
                tag = 4
            elif selector >= len(jump):
                tag = 2
            elif jump[selector] == 0x517bccf:
                tag = 3
                struct.pack_into("<H",result,0,status)
            elif 100000000 <= lots*100000000 if inclusive else 100000000 < lots*100000000:
                tag = 6
                w = weight if jump[selector] == 0x517bbdd else imm(jump[selector],"mov")
                struct.pack_into("<5Q20s",fields,8,price if price>mark else mark,
                                 price,asset,lots,w,b'\x71'*20)
            else:
                tag = 5
            if tag >= 4:
                struct.pack_into("<Q",fields,0,mark)
        out.append(tag)
        out.extend(fields)
        out.extend(result)
    return out
assert actual == reference()
print("equal",len(cases),len(actual),Counter(actual[::181]))
for mutation in [dict(mult=mul-1),dict(displacement=off+1),dict(step=64),
                 dict(jump=targets[::-1]),dict(status=0x84),dict(weight=9),dict(inclusive=False)]:
    bad = reference(**mutation)
    assert bad != actual
    print("detected",mutation,sum(a!=b for a,b in zip(actual,bad)), "bytes differ")
