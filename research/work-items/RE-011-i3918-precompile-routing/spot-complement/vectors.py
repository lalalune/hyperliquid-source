import capstone as cs
from itertools import product

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with open('artifacts/node/115/hl-node', 'rb') as f:
    f.seek(0x3c06980 - 4096)
    code = {i.address: i for i in md.disasm(f.read(0x1c6), 0x3c06980)}

def imm(pc):
    i = code[pc]
    assert i.operands[-1].type == cs.CS_OP_IMM
    return i.operands[-1].imm

limit = imm(0x3c06ac6)
assert limit == imm(0x3c06b03)
assert code[0x3c06acd].mnemonic == 'jbe' and imm(0x3c06acd) == 0x3c06af5
assert code[0x3c06af5].mnemonic == 'jne' and code[0x3c06b08].op_str == 'rax, r14'
assert [code[x].operands[1].mem.disp for x in (0x3c06a96, 0x3c06a9f)] == [24, 56]
for a,b,n,m,p in product(range(3), range(3), range(3), range(3),
                          [0,1,limit//2,limit-1,limit,limit+1,2**63,2**64-1]):
    # queried token zero, fixed singleton spot lists use indices 301 and 302
    t = a or b
    if not t:
        result = imm(0x3c06aa3), 0
    elif [0,n,m][t] != imm(0x3c06abb):
        result = imm(0x3c06af0), 0
    elif p > limit:
        result = imm(0x3c06acf), 0
    elif p == limit:
        result = imm(0x3c06af7), 0
    else:
        result = 300+t, limit-p
    print(a,b,n,m,p,*result)
