from itertools import product
import capstone as cs

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with open('artifacts/node/115/hl-node','rb') as f:
    def ins(pc):
        f.seek(pc - 4096)
        return next(md.disasm(f.read(15),pc))
    def imm(pc):
        op = ins(pc).operands[-1]
        assert op.type == cs.CS_OP_IMM
        return op.imm
    full = imm(0x3c06b03)
    weight = imm(0x3dd6a74)
    assert weight == imm(0x3dd6d20)
    assert ins(0x3c4aba2).mnemonic == 'cmova'
    assert ins(0x3c4abc3).mnemonic == 'cmovb'
    assert ins(0x469f7ad).op_str.endswith('r13')
    assert ins(0x469f7b1).op_str.endswith('r15')
    assert imm(0x3c11791) == imm(0x3c1175f) == 0x3c11847
    assert imm(0x3c11816) == 0x452aec0
    assert ins(0x452afe8).mnemonic == 'shr'

def median(items):
    items.sort()
    k = len(items)//2
    return (items[k]+items[len(items)-1-k])//2

def value(i,x,y):
    a,b,c = x
    d,e,f = y
    fallback = median([abs(v) for v in (a,b) if v]+[c]) or c
    if any(abs(v)>=full for v in y) or (i==0 and not c):
        return fallback
    left = [abs(a)] + ([full-abs(e)] if e else [])
    right = ([abs(b)] if b else []) + ([full-abs(d)] if d else [])
    votes = [max(left)]*weight + ([min(right)]*weight if right else [])
    return median([v for v in votes if v] + [c,full-f]) or fallback

for i,a,b,c,d,e,f in product(range(2),[0,-2,87,-full],[0,1,-95,full+1],
        [0,1,77,full,2**64-1],[0,-1,1-full,-full,-2**63],
        [0,full-36,full-1,full,full+1],[0,full-53,full-1,full,2**64-1]):
    x,y = (a,b,c),(d,e,f)
    print(i,*x,*y,value(i,x,y))
