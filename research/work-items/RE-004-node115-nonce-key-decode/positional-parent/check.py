import capstone
import json
import sys
from collections import Counter

data = open(sys.argv[1], 'rb').read()
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
ins = {}
for line in open('work/outer-fdes'):
    print(line.strip())
    a, z = [int(x, 16) for x in line.split('pc=')[1].split('..')]
    for i in cs.disasm(data[a-4096:z-4096], a):
        ins[i.address] = i
        if a == 0x1d77cf0 or any(lo <= i.address < hi for lo, hi in [
            (0x1ed1180,0x1ed1227),(0x1ed19ff,0x1ed1a73),(0x1ed1ae7,0x1ed1be4),
            (0x1ed20d2,0x1ed2106),(0x1ed210b,0x1ed2136),(0x1ed219f,0x1ed21e5),
            (0x1ed22b0,0x1ed2392),(0x1ed25ca,0x1ed261c),(0x1ed279c,0x1ed27bc),
            (0x1ed2de1,0x1ed2e1f),(0x1ed2e69,0x1ed2efc),(0x1ed2f70,0x1ed2faa),
            (0x1ed30e2,0x1ed312a),(0x1ed32d9,0x1ed3304)]):
            print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).strip())
    assert i.address + i.size == z

def imm(a, op):
    i = ins[a]
    assert i.mnemonic == op and i.operands[-1].type == capstone.CS_OP_IMM
    return i.operands[-1].imm

assert imm(0x1ed1221,'je') == 0x1ed19ff
assert imm(0x1ed1a08,'jne') == 0x1ed1a21
assert imm(0x1ed1a10,'je') == 0x1ed389a
assert ins[0x1ed1a16].mnemonic == 'dec'
assert imm(0x1ed1a1b,'je') == 0x1ed32eb
assert imm(0x1ed32eb,'mov') == 24
assert imm(0x1ed1b63,'call') == 0x1d77cf0
assert imm(0x1ed3125,'jmp') == imm(0x1ed27b7,'jmp') == 0x1ed1b47
assert imm(0x1ed1ba3,'jne') == 0x1ed1bc6
assert imm(0x1ed1bc9,'jne') == 0x1ed210b
assert imm(0x1ed1bb3,'je') == 0x1ed20e2
assert ins[0x1ed20ec].op_str == 'r15, r14'
assert imm(0x1ed25da,'call') == imm(0x1ed25fa,'call') == 0x2cf1300
assert ins[0x1ed25d8].op_str == 'edi, edi' and imm(0x1ed25f5,'mov') == 2
slots = [(0x1ed1aef,0x1ed25ca,0x1ed1b05),(0x1ed21a7,0x1ed22b0,0x1ed21bd),
         (0x1ed2354,0x1ed25e7,0x1ed236a),(0x1ed2a45,0x1ed2d80,0x1ed2a5b),
         (0x1ed2e71,0x1ed2f70,0x1ed2e87)]
for k,(branch, absent, call) in enumerate(slots):
    assert imm(branch,'jne') == absent
    target = imm(call,'call')
    named = [a for a,i in ins.items() if 0x1ed12db < a < 0x1ed19ff
             and i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM
             and i.operands[0].imm == target]
    assert len(named) == 1
    print('slot',k,'absence',hex(absent),'callee',hex(target),
          'named xref',hex(named[0]),ins[named[0]].bytes.hex())
assert imm(0x1ed2f77,'call') == imm(0x1ed2d87,'call')
assert imm(0x1ed2ef7,'jmp') == 0x1ed2f93
rows = open('work/parent-tags').read().splitlines()
expected = ['M','L 0','L 01','7 012','a 012','c 0124','0 0','1 01','2 012','4 0124']
# The second lookahead sees the end again after the second slot defaults.
assert len(rows) == 12
for row, want in zip(rows,expected):
    print(row.rstrip())
    assert row.split(' ',1)[1].rstrip() == want

mask = imm(0x1d77d0e,'movabs')
comma = imm(0x1d77d53,'cmp')
end = imm(0x1d77d9e,'cmp')
assert imm(0x1d77db4,'cmp') == end
assert [imm(a,'mov') for a in (0x1d77d3e,0x1d77db9,0x1d77dce)] == [2,21,22]

def close(k, mutate):
    x = [k>>8,k&255,end]
    j = 0
    while mask>>x[j]&1:
        j += 1
    if x[j] == end:
        return format(12+j,'x')
    if x[j] != comma or mutate:
        return 'X'
    j += 1
    while mask>>x[j]&1:
        j += 1
    return 'T' if x[j] == end else 'X'

def depth(k, mutate):
    mode, left = divmod(k,256)
    if mode == 0:
        if left == 0:
            return 'Z'
        left -= 1
        if not left:
            return 'D'
        if left == 1 and not mutate:
            return 'N'
    return 'c'

for row, oracle in zip(rows[-2:], (close,depth)):
    assert len(row) == 65536
    for mutate in (False,True):
        bad = sum(tag != oracle(k,mutate) for k,tag in enumerate(row))
        print(json.dumps(dict(check=oracle.__name__,mutation=mutate,cases=len(row),
                              counts=Counter(row),differences=bad)))
        assert bool(bad) == mutate
