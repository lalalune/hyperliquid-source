"""Check the two decimal inputs, independent fallback edges and argument stores."""
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v

image = v.TARGET.read_bytes()
assert hashlib.sha256(image).hexdigest() == v.DIGEST
print(v.DIGEST, 'capstone', v.capstone.__version__)
elf = v.Elf(image)
_, fdes, _ = v.fde_extents(image)
bounds = {f['start']: f['end'] for f in fdes}
code = {}
for start in (0x5961a30, 0x5a69e60):
    end = bounds[start]
    print('FDE', hex(start), hex(end), 'file', hex(elf.off(start)),
          hashlib.sha256(elf.read(start, end-start)).hexdigest())
    code.update(v.decode(elf, start, end))
for lo, hi in [(0x5961bb9,0x5961c48),(0x5a69f99,0x5a6a021),
               (0x5a6a059,0x5a6a0c8),(0x5a6a17d,0x5a6a303),
               (0x5a6a3e0,0x5a6a3e5),(0x5a6a41a,0x5a6a463),
               (0x5a6a484,0x5a6a4eb)]:
    for pc in sorted(a for a in code if lo <= a < hi):
        i = code[pc]
        print(hex(pc), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
for a, data in [(0x433785,b'\xc0\x07/active\0'),(0x93ae93,b'.jsonno local time lock files')]:
    assert elf.read(a,len(data)) == data
    print(hex(a),data.hex())
for pc, target in [(0x5a6a060,0x15623e0),(0x5a6a1f1,0x1502320),(0x5a6a45d,0x15d63c0)]:
    i = code[pc]
    slot = pc+i.size+i.operands[0].mem.disp
    assert elf.slot(slot) == ('relative',target)
    print(hex(pc),hex(slot),hex(target))
assert code[0x5a6a0a6].operands[0].imm == 0x5961a30
assert code[0x5a69fe9].operands[0].imm == 0x5a6a4c9
assert code[0x5a6a17d].operands[1].imm == 0
assert code[0x5a6a3e2].op_str == 'r12d, r12d'
assert code[0x5a6a3e2].mnemonic == 'xor'
assert code[0x5a6a4b2].operands[0].imm == 0x5a6a3e5
assert code[0x5a6a41f].operands[1].imm == 24
assert code[0x5a6a453].op_str == 'rdx, rax'

def fields(skip=None):
    reg = {'r12':'active'}
    for pc in sorted(a for a in code if 0x5a6a41a <= a <= 0x5a6a449 and a != skip):
        i = code[pc]
        if i.mnemonic not in ('mov','movzx'):
            continue
        dst, src = i.operands
        if dst.type == v.capstone.CS_OP_REG and src.type == v.capstone.CS_OP_MEM:
            reg[i.reg_name(dst.reg)] = {7:'kind',0x14:'chain',0xa0:'last'}[src.mem.disp]
        if dst.type == v.capstone.CS_OP_MEM:
            assert i.reg_name(dst.mem.base) == 'rax'
            name = {'cl':'ecx','bpl':'ebp'}.get(i.reg_name(src.reg),i.reg_name(src.reg))
            reg[dst.mem.disp,dst.size] = reg.get(name)
    return {k:x for k,x in reg.items() if isinstance(k,tuple)}

print('record', fields())
assert fields() == {(0,8):'last',(8,8):'active',(16,1):'chain',(17,1):'kind'}
for pc in (0x5a6a41a,0x5a6a433,0x5a6a43b,0x5a6a43e,0x5a6a442,0x5a6a446,0x5a6a449):
    print('omitted',hex(pc),fields(pc))
    assert fields(pc) != fields()

# Evaluate the decoded addressing mode against a deliberately unordered vector.
m = code[0x5a69fef].operands[1].mem
assert (code[0x5a69fef].reg_name(m.base),code[0x5a69fef].reg_name(m.index)) == ('r12','rbx')
values = [9,2,9,1]
offset = len(values)*m.scale + m.disp
assert offset == 24 and values[offset//8] == 1
print(values, 'offset',offset,'selected',values[offset//8])
# Decimal acceptance oracle using the immediate operands and unbounded integers.
def active(data):
    if data[:1] == bytes([code[0x5a6a250].operands[1].imm]):
        data = data[1:]
    if not data:
        return 0
    checked = len(data) >= code[0x5a6a266].operands[1].imm
    radix = code[0x5a6a2cf].operands[1].imm
    limit = code[0x5a6a2e4 if checked else 0x5a6a287].operands[1].imm
    add = code[0x5a6a2e1 if checked else 0x5a6a284].operands[1].imm
    value = 0
    for byte in data:
        digit = (byte + add) & 0xffffffff
        if digit >= limit + (not checked):
            return 0
        value = radix*value + digit
        if checked and value >= 1<<64:
            return 0
    return value

for data, expected in [(b'',0),(b'+',0),(b'-1',0),(b' 3',0),(b'0000000000000000000017',17),
                       (b'18446744073709551615',2**64-1),(b'18446744073709551616',0),
                       (b'184467440737095516150',0),(b'3\n',0),(b'++4',0),
                       (b'+18446744073709551615',2**64-1),(b'17\n',0)]:
    print(data,active(data))
    assert active(data) == expected
