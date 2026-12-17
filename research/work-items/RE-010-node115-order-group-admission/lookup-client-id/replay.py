"""Compare independent Rust images with static operands and vector dataflow."""
import hashlib
import itertools
import subprocess
import sys
from pathlib import Path
import capstone as cs

data = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #115", sha, cs.__version__, sys.version, flush=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for start, end in [(0x517b776,0x517b79b),(0x517b83c,0x517b856),
                   (0x517b8ec,0x517b8f1),(0x517bab2,0x517bab7),
                   (0x517bb0b,0x517bb75),(0x517bca7,0x517bcb1),
                   (0x517bf81,0x517bfd7)]:
    for i in md.disasm(data[start-4096:end-4096],start):
        assert i.address == start
        code[start] = i
        print(hex(start),i.bytes.hex(),i.mnemonic,i.op_str)
        start += i.size
    assert start == end

def operand(addr, name):
    i = code[addr]
    assert i.mnemonic == name
    return i.operands[-1]

slot = operand(0x517bb0b,'lea').mem.disp
assert operand(0x517bb28,'call').imm == 0x5aed4a0
assert operand(0x517bb34,'jne').imm == 0x517bf81
assert operand(0x517bb42,'jne').imm == 0x517bb66
assert operand(0x517bb60,'je').imm == 0x517bca7
assert operand(0x517bb70,'call').imm == 0x5aed7f0
assert operand(0x517bcac,'jmp').imm == operand(0x517bfd2,'jmp').imm == 0x517b83c
assert [code[a].mnemonic for a in (0x517bb4f,0x517bb53,0x517bb57)] == ['pxor','pcmpeqb','pmovmskb']
assert code[0x517bb49].operands[0].mem.disp == slot
assert code[0x517bb2d].operands[0].mem.disp == slot
assert code[0x517bb2d].operands[0].size == 2
flag = operand(0x517b796,'movzx').mem.disp
offset = operand(0x517bb3a,'add').imm
width = operand(0x517bb44,'movdqu').size
success = operand(0x517bb2d,'cmp').imm
present = operand(0x517bb3e,'cmp').imm
mask = operand(0x517bb5b,'cmp').imm
local = operand(0x517bca7,'mov').imm.to_bytes(code[0x517bca7].operands[0].size,'little')

def projection(change=None):
    regs, labels = {}, [-1]*112
    for va,i in code.items():
        if 0x517bf81 <= va < 0x517bfd2:
            if va == change:
                raw = bytearray(i.bytes)
                raw[-1] ^= 1
                i, = md.disasm(bytes(raw),va)
            assert i.mnemonic in ('movaps','movdqa')
            a,b = i.operands
            assert a.size == b.size == 16
            if a.type == cs.CS_OP_REG:
                assert i.reg_name(b.mem.base) == 'rsp'
                begin = b.mem.disp-slot
                regs[a.reg] = range(begin,begin+16)
            else:
                assert i.reg_name(a.mem.base) == 'rbx'
                labels[a.mem.disp:a.mem.disp+16] = regs[b.reg]
    return labels

labels = projection()
assert labels == list(range(112))
for addr in (0x517bf89,0x517bf95,0x517bfa1,0x517bfc1,0x517bfc5,0x517bfc9):
    assert projection(addr) != labels

cases, expected = bytearray(), bytearray()
counts = [0]*3
for status,tag,lane in itertools.product([0,0xa2,0x1a2,0x2a2,0xffff], [0,1,2,255],range(18)):
    row = bytearray([0xed]*56)
    row[36] = tag
    row[37:53] = bytes(16) if lane < 17 else bytes(range(16))
    if lane < 16:
        row[37+lane] = 128
    helper = status.to_bytes(2,'little') + bytes(range(2,112))
    dest = bytes(range(112,224))
    cases.extend(row+helper+dest)
    vector = row[offset:offset+width]
    bits = sum((v == 0)<<j for j,v in enumerate(vector))
    if status != success:
        route, out = 0, bytes(helper[j] for j in labels)
    elif tag == present and bits == mask:
        route, out = 1, local+dest[len(local):]
    else:
        route, out = 2, vector+helper[width:] if tag == present else helper
    counts[route] += 1
    expected.append(route == 2)
    expected.extend(out)
actual = subprocess.check_output([sys.argv[1]],input=cases)
assert actual == expected
print("forward/local/continue",counts,"exact",len(actual),"bytes",hashlib.sha256(actual).hexdigest(),
      "six store displacement corruptions detected")
