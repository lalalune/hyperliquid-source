"""Decode selected #115 call sites and result fields. No captured execution."""
from pathlib import Path
import capstone
import hashlib

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
print("capstone",capstone.__version__)
start, end = 0x38e06a0, 0x38e1051
body = data[start-4096:end-4096]
ops = {i.address:i for i in md.disasm(body, start)}
assert sum(i.size for i in ops.values()) == end-start
print("FDE",len(ops),len(body),hashlib.sha256(body).hexdigest())
def dest(i):
    assert i.mnemonic == "call"
    arg = i.operands[0]
    if arg.type == capstone.CS_OP_IMM:
        return arg.imm
    assert i.reg_name(arg.mem.base) == "rip"
    return i.address+i.size+arg.mem.disp

for pc, expected in [(0x38e0b6b,0x4553090),(0x38e0c10,0x64e5070),
                     (0x38e0c29,0x64e6e90),(0x38e0d0f,0x46de430)]:
    i = ops[pc]
    assert dest(i) == expected
    changed = bytearray(i.bytes)
    changed[-4] ^= 1
    assert dest(next(md.disasm(bytes(changed),pc))) != expected
    print(hex(pc),hex(expected),"displacement mutation rejected")
for pc,reg,off in [(0x38e0d9f,'r14',24),(0x38e0db0,'r12',56)]:
    i = ops[pc]
    a,b = i.operands
    assert i.mnemonic == 'mov' and i.reg_name(a.mem.base) == 'r15'
    assert a.size == 8 and a.mem.disp == off and i.reg_name(b.reg) == reg
    print(hex(pc),reg,off)
assert ops[0x38e0dfa].operands[1].imm == 3112
assert ops[0x38e0e09].mnemonic == 'jbe'
