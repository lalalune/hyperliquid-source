"""Static ELF observations, no target execution."""
from pathlib import Path
import sys, platform, hashlib
import capstone
sys.path.insert(0, 'research/work-items/RE-014-tree-next-115')
from elfview import View

v = View('artifacts/node/115/hl-node')
digest = hashlib.sha256(v.b).hexdigest()
assert __debug__ and digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest, platform.python_version(), capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ops = {}

def inspect(start, calls):
    lo, hi = v.fde(start)
    assert lo == start
    data = v.read(lo, hi-lo)
    print('FDE', hex(lo), hex(hi), hashlib.sha256(data).hexdigest())
    actual = []
    for i in md.disasm(data, lo):
        ops[i.address] = i
        print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
        if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM:
            actual.append(i.operands[0].imm)
    assert i.address + i.size == hi
    if calls is not None:
        assert actual == calls, list(map(hex, actual))

if __name__ == '__main__':
    integer = 0x5822b90
    signature = 0x5967f70
    inspect(0x5967290, None)
    assert ops[0x5967452].op_str == '0x4de6670'
    inspect(0x4de6670, [0x5200810, 0x58267a0])
    inspect(0x5200810, [integer, 0x58223a0, 0x542c7d0])
    inspect(0x58223a0, [])
    inspect(0x542c7d0, [integer, signature])
    inspect(0x58267a0, [integer, integer, signature])
    inspect(signature, [integer]*8)
    inspect(integer, [])
    assert ops[0x5826892].op_str == ops[0x58223aa].op_str == 'rax, 0x14'
    assert ops[0x5968062].mnemonic == 'inc'
    assert ops[0x5826899].op_str == 'rdx, qword ptr [rbp + 0x18]'
    assert ops[0x5822b91].operands[1].imm == 251
    assert ops[0x5822bb6].operands[1].imm == 65536
    assert ops[0x5822be5].operands[1].imm == 32
    assert [ops[p].operands[1].imm for p in (0x5822bd5,0x5822c01,0x5822c27)] == [3,5,9]
