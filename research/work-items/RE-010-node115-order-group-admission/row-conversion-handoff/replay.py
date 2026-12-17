"""Static def-use for the five failure exits and consumer copy."""
import hashlib
from pathlib import Path

import capstone as cs
from capstone.x86_const import X86_OP_MEM, X86_OP_REG

data = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #115", sha, "Capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}


def record(first, end):
    for i in md.disasm(data[first-4096:end-4096], first):
        assert i.address == first
        code[first] = i
        print(hex(first), i.bytes.hex(), f"{i.mnemonic} {i.op_str}".rstrip())
        first += i.size
    assert first == end


for bounds in [(0x5565181, 0x5565196), (0x556555e, 0x55655e2),
               (0x55659cf, 0x5565a4d), (0x59316ff, 0x5931993),
               (0x5931b38, 0x5931bdb), (0x5931e42, 0x5931e54),
               (0x5931ec7, 0x5931f39), (0x593201c, 0x593202e),
               (0x5932056, 0x593206c), (0x593209d, 0x593212c),
               (0x593219c, 0x593228d)]:
    record(*bounds)

for va, op, n in [(0x5931708, 'cmp', 3), (0x5931717, 'imul', 56),
                  (0x593181e, 'add', 72), (0x5931822, 'add', 56),
                  (0x593183d, 'cmp', 2), (0x593183f, 'je', 0x59319c3),
                  (0x59318bc, 'call', 0x517b760), (0x5565190, 'jne', 0x556555e),
                  (0x55655ce, 'mov', 112), (0x55655dc, 'jne', 0x55659cf),
                  (0x5565a22, 'mov', 1), (0x5565a2f, 'mov', 1)]:
    assert (code[va].mnemonic, code[va].operands[-1].imm) == (op, n)
assert code[0x5931837].operands[1].mem.disp == 54


def reg(i, op):
    name = i.reg_name(op.reg)
    return {'eax': 'ax', 'ecx': 'cx', 'ebx': 'bx'}.get(name, name)


def transfers(start, end, memory, regs):
    while start < end:
        i = code[start]
        assert i.mnemonic in {'mov', 'movsd', 'movzx', 'movups', 'movaps',
                              'movdqu', 'movdqa'}
        dst, src = i.operands
        if src.type == X86_OP_MEM:
            assert not src.mem.index
            offset = src.mem.disp
            value = memory[i.reg_name(src.mem.base)][offset:offset+src.size]
        else:
            assert src.type == X86_OP_REG
            value = regs[reg(i, src)][:min(src.size, dst.size)]
        assert len(value) == min(src.size, dst.size) and None not in value
        if dst.type == X86_OP_MEM:
            assert not dst.mem.index and dst.size == len(value)
            offset = dst.mem.disp
            memory[i.reg_name(dst.mem.base)][offset:offset+dst.size] = value
        else:
            assert dst.type == X86_OP_REG
            regs[reg(i, dst)] = value
        start += i.size
    assert start == end


labels = list(range(112))
# Register bases are premises. Only data moves are followed. BX is live
# across any intervening allocator cleanup under the SysV x86-64 ABI.
for load, branch, first, end, base in [
        (0x593173c, 0x5931746, 0x593192c, 0x5931993, 'r15'),
        (0x59318c1, 0x59318cb, 0x5931b38, 0x5931bdb, 'rcx'),
        (0x5931e47, 0x5931e52, 0x5931ec7, 0x5931f34, 'r15'),
        (0x5932021, 0x593202c, 0x593209d, 0x593210a, 'r15'),
        (0x593205b, 0x5932066, 0x593219c, 0x5932209, 'r15')]:
    assert code[branch].mnemonic == 'jne' and code[branch].operands[0].imm == first
    assert code[load+code[load].size].operands[1].imm == 0x1a2
    stack = [None]*584
    stack[64:176] = labels
    output = [None]*112
    mem = {'rsp': stack, base: output}
    regs = {}
    transfers(load, load+code[load].size, mem, regs)
    if base == 'rcx':
        transfers(first, 0x5931b84, mem, regs)
        first = 0x5931b8c  # skip reload of output base
    transfers(first, end, mem, regs)
    if branch >= 0x5931e52:
        transfers(0x5932228, 0x593228d, mem, regs)
    assert output == labels
    caller = [None]*0x510
    caller[128:240] = output
    heap = [None]*112
    transfers(0x55659cf, 0x5565a22, {'rsp': caller, 'rax': heap}, {})
    assert heap == labels
    print(hex(branch), "helper -> output -> singleton", len(heap), "ordered bytes")
    for idx in range(112):
        damaged = heap.copy()
        damaged[idx] = None
        assert damaged != labels

row = [None]*72
transfers(0x59318d6, 0x5931903, {'rcx': labels[8:], 'r13': row}, {})
assert row == labels[8:80]
print("five failure paths, 560/560 dropped-byte controls, converted row labels", row)

# Independently perturb each consumer store destination by one byte.
# Re-decode altered instruction data only, never modify the artifact.
for va in [0x55659d7, 0x55659e3, 0x55659ef, 0x5565a13, 0x5565a17, 0x5565a1b]:
    original = code[va]
    damaged = bytearray(original.bytes)
    assert original.disp_size == 1
    damaged[original.disp_offset] -= 1
    code[va] = next(md.disasm(damaged, va))
    altered = [None]*112
    transfers(0x55659cf, 0x5565a22, {'rsp': caller, 'rax': altered}, {})
    assert altered != labels
    print("rejected consumer store displacement", hex(va), damaged.hex())
    code[va] = original
