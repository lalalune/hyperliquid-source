"""Static provenance for 72 separate input bytes through both pass-two paths."""
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_REG, CS_OP_MEM

image = Path("artifacts/node/115/hl-node").read_bytes()
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True


def trace(tree, corrupt=False):
    # Byte labels 0..7 identify the key. 8..71 identify the row.
    memory = {}
    regs = {"rsp": 0x10000, "rbp": 0x100b8, "r14": 0x100e0, "r15": 0x100a0}
    base = 0x20000
    index = 3
    if tree:
        regs.update(rcx=base, rdx=index)
        key = base + 0x2c8 + index*8
        row = base + 64*index
    else:
        regs.update(rdx=base, rcx=index)
        key = base + 72*index
        row = key + 8
    for i in range(8):
        memory[key+i] = i
    for i in range(64):
        memory[row+i] = 8+i

    def moves(start, end):
        data = image[start-4096:end-4096]
        for ins in decoder.disasm(data, start):
            def address(op):
                m = op.mem
                offset = regs[ins.reg_name(m.index)] * m.scale if m.index else 0
                return regs[ins.reg_name(m.base)] + m.disp + offset

            dst, src = ins.operands
            name = ins.reg_name(dst.reg) if dst.type == CS_OP_REG else None
            if ins.mnemonic == 'lea':
                regs[name] = address(src)
                continue
            if ins.mnemonic == 'shl':
                regs[name] <<= src.imm
                continue
            assert ins.mnemonic in ('mov', 'movups', 'movaps')
            assert dst.size == src.size
            if src.type == CS_OP_MEM:
                addr = address(src)
                if corrupt and ins.address == 0x42063dc:
                    addr -= 8
                value = tuple(memory[addr+i] for i in range(src.size))
            else:
                value = regs[ins.reg_name(src.reg)]
            if name:
                regs[name] = value
            else:
                addr = address(dst)
                for i, label in enumerate(value):
                    memory[addr+i] = label
        assert ins.address + ins.size == end

    moves(*( (0x4206422, 0x420646c) if tree else (0x42063a2, 0x42063e9) ))
    regs["rbx"] = 0x30000
    moves(0x4206480, 0x42064cc)
    assert regs["r12"] == tuple(range(24, 32))
    assert regs["rsi"] == 0x30000
    assert regs["rdx"] == tuple(range(8))
    return regs["rdx"] + tuple(memory[regs["rcx"]+i] for i in range(64))


for tree in [False, True]:
    result = trace(tree)
    print("tree" if tree else "ring", "key and row labels at 0x42064cc", result)
    assert result == tuple(range(72))
bad = trace(False, True)
assert bad[:-8] == result[:-8] and bad[-8:] != result[-8:]
print("Rejected shifted tail", bad[-8:])
