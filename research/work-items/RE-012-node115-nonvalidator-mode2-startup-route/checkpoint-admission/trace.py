"""Bind the selected config result to the local status future. Static ELF only."""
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
for start in (0x2af45f0, 0x2adce40):
    end = bounds[start]
    print('FDE', hex(start), hex(end), 'file', hex(elf.off(start)),
          hashlib.sha256(elf.read(start, end-start)).hexdigest())
    code.update(v.decode(elf, start, end))
for lo, hi in [(0x2af46a0,0x2af470e),(0x2af474b,0x2af47ba),
               (0x2adce40,0x2adcea7),(0x2addc67,0x2addc7c),
               (0x2adddb8,0x2addddd),(0x2addf88,0x2addff1)]:
    for pc in sorted(a for a in code if lo <= a < hi):
        i = code[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)

if __name__ == '__main__':
    assert elf.table(0x603fc4,1) == [0x2adce92]
    call = code[0x2af46b4]
    assert elf.slot(v.rip_target(call,call.operands[0])) == ('relative',0x5644fd0)
    assert code[0x2af46ba].op_str == 'byte ptr [rsp + 0x330], 0x44'
    assert code[0x2af46c2].mnemonic == 'jne'
    assert code[0x2af470c].operands[0].imm == 0x2af474b
    assert code[0x2af4797].operands[0].imm == 0x2adce40
    # Track an arbitrary successful pointer and frame address through the first poll.
    def transfer(skip=None):
        frame, result = 0x100000, 0x200000
        regs = {'rsp':0, 'rbx':frame}
        mem = {0x338:result}
        for pc in (0x2af46c8,0x2af4762,0x2af476e,0x2af4772,0x2af4779,
                   0x2af4782,0x2af4791,0x2adce59,0x2adce99,0x2adcea0):
            if pc == 0x2adce99:
                regs["rax"] = elf.table(0x603fc4,1)[0]  # dispatch overwrites caller RAX
            if pc == skip:
                continue
            i = code[pc]
            dst, src = i.operands
            def address(op):
                return regs.get(i.reg_name(op.mem.base), -10000)+op.mem.disp
            if src.type == v.x86.X86_OP_MEM:
                value = address(src) if i.mnemonic == 'lea' else mem.get(address(src),-1)
            elif src.type == v.x86.X86_OP_IMM:
                value = src.imm
            else:
                value = regs.get(i.reg_name(src.reg),-1)
            if dst.type == v.x86.X86_OP_REG:
                name = i.reg_name(dst.reg)
                regs[name] = value + (regs.get(name, -1) if i.mnemonic == 'add' else 0)
            else:
                mem[address(dst)] = value
        child = frame+0x90
        return (mem.get(frame+0x40), mem.get(child+code[0x2adce6e].disp),
                mem.get(child+code[0x2addc67].disp), mem.get(child+code[0x2addf95].disp))
    expected = (0x200000,0,0x200010,0x200010)
    assert transfer() == expected
    print('config, state, guard, read', expected)
    for pc in (0x2af46c8,0x2af4762,0x2af476e,0x2af4772,0x2af4779,
               0x2af4782,0x2af4791,0x2adce59,0x2adce99,0x2adcea0):
        assert transfer(pc) != expected
        print('omitted',hex(pc),transfer(pc))
