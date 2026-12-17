"""Static integer dataflow on synthetic fields. No native code loading."""
import hashlib
import platform
import struct
from pathlib import Path

import capstone as cs

elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, platform.python_version(), cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
mask = 2**64-1


def decode(start, end, verbose):
    pc = start
    for i in md.disasm(elf[start-4096:end-4096], start):
        assert i.address == pc
        if verbose:
            print(hex(pc), i.bytes.hex(), i.mnemonic, *i.op_str.split())
        pc += i.size
        args = []
        for o in i.operands:
            if o.type == cs.CS_OP_IMM:
                arg = o.imm
            elif o.type == cs.CS_OP_REG:
                arg = i.reg_name(o.reg)
            else:
                m = o.mem
                arg = (i.reg_name(m.base), i.reg_name(m.index), m.scale, m.disp)
            args.append((arg, o.size))
        ops[i.address] = (pc, i.mnemonic, args)
    assert pc == end
    print('decoded', hex(start), end-start, hashlib.sha256(elf[start-4096:end-4096]).hexdigest())


def run(pc, stop, regs, mem, visits):
    # Only the integer operations used on the selected paths. Memory
    # consists of word starts supplied by fixtures or written by stores.
    def reg(name):
        return {'al':'rax', 'eax':'rax', 'ecx':'rcx', 'edx':'rdx', 'esi':'rsi',
                'edi':'rdi', 'ebx':'rbx', 'r13d':'r13', 'r15d':'r15',
                'r9d':'r9', 'r8d':'r8'}.get(name, name)

    def addr(m):
        base, index, scale, disp = m
        return (regs[base] + (regs[index]*scale if index else 0) + disp) & mask

    def read(item):
        a, size = item
        x = a if isinstance(a, int) else regs[reg(a)] if isinstance(a, str) else mem[addr(a)]
        return x & ((1 << (size*8))-1)

    carry = zero = None
    for _ in range(1000):
        if pc == stop:
            return
        visits.add(pc)
        nxt, op, args = ops[pc]
        regs['rip'] = nxt
        pc = nxt
        if op == 'ret':
            assert stop is None
            return
        if op == 'nop' or op == 'xchg' and args[0] == args[1]:
            continue
        if op == 'call':
            assert read(args[0]) == 0x4524e40
            carry = zero = None
            continue
        if op.startswith(('j','cmov','set')):
            cc = op.removeprefix('j').removeprefix('cmov').removeprefix('set')
            cond = {'mp':True,'e':zero,'ne':not zero,'b':carry,'ae':not carry,
                    'a':not carry and not zero,'be':carry or zero}[cc]
            if cc != 'mp':
                assert zero is not None and carry is not None
            if op.startswith('j'):
                if cond:
                    pc = read(args[0])
                continue
            if op.startswith('set'):
                result = int(cond)
            elif cond:
                result = read(args[1])
            else:
                continue
        elif op in ('mov','movzx','movabs'):
            result = read(args[1])
        elif op == 'lea':
            result = addr(args[1][0])
        elif op == 'imul':
            result = read(args[1])*read(args[2])
            carry = zero = None
        else:
            width = 1 << (args[0][1]*8)
            if op == 'xor' and args[0] == args[1]:
                result = 0
            else:
                a, b = map(read,args)
                if op in ('cmp','sub','sbb'):
                    result = a-b-(int(carry) if op == 'sbb' else 0)
                elif op in ('add','adc'):
                    result = a+b+(int(carry) if op == 'adc' else 0)
                elif op == 'test':
                    result = a & b
                elif op == 'shr':
                    result = a >> b
                else:
                    raise ValueError((hex(nxt),op))
            carry = result < 0 or result >= width
            zero = result % width == 0
            if op in ('cmp','test'):
                continue
        dest, size = args[0]
        result %= 1 << (size*8)
        if isinstance(dest, str):
            name = reg(dest)
            if size == 1:
                result |= regs[name] & ~255
            regs[name] = result
        else:
            mem[addr(dest)] = result
    raise AssertionError('unexpected loop')
