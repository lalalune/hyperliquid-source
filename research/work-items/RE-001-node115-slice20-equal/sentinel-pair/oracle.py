"""Evaluate equality decisions over synthetic records from statically decoded operands."""
from pathlib import Path
import runpy
import capstone as cs

folder = Path(__file__).resolve().parent
p = runpy.run_path(str(folder.parent/'optional-tail/predicates.py'))
require, data, base = p['require'], p['data'], p['base']
sentinel = 1 << 63


def decode(entry):
    todo, code = [entry], {}
    while todo:
        pc = todo.pop()
        if pc in code or pc in (base['PASS'], base['FAIL']):
            continue
        require(0x5378220 <= pc < 0x537aa59 and len(code) < 90)
        ins = next(p['md'].disasm(bytes(data[pc-4096:pc-4096+15]), pc, count=1))
        end = pc + ins.size
        m = ins.mnemonic
        args = []
        for op in ins.operands:
            if m == "nop":
                continue
            if op.type == cs.CS_OP_REG:
                args.append(ins.reg_name(op.reg))
            elif op.type == cs.CS_OP_IMM:
                args.append(op.imm % (1 << 64))
            else:
                reg = ins.reg_name(op.mem.base)
                require(not op.mem.index and op.size == 8)
                if m == 'call':
                    require(reg == 'rip' and end + op.mem.disp == 0x64df9f8)
                else:
                    require(reg in ('r13', 'rsp'))
                    args.append((reg == 'rsp', op.mem.disp - 8 * (reg == 'rsp')))
        if m in ('je', 'jne', 'jmp'):
            todo.append(args[0])
        if m != 'jmp':
            todo.append(end)
        code[pc] = m, args, end, f'{pc:x} {ins.bytes.hex()} {m} {ins.op_str}'
    return code


def oracle(entry, mutations):
    print('entry', hex(entry), 'tags', sorted(t for t, v in p['routes'].items() if v == entry))
    code = decode(entry)
    for pc in sorted(code):
        print(code[pc][-1])
    for va in mutations:
        data[va-4096] ^= 1
        try:
            changed = decode(entry)
        except (ValueError, StopIteration):
            changed = {}
        finally:
            data[va-4096] ^= 1
        require({k: v[:3] for k, v in changed.items()} != {k: v[:3] for k, v in code.items()})
        print('operand/CFG change detected', hex(va))
    seen = set()

    def evaluate(left, right):
        rows = left, right
        regs, pc, zero = {}, entry, None

        def get(arg):
            if isinstance(arg, tuple):
                side, i = arg
                require(0 <= i <= len(rows[side])-8)
                return int.from_bytes(rows[side][i:i+8], 'little')
            return regs[arg] if isinstance(arg, str) else arg

        for _ in range(90):
            if pc in (base['PASS'], base['FAIL']):
                return pc == base['PASS']
            seen.add(pc)
            m, a, pc, _ = code[pc]
            if m == 'nop':
                continue
            if m in ('mov', 'movabs'):
                # Pointer slots hold synthetic eight-byte buffers.
                regs[a[0]] = get(a[1])
            elif m == 'cmp':
                zero = get(a[0]) == get(a[1])
            elif m == 'sete':
                require(zero is not None)
                regs[a[0]] = int(zero)
            elif m in ('test', 'and'):
                result = get(a[0]) & get(a[1])
                zero = result == 0
                if m == 'and':
                    regs[a[0]] = result
            elif m == 'call':
                n = regs['rdx']
                require(n <= 8)
                regs = {'eax': int(regs['rdi'].to_bytes(8, 'little')[:n] !=
                                   regs['rsi'].to_bytes(8, 'little')[:n])}
                zero = None
            elif m == 'jmp':
                pc = a[0]
            else:
                require(m in ('je', 'jne') and zero is not None)
                if zero == (m == 'je'):
                    pc = a[0]
        raise ValueError('decision limit')

    def coverage():
        require(seen == set(code))
        print('visited instructions', len(seen), '/', len(code))
    return evaluate, coverage
