"""Collect path predicates from static loads and equality branches, no node execution."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

import capstone as cs

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent / 'inline-fields/replay.py'))
require = base['require']
data = bytearray(Path(base['NODE']).read_bytes())
require(hashlib.sha256(data).hexdigest() == base['SHA'])
log, _, routes = base['extract'](data)
require(log == (here.parent / 'inline-fields/target.txt').read_text())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def paths(tag, show=False):
    """Each successful path is a conjunction of (left, right, equal) tests."""
    code, successes = {}, []

    def walk(pc, regs, tests, condition=None):
        require(len(tests) < 16)
        if pc == base['FAIL']:
            return
        if pc == base['PASS']:
            successes.append(tests)
            return
        require(0x5378220 <= pc < 0x537aa59 and len(code) < 100)
        ins = next(md.disasm(bytes(data[pc-4096:pc-4096+15]), pc, count=1))
        code[pc] = f'{pc:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}'
        pc += ins.size
        op, name, m = ins.operands, ins.reg_name, ins.mnemonic
        regs = regs.copy()

        def field(x):
            if x.type == cs.CS_OP_IMM:
                return x.imm
            if x.type == cs.CS_OP_REG:
                return regs[name(x.reg)]
            side = name(x.mem.base)
            require(side in ('r13', 'rsp') and not x.mem.index)
            return (side, x.mem.disp - (8 if side == 'rsp' else 0), x.size)

        if m in ('mov', 'movzx', 'movdqu', 'movd'):
            dst = name(op[0].reg)
            regs[dst] = field(op[1])
            if m == 'movzx':
                require(dst == 'eax' and op[1].size == 1)
                regs['al'] = regs[dst]
        elif m == 'call':
            require(name(op[0].mem.base) == 'rip' and pc+op[0].mem.disp == 0x64df9f8)
            require(regs['rdi'] == ('r13', 32, 8) and regs['rsi'] == ('rsp', 32, 8))
            require(regs['rdx'] == ('r13', 40, 8))
            require((regs['rdx'], ('rsp', 40, 8), True) in tests)
            regs = {'eax': 'bcmp'}
            condition = None
        elif m == 'cmp':
            if ins.op_str == 'eax, 0xffff':
                condition = regs['eax']
            else:
                condition = [(field(op[0]), field(op[1]))]
        elif m == 'test':
            require(ins.op_str in ('eax, eax', 'al, al'))
            condition = [(field(op[0]), 0)]
        elif m == 'pcmpeqb':
            a, b = map(field, op)
            require(a[2] == b[2] and a[2] in (4, 16))
            regs[name(op[0].reg)] = [(a, b)]
        elif m == 'pand':
            regs[name(op[0].reg)] = field(op[0]) + field(op[1])
        elif m == 'pmovmskb':
            require(ins.op_str == 'eax, xmm2')
            regs['eax'] = field(op[1])
        elif m in ('je', 'jne'):
            require(condition is not None)
            for equal in (True, False):
                dest = op[0].imm if equal == (m == 'je') else pc
                # Failing the combined mask must exit this arm.
                if not equal and len(condition) > 1:
                    require(dest == base['FAIL'])
                walk(dest, regs, tests + [(a, b, equal) for a, b in condition])
            return
        else:
            require(m == 'jmp')
            pc = op[0].imm
        walk(pc, regs, tests, condition)

    walk(routes[tag], {}, [])
    if show:
        print('tag', tag, 'entry', hex(routes[tag]))
        for addr in sorted(code):
            print(code[addr])
        for tests in successes:
            print('pass', tests)
    return successes


def expected(terms, left, right):
    def get(x):
        if isinstance(x, int):
            return x
        if x == 'bcmp':
            # Synthetic rows store up to eight pointed-to bytes in the pointer slot.
            n = left[40]
            return int(left[32:32+n] != right[32:32+n])
        side, off, width = x
        row = left if side == 'r13' else right
        require(0 <= off <= len(row)-width)
        return int.from_bytes(row[off:off+width], 'little')
    return any(all((get(a) == get(b)) == eq for a, b, eq in tests) for tests in terms)


def check(folder, module, rows):
    print('fixture sha256', hashlib.sha256(rows).hexdigest())
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        path = Path(tmp)
        src = Path('src/node115-slice20-equal', module+'.rs').resolve()
        test = path/'fixture.rs'
        test.write_text(f'#[path="{src}"] mod model;\n' + (folder/'fixtures.rs').read_text())
        subprocess.run(['rustc', '--edition=2024', '-O', test, '-o', path/'fixture'], check=True)
        subprocess.run([path/'fixture'], input=rows, check=True)


def controls(tag, terms, addresses):
    for addr in addresses:
        data[addr-4096] ^= 1
        try:
            require(paths(tag) == terms)
        except (ValueError, KeyError, StopIteration):
            print('rejected xor 1', hex(addr))
        else:
            raise ValueError(hex(addr))
        finally:
            data[addr-4096] ^= 1
