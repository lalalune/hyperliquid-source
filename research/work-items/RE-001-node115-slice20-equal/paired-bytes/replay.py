"""Extract equality predicates along two tracker paths. Static node input only."""
import hashlib
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

import capstone as cs

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/'inline-fields/replay.py'))
require = base['require']
data = bytearray(Path(base['NODE']).read_bytes())
require(hashlib.sha256(data).hexdigest() == base['SHA'])
print('RE-010 #3914 Linux x86-64 #115', base['SHA'], 'capstone', cs.__version__, flush=True)
log, _, routes = base['extract'](data)
require(log == (here.parent/'inline-fields/target.txt').read_text())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def walk(tag, show=False):
    pc = routes[tag]
    reads, calls, seen = {}, [], set()
    # Map register aliases to their originating record offsets and widths.
    regs = {}
    predicate = None
    while pc != base['PASS']:
        require(0x5378220 <= pc < 0x537aa59 and pc not in seen)
        seen.add(pc)
        i = next(md.disasm(bytes(data[pc-4096:pc-4096+15]), pc, count=1))
        if show:
            print(f'{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}', flush=True)
        pc += i.size
        op = i.operands
        name = i.reg_name
        if i.mnemonic in ('mov', 'movzx', 'cmp'):
            require(op[0].type == cs.CS_OP_REG and op[1].type == cs.CS_OP_MEM)
            mem = op[1].mem
            side = name(mem.base)
            require(not mem.index and side in ('rsp', 'r13'))
            field = (side, mem.disp - (8 if side == 'rsp' else 0), op[1].size)
            reg = name(op[0].reg)
            if i.mnemonic == 'cmp':
                left = regs[reg]
                require(left[0] == 'r13' and side == 'rsp' and left[1:] == field[1:])
                require(op[0].size == left[2])
                predicate = left[1:]
            else:
                regs[reg] = field
                if reg == 'eax':
                    regs['al'] = field
        elif i.mnemonic == 'call':
            require(name(op[0].mem.base) == 'rip' and pc+op[0].mem.disp == 0x64df9f8)
            off = regs['rdi'][1]
            require(regs['rdi'] == ('r13', off, 8) and regs['rsi'] == ('rsp', off, 8))
            require(regs['rdx'] == ('r13', off+8, 8) and reads[off+8] == 8)
            calls.append((i.address, off))
            regs = {'eax': 'bcmp'}
        elif i.mnemonic == 'test':
            require(i.op_str == 'eax, eax' and regs['eax'] == 'bcmp')
            predicate = 'equal'
        elif i.mnemonic in ('jne', 'je'):
            require(predicate is not None)
            if predicate != 'equal':
                reads[predicate[0]] = predicate[1]
            predicate = None
            if i.mnemonic == 'jne':
                require(op[0].imm == base['FAIL'])
            else:
                require(op[0].imm == base['PASS'])
                jump = next(md.disasm(bytes(data[pc-4096:pc-4096+5]), pc))
                require(jump.mnemonic == 'jmp' and jump.operands[0].imm == base['FAIL'])
                if show:
                    print(f'{pc:x} {jump.bytes.hex()} {jump.mnemonic} {jump.op_str}', flush=True)
                pc = op[0].imm
        else:
            require(i.mnemonic == 'jmp')
            pc = op[0].imm
    require([off for _, off in calls] == [16, 40])
    mask = sum(((1 << width)-1) << (off-56) for off, width in reads.items() if off >= 56)
    return calls, reads, mask


fixtures = []
for tag in (54, 62):
    print('raw tag', tag, flush=True)
    calls, reads, mask = walk(tag, True)
    print('bcmp sites and pointers', [(hex(a), hex(b)) for a, b in calls],
          'guard offsets and widths', reads, 'tail mask', hex(mask), flush=True)
    fixtures.append((tag, mask))
for tag, va in [(54, 0x5379618), (54, 0x537963d), (54, 0x537965c),
                (54, 0x5379687), (62, 0x537958b), (62, 0x53799a7)]:
    data[va-4096] ^= 1
    try:
        walk(tag)
    except (ValueError, KeyError, StopIteration):
        print('rejected xor 1 VA', hex(va), flush=True)
    else:
        raise ValueError(hex(va))
    data[va-4096] ^= 1

with tempfile.TemporaryDirectory(dir='work') as tmp:
    path = Path(tmp)
    src = Path('src/node115-slice20-equal/paired_bytes.rs').resolve()
    test = path/'fixture.rs'
    test.write_text(f'#[path="{src}"] mod model;\nconst ARMS: &[(u64,u8)] = &{fixtures};\n' +
                    (here/'fixtures.rs').read_text())
    sp.run(['rustc', '--edition=2024', '-O', test, '-o', path/'fixture'], check=True)
    sp.run([path/'fixture'], check=True)
