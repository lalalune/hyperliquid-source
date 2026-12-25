"""Static cursor contract, ELF VAs and object section offsets. Assertions required."""
import contextlib
import io
import runpy
from pathlib import Path

with contextlib.redirect_stdout(io.StringIO()):
    nav = runpy.run_path(str(Path(__file__).parent.parent/'tree-navigation/replay.py'))
base = nav['base']
decoder = nav['decoder']
print('RE-010 #115 Linux x86-64', base['digest'], base['sha'](base['expected']))
print('Additional edges', base['edges'], 'map edges', nav['edges'])


def check(buf, va, emit=False):
    # Object Additional and map are separate. The latter starts at offset 108
    # in this local pair only, without any change to its relocation fields.
    linked = bool(va)
    rows = {}
    parts = [(0, buf)] if linked else [(0, buf[:108]), (108, buf[108:])]
    for origin, data in parts:
        for ins in decoder.disasm(data, va):
            rows[origin+ins.address-va] = ins
        assert ins.address + ins.size == va + len(data)
    used = []
    pc = 0

    def take(op):
        nonlocal pc
        ins = rows[pc]
        assert (ins.mnemonic+' '+ins.op_str).strip() == op.replace(' + 0x8]', ' + 8]'), (pc, op, ins.op_str)
        if emit:
            print(pc, hex(ins.address), ins.bytes.hex(), op)
        used.append(pc+ins.size-1)
        pc += ins.size
        return ins

    saves = 'rbp r15 r14 r13 r12 rbx' if linked else 'r15 r14 rbx'

    def frame(regs, op):
        for reg in regs:
            take(op+' '+reg)

    frame(saves.split(), 'push')
    if linked:
        take('sub rsp, 0x68')
        take('mov rbx, rdi')
    tag = 'r15' if linked else 'r14'
    take(f'mov {tag}, qword ptr [rdi]')
    take(f'mov rax, {tag}')
    take('neg rax')
    take(f'jno {va+90 if linked else 30:#x}')
    if not linked:
        take('add rdi, 8')
        frame(reversed(saves.split()), 'pop')
        take('jmp 0x1e')
        assert pc == 30 and base['edges'][0] == (26, 4, -4, nav['drop'])
        pc = 108
        saves = 'r15 r14 r13 r12 rbx'
        frame(saves.split(), 'push')
        take('sub rsp, 0x60')

    # Normalize only frame and enclosing enum offsets. Both cursor endpoints
    # have a discriminant, a zero field, root and height, followed by length.
    out = 8 if linked else 0
    def stack(n):
        return f'[rsp + {out+n:#x}]' if out+n else '[rsp]'

    def load(reg, n):
        addr = f'[rbx + {8+n:#x}]' if linked else (f'[rdi + {n:#x}]' if n else '[rdi]')
        take(f'mov {reg}, qword ptr {addr}')

    def store(n, reg):
        take(f'mov qword ptr {stack(n)}, {reg}')

    load('rcx', 0)
    take('test rcx, rcx')
    null = va+140 if linked else 74
    take(f'je {null:#x}')
    load('rdx', 8)
    load('rax', 16)
    for endpoint in (24, 56):
        store(endpoint+8, '0')
        store(endpoint+16, 'rcx')
        store(endpoint+24, 'rdx')
    take('mov ecx, 1')
    take(f'jmp {null+4:#x}')
    assert pc == (90 if linked else 108+74)
    pc = 140 if linked else pc
    take('xor ecx, ecx')
    take('xor eax, eax')
    store(24, 'rcx')
    store(56, 'rcx')
    store(88, 'rax')
    end = va+338 if linked else 254
    item = va+245 if linked else 164
    for again in (False, True):
        if again:
            take('mov rdi, rbx')
            take('mov rsi, r14')
        else:
            take('lea rdi, [rsp + 8]' if linked else 'mov rdi, rsp')
            take(f'lea rsi, {stack(24)}')
        dest = nav['va'] if linked else (155 if again else 106)
        take(f'call {dest:#x}')
        take(f'mov rax, qword ptr {stack(0)}')
        take('test rax, rax')
        take(f'je {end:#x}')
        if not again:
            if linked:
                take('movabs r15, 0x8000000000000000')
            else:
                take('mov r15, qword ptr [rip]')
            take('lea rbx, [rsp + 8]' if linked else 'mov rbx, rsp')
            take(f'lea r14, {stack(24)}')
            if linked:
                ins = rows[pc]
                take(f'mov r12, qword ptr [rip + {nav["alloc"]-ins.address-7:#x}]')
            take(f'jmp {item:#x}')
            pc = 224 if linked else 108+144
    assert pc == (245 if linked else 108+164)
    pc = 338 if linked else 108+254
    take('add rsp, 0x68' if linked else 'add rsp, 0x60')
    frame(reversed(saves.split()), 'pop')
    take('ret')
    return used


def verify(buf, va):
    print('original', hex(va), buf.hex())
    positions = check(buf, va, True)
    for pos in positions:
        bad = bytearray(buf)
        bad[pos] ^= 1
        try:
            check(bytes(bad), va)
        except (AssertionError, KeyError):
            continue
        raise AssertionError(pos)
    print('instructions checked and mutations rejected', len(positions), positions)


assert len(base['outer']) == 108
verify(base['outer']+nav['outer'], 0)
for start in (0x242dfc0, 0x242e150):
    verify(nav['image'].get(start, nav['ends'][start]-start), start)
