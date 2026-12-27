"""Static value check for output byte 248. Interpret only the post-call suffix."""
import hashlib
import struct
from elftools.elf.elffile import ELFFile
from pathlib import Path
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parents[2]
PAIR = ROOT / 'research/work-items/RE-009-i3923-apply-block-pair-115'
NODE = ROOT / 'artifacts/node/115/hl-node'
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True
SENTINEL = (1 << 63) + 1
SP, SLOT, STATE, OUT = 0x10000, 0x20000, 0x30000, 0x40000
# address, size, first state pointer load, snapshot spills (tag, value),
# slot lea/spill, output pointer spill, post return, last store
CASES = [
    ('compact', 0x5a04e40, 6072, 0x5a04ebb, 0x5a04f7f, 0x5a04f87,
     0x5a04f5f, 0x5a04f67, 0x5a04e57, 0x5a05fce, 0x5a060d4),
    ('expanded', 0x5a06600, 6326, 0x5a06687, 0x5a06742, 0x5a0674a,
     0x5a06727, 0x5a0672e, 0x5a06617, 0x5a077e6, 0x5a07927),
    ('compact', 0, 6470, 0x4a, 0x8a, 0x5f, 0x14f, 0x166, 0x1e, 0x1264, 0x1373),
    ('expanded', 0, 6653, 0x5a, 0x178, 0x170, 0x145, 0x18a, 0x1c, 0x12af, 0x13ea),
]
DIGESTS = {
    'compact': 'c7c331ca8b15cad819861bf1c6a4ec96a58211165b75f51c4fa73cc677d48c4b',
    'expanded': '2af5907226fd17760323a223364f3c6f0bea898e5153e8af0adc2493c3097af3',
}


def reg(i, op):
    assert op.type == X86_OP_REG
    return i.reg_name(op.reg)


def base(i, op):
    assert op.type == X86_OP_MEM and not op.mem.index and not op.mem.segment
    return i.reg_name(op.mem.base)


def spill(i, name):
    dst, src = i.operands
    assert i.mnemonic == 'mov' and base(i, dst) == 'rsp' and dst.size == 8
    assert reg(i, src) == name
    return SP + dst.mem.disp


def execute(code, pc, last, mem, fault):
    # Only the low byte of the setne result is live. Other output data is opaque.
    regs = {'rsp': SP, 'rbp': SENTINEL}
    alias = {'eax': 'rax', 'ebx': 'rbx', 'ecx': 'rcx', 'edx': 'rdx',
             'bl': 'rbx', 'dl': 'rdx', 'esi': 'rsi'}
    called = False
    zero = None
    for _ in range(90):
        i = code[pc]
        pc += i.size
        op = i.mnemonic
        args = i.operands

        def key(x):
            return alias.get(reg(i, x), reg(i, x))

        def addr(x):
            return regs[base(i, x)] + x.mem.disp

        def read(x):
            if x.type == X86_OP_IMM:
                return x.imm
            v = regs[key(x)] if x.type == X86_OP_REG else mem.get(addr(x))
            return None if v is None else v & ((1 << (8 * x.size)) - 1)

        if i.address == last:
            dst, src = args
            assert op == 'mov' and dst.size == 1 and addr(dst) == OUT + 248
            return read(src), called
        if op in ('mov', 'movups', 'movdqu', 'movaps'):
            dst, src = args
            if dst.type == X86_OP_MEM:
                assert OUT <= addr(dst) <= OUT + 248 - dst.size
            else:
                regs[key(dst)] = read(src)
        elif op in ('test', 'cmp'):
            a, b = map(read, args)
            assert None not in (a, b)
            zero = (a & b) == 0 if op == 'test' else a == b
        elif op in ('je', 'jne', 'jmp'):
            assert zero is not None or op == 'jmp'
            if op == 'jmp' or zero == (op == 'je'):
                pc = args[0].imm
        elif op == 'setne':
            assert zero is not None and args[0].size == 1
            regs[key(args[0])] = int(zero if fault == 'invert' else not zero)
        elif op in ('or', 'add'):
            a, b = map(read, args)
            regs[key(args[0])] = a | b if op == 'or' else a + b
            zero = None
        elif op == 'lea':
            regs[key(args[0])] = addr(args[1])
        elif op == 'call':
            assert not called and regs['rsi'] == 4 and regs['rdi'] == STATE + 0x12a0
            if args[0].type == X86_OP_IMM:
                assert args[0].imm == 0x5b2a130
            else:
                assert base(i, args[0]) == 'rip'
            called = True
            regs = {k: v for k, v in regs.items() if k in ('rsp', 'rbp', 'rbx')}
            if fault == 'clobber':
                regs['rbx'] ^= 1
            zero = None
        else:
            raise ValueError(i)
    raise ValueError('missing output')


def check(case, rows):
    name, va, size, first, tag, val, lea, slot, out, start, last = case
    wide = name == 'expanded'
    field = 0x1c58 if wide else 0x10e8
    if va:
        with NODE.open('rb') as f:
            f.seek(va - 0x1000)
            data = f.read(size)
    else:
        data = (PAIR / (name + '.bin')).read_bytes()
        assert hashlib.sha256(data).hexdigest() == DIGESTS[name]
    assert len(data) == size
    print(name, 'node' if va else 'Rust', size, hashlib.sha256(data).hexdigest())
    code = {i.address: i for i in MD.disasm(data, va)}
    load = code[first]
    assert load.mnemonic == 'mov' and load.operands[1].mem.disp == 0x450
    assert code[lea].mnemonic == 'lea' and code[lea].operands[1].mem.disp == 0x450
    ptr = spill(code[slot], reg(code[lea], code[lea].operands[0]))
    result = spill(code[out], 'rdi')
    offsets = []
    sites = {first, lea, slot, out, tag, val}
    p = first + load.size
    for save, disp in [(tag, field), (val, field + 8)]:
        i = code[p]
        sites.add(p)
        dst, src = i.operands
        assert i.mnemonic == 'mov' and src.size == 8 and src.mem.disp == disp
        assert base(i, src) == reg(load, load.operands[0])
        offsets.append(spill(code[save], reg(i, dst)))
        p += i.size
    for a, i in code.items():
        if a in sites or start <= a <= last or a + i.size == start:
            print(f'{a:x} {i.mnemonic} {i.op_str}')
    for fault in ['clean', 'invert'] + (['clobber'] if wide else []):
        misses = calls = count = 0
        for old, x, new, y, expected in rows:
            for timing in ([False, True] if wide else [False]):
                mem = {ptr: SLOT, SLOT: STATE, result: OUT, SP + 0x118: SENTINEL,
                       offsets[0]: old, offsets[1]: x, STATE + field: new,
                       STATE + field + 8: y, STATE + 0x12a0: 0 if timing else SENTINEL}
                actual, called = execute(code, start, last, mem, fault)
                assert called == timing and actual in (0, 1)
                calls += called
                count += 1
                misses += actual != expected
        print(f'{fault} cases={count} timing_calls={calls} byte_mismatches={misses}')
        assert misses == {'clean': 0, 'invert': 50 if wide else 25, 'clobber': 36}[fault]


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('enable assertions')
    with NODE.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    print(digest)
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / 'oracle.o'
        subprocess.run(['rustc', '--edition=2021', '--crate-type=lib', '-O',
                        '--target=x86_64-unknown-linux-gnu', '--emit=obj',
                        HERE / 'oracle.rs', '-o', obj], check=True)
        with obj.open('rb') as f:
            table = ELFFile(f).get_section_by_name('.rodata.CASES').data()
        rows = list(struct.iter_unpack('<5Q', table))
    assert len(rows) == 36
    for case in CASES:
        check(case, rows)
