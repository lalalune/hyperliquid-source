"""Offline #115 caller differential. Only independent Rust is compiled and run."""
import hashlib
import itertools
from pathlib import Path
import random
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LEAF = 0x45514d0
ENTRY = 0x3d6ec5d
MASK = (1 << 64) - 1
SIGN = 1 << 63
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def decode(f, elf, record, cie, aug, start, size):
    eh = elf.get_section_by_name('.eh_frame')
    delta = eh['sh_offset'] - eh['sh_addr']
    f.seek(cie + delta)
    # Both CIEs encode R as DW_EH_PE_pcrel | DW_EH_PE_sdata4.
    assert f.read(len(aug)) == aug
    f.seek(record + delta)
    length, back, rel, extent = struct.unpack('<IIiI', f.read(16))
    assert length >= 12 and record + 4 - back == cie
    assert (record + 8 + rel, extent) == (start, size)
    text = elf.get_section_by_name('.text')
    assert 0 <= start - text['sh_addr'] <= text['sh_size'] - size
    f.seek(start + text['sh_offset'] - text['sh_addr'])
    body = f.read(size)
    code = {i.address: i for i in decoder.disasm(body, start)}
    assert sum(i.size for i in code.values()) == size
    print(f'FDE {record:#x} CIE {cie:#x} [{start:#x},{start+size:#x})',
          hashlib.sha256(body).hexdigest(), flush=True)
    return code


def walk(code, words, visited):
    # Only flags consumed before the next flag writer are modeled.
    regs = dict(rbp=0, r12=0, r13=0)
    pc = ENTRY
    args = []
    for _ in range(600):
        if pc == 0x3d6ec69:
            return 'Alternate'
        if pc == 0x3d6ed12:
            return 'Missing'
        visited.add(pc)
        ins = code[pc]
        op = ins.mnemonic
        pc += ins.size
        operands = ins.operands

        def reg(x):
            name = ins.reg_name(x.reg)
            return {'eax': 'rax', 'al': 'rax', 'edx': 'rdx', 'esi': 'rsi'}.get(name, name)

        def read(x):
            if x.type == cs.CS_OP_IMM:
                return x.imm
            if x.type == cs.CS_OP_REG:
                return regs[reg(x)] & ((1 << (8*x.size)) - 1)
            m = x.mem
            assert not m.index and regs[ins.reg_name(m.base)] == 0
            assert m.disp in (0, 8, 16, 24) and x.size == 8
            return words[m.disp // 8]

        if op == 'call':
            target = read(operands[0])
            if target == LEAF:
                resume, pc = pc, target
            else:
                assert target == (0x3c6d260 if args else 0x3c6d3d0)
                args.append(regs['rsi'])
                if len(args) == 2:
                    return 'Row { first: %d, second: %d }' % tuple(args)
                # Assume normal return preserving R12 and R14.
        elif op == 'ret':
            pc = resume
        elif op == 'neg':
            overflow = read(operands[0]) == SIGN
            regs[reg(operands[0])] = -read(operands[0]) & MASK
        elif op == 'jno':
            if not overflow:
                pc = read(operands[0])
        elif op in ('cmp', 'test'):
            a, b = map(read, operands)
            equal, below = (a == b, a < b) if op == 'cmp' else ((a & b) == 0, False)
        elif op.startswith('j'):
            if {'je': equal, 'jne': not equal, 'jae': not below, 'jb': below,
                    'ja': not below and not equal}[op]:
                pc = read(operands[0])
        elif op != 'nop':
            dst, src = operands
            key = reg(dst)
            b = 0 if op == 'xor' else read(src)
            if op == 'mov':
                regs[key] = b
            elif op == 'xor':
                assert key == reg(src)
                regs[key] = 0
            elif op.startswith('cmov'):
                if {'cmovb': below, 'cmovae': not below,
                        'cmova': not below and not equal}[op]:
                    regs[key] = b
            else:
                a = read(dst)
                if op == 'add':
                    value = a + b
                elif op == 'sub':
                    value = a - b
                elif op == 'shr':
                    value = a >> b
                elif op == 'shl':
                    value = a << b
                else:
                    raise ValueError(op)
                regs[key] = value & MASK
    raise ValueError('unexpected control flow')


def main():
    if not __debug__:
        raise RuntimeError("run without -O")
    print('RE-001 #3906', cs.__version__, elftools.__version__, flush=True)
    with open('artifacts/node/115/hl-node', 'rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
        assert digest == DIGEST
        print(digest, flush=True)
        f.seek(0)
        elf = ELFFile(f)
        caller = decode(f, elf, 0x126017c, 0x103d604,
                        bytes.fromhex('1c00000000000000017a504c5200017810079b11244b051b1b'),
                        0x3d6e9d0, 1021)
        leaf = decode(f, elf, 0xecfb5c, 0xca6ed8,
                      bytes.fromhex('1400000000000000017a5200017810011b'), LEAF, 83)
    code = {a: i for a, i in caller.items()
            if ENTRY <= a < 0x3d6ec69 or 0x3d6ecb0 <= a < 0x3d6ecff} | leaf
    assert caller[0x3d6ecb8].operands[0].imm == LEAF
    assert all(a in caller for a in (0x3d6ec69, 0x3d6ed12))
    for a, i in code.items():
        print(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip(), flush=True)

    values = [0, 1, 3, 4, 5, 8, 9, SIGN-1, SIGN, SIGN+1, MASK]
    cases = list(itertools.product(values, [100, MASK-15], values, values))
    rng = random.Random(11526)
    cases.extend(tuple(rng.getrandbits(64) for _ in range(4)) for _ in range(512))
    seen = set()
    expected = [walk(code, words, seen) for words in cases]
    assert seen == set(code)
    print('visited', len(seen), 'instructions across', len(cases), 'inputs', flush=True)
    site = 0x3d6ecd6
    damaged = bytearray(code[site].bytes)
    assert damaged[2] == 0x43
    damaged[2] = 0x47
    mutant = dict(code)
    mutant[site] = next(decoder.disasm(bytes(damaged), site))
    seam = (8, 100, 5, 4)
    wrong = walk(mutant, seam, set())
    right = expected[cases.index(seam)]
    assert wrong != right
    print('corrupt cmovae -> cmova', seam, right, 'vs', wrong, flush=True)

    with tempfile.TemporaryDirectory(dir='work') as tmp:
        tmp = Path(tmp)
        lib = tmp / 'liboffset.rlib'
        source = tmp / 'rows.rs'
        exe = tmp / 'rows'
        source.write_text('''fn main() {
    for words in &[
''' + ''.join(f'        {list(w)},\n' for w in cases) + '''
    ] {
        println!("{:?}", offset::select_row(*words));
    }
}
''')
        rust = ['rustc', '+1.95.0', '--edition=2021', '-O']
        subprocess.run(rust + ['--crate-name=offset', '--crate-type=rlib',
                              'src/node115-bounded-offset/lib.rs', '-o', lib], check=True)
        subprocess.run(rust + [source, '--extern', f'offset={lib}', '-o', exe], check=True)
        rows = subprocess.check_output([exe], text=True).splitlines()
        assert len(rows) == len(expected)
        for words, actual, want in zip(cases, rows, expected):
            assert actual == want, (words, actual, want)
        print('Rust vs decoded slice:', len(rows), 'matches, 0 differences', flush=True)


if __name__ == '__main__':
    main()
