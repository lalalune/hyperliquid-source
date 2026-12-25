"""Offline static #115 instruction comparison against independently built Rust."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

sys.path.insert(0, 'tools')
import exchange_freeze_115 as prefix
from exchange_freeze_115 import cpu, CTX, OUTER, OUT

if not __debug__:
    raise RuntimeError('checks require assertions')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SRC = Path('src/node115-exchange-freeze-prelude')
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
ENTRY, GATE, PREP, SKIP = 0x2d25642, 0x2d257bc, 0x2d25712, 0x2d27112


def decode(image, start, end):
    assert image.fde_of(start) == (start, end)
    off = image.file_offset(start)
    data = image.data[off:off + end - start]
    ins = {i.address: i for i in MD.disasm(data, start)}
    assert sum(i.size for i in ins.values()) == len(data)
    print(f'FDE {start:#x}..{end:#x} instructions={len(ins)} sha256={sha256(data).hexdigest()}')
    return ins


def show(i):
    print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')


def check_edges(code):
    for site, name, dest in [(0x2d256f9, 'je', GATE), (0x2d257cd, 'je', 0x2d257e5),
                             (0x2d257da, 'jne', SKIP), (0x2d257ef, 'jne', SKIP),
                             (0x2d257e0, 'jmp', 0x2d256ff), (0x2d257f5, 'jmp', 0x2d256ff)]:
        i = code[site]
        if (i.mnemonic, i.op_str) != (name, hex(dest)) or dest not in code:
            raise ValueError(f'wrong edge at {site:#x}')


def inspect(image):
    for start, end, site in [(0x2d23610, 0x2d2561c, 0x2d24ed9),
                             (0x2d275d0, 0x2d27712, 0x2d2766f)]:
        i = decode(image, start, end)[site]
        assert (i.mnemonic, i.op_str) == ('call', '0x2d25620')
        show(i)
    code = decode(image, 0x2d25620, 0x2d275c3)
    check_edges(code)
    for a, i in code.items():
        if (0x2d25631 <= a < ENTRY or 0x2d256f7 <= a <= PREP or
                GATE <= a < 0x2d257fa or a == SKIP):
            show(i)
    assert (code[PREP].mnemonic, code[PREP].op_str) == ('call', '0x2bb37c0')
    helper = decode(image, 0x2bb37c0, 0x2bb39c3)
    show(helper[0x2bb37c0])
    # Corrupt a decoded edge record, leaving the ELF and instructions intact.
    bad = code.copy()
    bad[0x2d257ef] = code[0x2d257f5]
    try:
        check_edges(bad)
    except ValueError as exc:
        assert str(exc) == 'wrong edge at 0x2d257ef'
        print('reject swapped narrow remainder edge:', exc)
    else:
        raise AssertionError('corrupt CFG accepted')
    return code


class Inline(prefix.Machine):
    def bounds(self, a, n, write=False):
        if not write and a == CTX + 0x39c8 and n == 8:
            return
        super().bounds(a, n, write)


def project(image, code, row):
    outer, tag, height, target, cadence = row
    m = Inline(image)
    m.case = prefix.CASES[0]
    m.pc = ENTRY
    for reg, val in [(cpu.RSI, CTX), (cpu.R15, height), (cpu.RSP, cpu.STACK),
                     (cpu.R13, OUTER), (cpu.R14, OUT)]:
        m.set_reg(reg, val)
    for base, word, size in [(OUTER, outer, 4), (CTX + 0x10e8, tag, 4),
                             (CTX + 0x10f0, target, 8), (CTX + 0x39c8, cadence, 8)]:
        m.mem.update(enumerate(word.to_bytes(size, 'little'), base))
    width = 0
    for _ in range(96):
        pc = m.pc
        if pc in (0x2d26226, 0x2d2623f):
            return 'X', width
        if pc == 0x2d2569b:
            assert m.load(OUT, 8) == 1 << 63
            return 'R', width
        if pc == PREP:
            return f'P\t{m.get(cpu.RBX, 8)}\t{m.load(cpu.STACK + 0xd8, 1)}', width
        if pc == SKIP:
            return 'K', width
        assert pc in code and (ENTRY <= pc < PREP or GATE <= pc < 0x2d257fa)
        if code[pc].mnemonic == 'div':
            width = {'ecx': 32, 'rcx': 64}[code[pc].op_str]
            assert m.get(cpu.RDX, width) == 0
            if m.get(cpu.RCX, width) == 0:
                return f'D{width}', width
        m.step()
    raise AssertionError('escaped prelude')


def corpus(image, code):
    heights = [0, 1, 2, 999, 1000, 1001, 9999, 10000, 10001, 2**32-1,
               2**32, 2**32+1, 2**63, 18446744073709550000, 2**64-1]
    rows, answers, counts = [], [], Counter()
    for h in heights:
        targets = sorted({max(0, h-1), h, min(cpu.U64, h+1)})
        for outer, tag, target, c in product([0, 2], [0, 1, 2], targets,
                                            [0, 1, 3, 1000, 2**32-1, 2**32, 2**32+1, cpu.U64]):
            row = outer, tag, h, target, c
            answer, width = project(image, code, row)
            counts[width, answer] += 1
            rows.append('\t'.join(map(str, (3, *row))))
            answers.append(answer)
    print('static routes', sorted(counts.items()))
    return '\n'.join(rows) + '\n', answers


def helper_gap(image):
    import json
    folder = Path('research/work-items/RE-009-i3923-abci-relocations')
    record = next(r for r in json.loads((folder / 'comparison.json').read_text())['records']
                  if r['start'] == 0x2bb37c0)
    off = record['placed_offset']
    placed = (folder / 'placed.bin').read_bytes()[off:off+515]
    assert sha256(placed).hexdigest() == record['placed_sha256']
    off = image.file_offset(record['start'])
    target = image.data[off:off+515]
    diff = {j for j in range(515) if placed[j] != target[j]}
    fields = record['surviving_relocations']
    reloc = {f['offset'] + j for f in fields for j in range(f['width'])}
    assert (len(diff), len(fields), len(reloc), diff - reloc) == (50, 13, 52, set())
    print('registered helper placed vs target raw equal', 515-len(diff), '/515',
          'different offsets', sorted(diff), 'within 13 fields')


def excerpt(obj):
    with obj.open('rb') as stream:
        elf = ELFFile(stream)
        sym, = [s for s in elf.get_section_by_name('.symtab').iter_symbols()
                if 'inline_step' in s.name and s['st_info']['type'] == 'STT_FUNC']
        index = sym['st_shndx']
        section = elf.get_section(index)
        body = section.data()[sym['st_value']:sym['st_value'] + sym['st_size']]
        instructions = list(MD.disasm(body, 0))
        assert sum(i.size for i in instructions) == len(body)
        assert not any(i.mnemonic == 'call' for i in instructions)
        print('rust inline_step O3 bytes', len(body), body.hex())
        for sec in elf.iter_sections():
            if isinstance(sec, RelocationSection):
                assert sec['sh_info'] != index
                for r in sec.iter_relocations():
                    dest = elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym'])
                    if dest['st_shndx'] == index:
                        print(sec.name, r['r_offset'], 'type', r['r_info_type'],
                              'addend', r['r_addend'], section.name)
        print('text relocations=0 calls=0')


def compare(rows, answers, tmp, opt):
    name = 'node115_exchange_freeze_prelude'
    lib = tmp / f'lib{name}.rlib'
    obj = tmp / 'lib.o'
    exe = tmp / 'driver'
    rust = ['rustc', '+1.95.0', '--edition=2021', '-Dwarnings', f'-Copt-level={opt}']
    subprocess.run([*rust, '--crate-name', name, '--crate-type=rlib',
                    f'--emit=link={lib},obj={obj}', SRC / 'lib.rs'], check=True)
    subprocess.run([*rust, SRC / 'input_only_driver.rs', '--extern', f'{name}={lib}',
                    '-o', exe], check=True)
    if opt == 3:
        excerpt(obj)
    result = subprocess.check_output([exe], input=rows, text=True)
    assert result.splitlines() == answers
    print(f'O{opt} matched={len(answers)} output_sha256={sha256(result.encode()).hexdigest()}')
    if opt == 3:
        # Corrupt only the divisor of an actual matching row and replay the same binary.
        original = '3\t0\t0\t1000\t999\t1000'
        idx = rows.splitlines().index(original)
        changed = original.rsplit('\t', 1)[0] + '\t1001\n'
        wrong = subprocess.check_output([exe], input=changed, text=True).strip()
        assert answers[idx] == 'P\t0\t0' and wrong == 'K'
        print('cadence input 1000 -> 1001 rejected against original row:', answers[idx], '->', wrong)


def main():
    version = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    assert 'host: x86_64-unknown-linux-gnu' in version
    print(version.splitlines()[0], 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    raw = prefix.TARGET.read_bytes()
    assert sha256(raw).hexdigest() == SHA
    print('node115', SHA)
    image = cpu.Image(raw)
    code = inspect(image)
    helper_gap(image)
    rows, answers = corpus(image, code)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for opt in [0, 3]:
            compare(rows, answers, Path(tmp), opt)


if __name__ == '__main__':
    main()
