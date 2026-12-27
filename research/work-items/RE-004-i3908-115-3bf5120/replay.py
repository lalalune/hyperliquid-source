"""Static loop comparison only. Run from repository root with python3 -I."""
import hashlib
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x3bf5120
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True


def require(ok, what):
    if not ok:
        raise ValueError(what)


def read(f, off, size):
    f.seek(off)
    return f.read(size)


def target():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        require(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'node digest')
        elf = ELFFile(f)
        h = elf.get_section_by_name('.eh_frame_hdr')['sh_offset']
        require(read(f, h, 4).hex() == '011b033b', 'header encoding')
        a, b = struct.unpack('<ii', read(f, h + 12 + 66487 * 8, 8))
        p = h + b
        delta, size = struct.unpack('<iI', read(f, p + 8, 8))
        require(h+a == p+8+delta == START and size == 3731, 'FDE')
        body = read(f, next(elf.address_offsets(START, size)), size)
        rel = elf.get_section_by_name('.rela.dyn')
        r = rel.get_relocation(59544)
        require(r['r_offset'] == 0x64dfb50 and r['r_info_type'] == 6 and
                elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name == 'memcmp',
                'GLOB_DAT')
        require(read(f, next(elf.address_offsets(0x7baea9, 20)), 20) == bytes([255])*20, 'key')
        print('RE-004 #3908 node115', SHA, 'FDE', hex(p), hex(START), size,
              hashlib.sha256(body).hexdigest())
        return body


def build():
    v = subprocess.check_output(['rustc', '-V'], text=True).strip()
    require(v.startswith('rustc 1.95.0 (59807616e '), v)
    print(v)
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / 'probe.o'
        cmd = ['rustc', '--crate-type', 'lib', '-O', '--target',
               'x86_64-unknown-linux-gnu', '--emit=obj', 'probe.rs', '-o', str(obj)]
        subprocess.run(cmd, cwd=HERE, check=True)
        data = obj.read_bytes()
        subprocess.run(cmd, cwd=HERE, check=True)
        require(data == obj.read_bytes(), 'second build differs')
        print('two identical objects', hashlib.sha256(data).hexdigest())
        with obj.open('rb') as f:
            elf = ELFFile(f)
            lookup, balance = [next(s for s in elf.iter_sections()
                                    if s.name.startswith('.text.') and name in s.name)
                               for name in ('lookup', 'balance')]
            rel = elf.get_section_by_name('.rela' + balance.name)
            r = rel.get_relocation(0)
            require(rel.num_relocations() == 1 and r['r_offset'] == 0x28 and
                    r['r_info_type'] == 9 and r['r_addend'] == -4 and
                    elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name == 'memcmp',
                    'probe GOTPCREL')
            return lookup.data(), balance.data()


def decode(data, base, ranges):
    rows = []
    for lo, hi in ranges:
        ins = list(decoder.disasm(data[lo-base:hi-base], lo))
        require(sum(i.size for i in ins) == hi-lo, 'decode extent')
        rows.extend(ins)
    return rows


# Candidate registers -> live registers at this call site. Keep widths.
OUTER = dict(rcx='r14', r8d='edx', r8='rdx', r10='rdi', rdi='rcx',
             r9d='esi', r9='rsi', r11='r8', r11b='r8b', rsi='r15', rdx='rax')
INNER = dict(r14='r13', r12='r14', rbp='r15', r15='rbx', rbx='r12', r13='rbp')


def compare(name, original, probe, regs, exits, verbose=True):
    def form(rows, side):
        out = []
        for i in rows:
            if verbose:
                print(side, hex(i.address), i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))
            if i.mnemonic == 'nop':
                continue
            op = i.op_str
            if side == 'rust':
                op = re.sub(r'\b\w+\b', lambda m: regs.get(m[0], m[0]), op)
                if name == 'balance':
                    op = op.replace('[rsp]', '[rsp + 0x138]').replace(
                        '[rsp + 8]', '[rsp + 0x148]').replace('[rsp + 0x10]', '[rsp + 0x150]')
            out.append((i.address, i.mnemonic, op))
        # Both splits test equality after test. Record both successor addresses.
        labels = {a: str(n) for n, (a, _, _) in enumerate(out)}
        labels.update(exits[side])
        result = []
        for n, (_, m, op) in enumerate(out):
            if m.startswith('j'):
                op = labels[int(op, 16)]
                if m in ('je', 'jne') and out[n-1][1] == 'test' and out[n+1][1] == 'jmp':
                    other = labels[int(out[n+1][2], 16)]
                    result.extend([('equal', op), ('unequal', other)] if m == 'je'
                                  else [('equal', other), ('unequal', op)])
                    continue
                if m == 'jmp' and result[-1][0] == 'unequal':
                    continue
            result.append((m, op))
        return result

    a, b = form(original, 'node'), form(probe, 'rust')
    if a != b:
        raise ValueError((name, len(a), len(b), [(x,y) for x,y in zip(a,b) if x != y]))
    if verbose:
        print(name, len(a), 'non-padding instructions including both split edges agree')


def check(body, outer, inner, verbose=True):
    compare('lookup', decode(body, START, [(0x3bf5391, 0x3bf53f3), (0x3bf544d, 0x3bf5454)]),
            decode(outer, 0, [(0xe, 0x7a)]), OUTER,
            {'node': {0x3bf51b9: 'miss'}, 'rust': {0x80: 'miss'}}, verbose)
    compare('balance', decode(body, START, [(0x3bf556e, 0x3bf5611)]),
            decode(inner, 0, [(0x2c, 0xc5)]), INNER,
            {'node': {0x3bf5656: 'miss', 0x3bf5673: 'hit'},
             'rust': {0xc5: 'miss', 0xc8: 'hit'}}, verbose)


body = target()
outer, inner = build()
for code, base, spans in [
    (body, START, [(0x3bf535b, 0x3bf5391), (0x3bf5454, 0x3bf5460),
                   (0x3bf5527, 0x3bf556e), (0x3bf5656, 0x3bf56a6)]),
    (outer, 0, [(0, 0xe), (0x7a, len(outer))]),
    (inner, 0, [(0, 0x2c), (0xc5, len(inner))]),
]:
    for i in decode(code, base, spans):
        print('context', hex(i.address), i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))
check(body, outer, inner)
for va, reason in [(0x3bf539c, 'value stride'), (0x3bf53d8, 'equality polarity'),
                   (0x3bf53ed, 'child base'), (0x3bf55aa, 'key width'),
                   (0x3bf55fa, 'leaf borrow polarity'), (0x3bf5608, 'child base')]:
    bad = bytearray(body)
    bad[va-START] ^= 1
    try:
        check(bad, outer, inner, False)
    except ValueError as err:
        print('rejected', hex(va), reason, err)
    else:
        raise ValueError(('missed control', va))
