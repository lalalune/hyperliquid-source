"""Full negative caller comparison, including the adjustment after the text call."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'research/work-items/RE-006-i3915-trailing-text'))
import compare as text
from verify import (NODE, SHA, check, sha, frame_parts, fde_extents, linked_frame, stable, u32)

A = 0x58eeb20
N = 1889
ROLES = ('normal hi bias scale lookup at char hash char integer join format hi bias scale '
         'describe alloc last purr hi bias minus one round hi bias denominator one round '
         'inf top top half cap hi bias scale kind token unwrap token unwrap token unwrap '
         'spot1 bounds diff sub diff sub spot2 bounds error vector abort free free resume').split()
LINKS = dict(text.LINKS, normal=('6normal', 4, 0x58ecac0), describe=('8describe', 4, text.MAIN),
             vector=('drop_in_place', 4, 0x5956600), lookup=('lookup', 9, 0x64e5a60, 0x3c087b0),
             char=('3fmtc', 9, 0x64dfee8, 0x168a370), integer=('3impy', 9, 0x64df6c8, 0x1689420),
             round=('round', 9, 0x64e1890, 0x63efe40), kind=('kind', 9, 0x64e5a58, 0x4497070),
             abort=('panic_in_cleanup', 9, 0x64df4c0, 0x1680cab))
DATA = dict(text.DATA, at=(0x45a1d0, 4), hash=(0x45a124, 4), join=(0x433517, 3),
            last=(0x7db4e9, 1), purr=(0x7db4e1, 9), minus=(0x458f20, 8), one=(0x4592b0, 8),
            inf=(0x459010, 8), top=(0x459090, 8), half=(0x459360, 8), cap=(0x458d58, 8))
LOC = dict(text.LOC, spot1=0x6492f08, spot2=0x6476678)


def compile_row():
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        subprocess.run(['rustc', '+1.95.0', '--edition', '2024', '--crate-type', 'staticlib',
                        '-Copt-level=3', '-Crelocation-model=pic', '-Coverflow-checks=yes',
                        '-Clto=thin', '-Ccodegen-units=4', '-Csave-temps', str(HERE/'mapped.rs')],
                       cwd=tmp, check=True)
        return [ELFFile(io.BytesIO(p.read_bytes()))
                for p in sorted(Path(tmp).glob('mapped.mapped.*.rcgu.o'))]


def place(raw, rows):
    check(len(raw) == N, 'extent')
    b = bytearray(raw)
    prev = 0
    for role, r in zip(ROLES, rows, strict=True):
        i = r['offset']
        check(r['kind'] == (LINKS[role][1] if role in LINKS else 2)
              and r['addend'] == (4 if role == 'last' else -4)
              and i >= prev and b[i:i+4] == bytes(4), role)
        struct.pack_into('<i', b, i, r['base']+r['addend']-A-i)
        prev = i+4
    return bytes(b)


def run(objects, read, entries, rel):
    o, = [obj for obj in objects if obj.get_section_by_name('.text.mapped')]
    s, = text.symbols(o).get_symbol_by_name('mapped')
    idx = s['st_shndx']
    sec = o.get_section(idx)
    raw = sec.data()
    check(sec.name == '.text.mapped' and s['st_value'] == 0 and s['st_info']['type'] == 'STT_FUNC'
          and len(raw) == s['st_size'] == N, 'mapped')
    rows = []
    for r, role in zip(o.get_section_by_name('.rela.text.mapped').iter_relocations(), ROLES, strict=True):
        sym = text.symbols(o).get_symbol(r['r_info_sym'])
        name = text.name_of(o, sym)
        if role in LINKS:
            fragment, _, base, *slot = LINKS[role]
            check(fragment in name, role)
            if slot:
                check(rel[base] == slot[0] and slot[0] in entries, role)
            elif role != 'resume':
                check(base in entries, role)
        elif role in DATA:
            va, n = DATA[role]
            obj, z = text.definition(objects, o, sym)
            delta = r['r_addend']+4
            pos = z['st_value']+delta
            blob = obj.get_section(z['st_shndx']).data()[pos:pos+n]
            check(blob == read('.rodata', va, n), role)
            base = va-delta
        else:
            base = LOC[role]
            check(text.source_location(objects, o, sym)[0].endswith('mapped.rs'), role)
            n, line, col = struct.unpack('<QII', read('.data.rel.ro', base+8, 16))
            check(read('.rodata', rel[base], n) == b'l1/src/spot_meta.rs' and
                  (line, col) == {'token': (119, 33), 'diff': (1055, 9),
                                  'spot1': (590, 25), 'spot2': (590, 25)}[role], role)
        rows.append(dict(role=role, offset=r['r_offset'], kind=r['r_info_type'],
                         addend=r['r_addend'], symbol=stable(name), base=base))
    cie, frame, table = frame_parts(o, idx)
    return raw, rows, cie, frame, table


def main():
    data = (ROOT/NODE).read_bytes()
    check(sha(data) == SHA, NODE)
    elf = ELFFile(io.BytesIO(data))
    def read(name, va, n):
        s = elf.get_section_by_name(name)
        i = va-s['sh_addr']
        check(0 <= i <= s['sh_size']-n, name)
        pos = s['sh_offset']+i
        return data[pos:pos+n]
    records = fde_extents.eh_frame_records(data)[1]
    entries = {e['start']: e for e in records}
    entry, = [e for e in records if e['start'] == A]
    check(entry['end'] == A+N, 'FDE')
    rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_info_type'] == 8}
    def build():
        return run(compile_row(), read, entries, rel)
    first = build()
    check(first == build(), 'two builds')
    raw, rows, cie, frame, table = first
    personality, = [va for va, dst in rel.items() if dst == 0x5cad7b0]
    c, f = linked_frame(cie, frame, entry, personality)
    check(c == read('.eh_frame', entry['cie'], len(c)) and f == read('.eh_frame', entry['fde'], len(f))
          and u32(f, 12) == N and table == read('.gcc_except_table', entry['lsda'], len(table)), 'unwind')
    target = read('.text', A, N)
    placed = place(raw, rows)
    def diff(blob):
        return [(i, x, y) for i, (x, y) in enumerate(zip(blob, target, strict=True)) if x != y]
    residual = diff(placed)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def decode(b):
        return {i: (m, args) for i, _, m, args in cs.disasm_lite(b, A)}
    instructions = decode(target)
    check(instructions[0x58eedec] == ('call', hex(text.MAIN))
          and instructions[0x58ef11c] == ('movsd', 'qword ptr [rbx + 0x80], xmm0'), 'price sink')
    print(HERE.name, SHA, subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
    print('FDE', entry, 'raw', N-len(diff(raw)), '/', N, 'RELA', len(rows),
          'placed', N-len(residual), '/', N, 'frame', len(f), 'LSDA', len(table))
    print('residual', [hex(A+i) for i, _, _ in residual])
    check(residual and all(A+i in (0x58eebbf, 0x58eebc0) or 0x58ef0a8 <= A+i < 0x58ef17f
                           or 0x58ef1b9 <= A+i < 0x58ef1d2 or 0x58eec79 <= A+i < 0x58eec7d
                           for i, _, _ in residual), 'unexpected residual')
    # The two local branches trade destinations. Follow both, including
    # PC-relative data, rather than masking the changed displacement bytes.
    cs.detail = True
    def trace(b):
        ins = {i.address: i for i in cs.disasm(b, A)}
        result = []
        for start, mn, count in [(0x58eebbd, 'jae', 2), (0x58eec77, 'jo', 2)]:
            branch = ins[start]
            check(branch.mnemonic == mn and branch.operands[0].type == capstone.x86.X86_OP_IMM, mn)
            ip = branch.operands[0].imm
            for _ in range(count):
                x = ins[ip]
                ip += x.size
                if x.mnemonic in ('lea', 'call'):
                    check(x.operands[-1].mem.base == capstone.x86.X86_REG_RIP, 'RIP')
                    result.append((x.mnemonic, x.op_str.split('[')[0], ip+x.disp))
                else:
                    result.append((x.mnemonic, x.op_str))
        # Only the rebuilt function advances the order base. Require the same
        # straight-line stores and the same two effective final source offsets.
        delta = 0
        ip = 0x58ef0a8
        while ip < 0x58ef186:
            x = ins[ip]
            ip += x.size
            if x.mnemonic == 'add':
                check(x.address == 0x58ef0a8 and x.op_str == 'r14, 0xa1', 'base adjustment')
                delta = 0xa1
            elif 'r14' in x.op_str:
                check(x.mnemonic in ('movzx', 'movups') and
                      x.operands[1].mem.base == capstone.x86.X86_REG_R14 and
                      not x.operands[1].mem.index and not x.operands[1].mem.segment, 'order copy')
                result.append((x.mnemonic, x.op_str.split('[')[0], x.disp+delta))
            else:
                result.append((x.mnemonic, x.op_str))
        check(ip == 0x58ef186, 'row publication')
        return result

    expected = trace(target)
    check(trace(placed) == expected, 'changed instructions')
    print('two cold blocks and publication trace', expected)
    for off in (0x9f, 0x159, 0x58a, 0x6a8):
        bad = bytearray(placed)
        bad[off] ^= 1
        try:
            mismatch = trace(bad) != expected
        except (ValueError, KeyError):
            mismatch = True
        check(mismatch, 'residual control')
    lo, hi = 0x58eedf1-A, 0x58ef0a8-A
    check(target[lo:hi] == placed[lo:hi] and A+lo in instructions and A+hi in instructions, 'threshold')
    fields = [r for r in rows if lo <= r['offset'] < hi]
    for i in range(lo, hi):
        bad = bytearray(raw)
        bad[i] ^= 1
        try:
            changed = place(bad, rows)
        except ValueError:
            continue
        check(changed[lo:hi] != target[lo:hi], 'flip')
    for r in fields:
        bad = [dict(x, base=x['base']+8) if x is r else x for x in rows]
        check(place(raw, bad)[lo:hi] != target[lo:hi], 'shift')
    print('adjustment through kind call', hi-lo, 'bytes,', len(fields), 'RELA,', hi-lo+len(fields), 'controls')
    print('object', raw.hex())
    print('placed', placed.hex())
    print('target SHA256', sha(target), 'raw differences', json.dumps(diff(raw), sort_keys=True))
    print('relocations', json.dumps(rows, sort_keys=True))
    print('unwind', c.hex(), f.hex(), table.hex())


if __name__ == '__main__':
    main()
