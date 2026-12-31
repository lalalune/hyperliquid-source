"""RE-006 #3915. Rebuild the complete slab row producer and verify all six direct copies."""
import argparse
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

PATH = HERE.relative_to(ROOT).as_posix()
PREFIX = 'node115-spot-slab-row-'
A = 0x58eb380
N = 1604
ROLES = ('lookup at char hash char integer join format scale hi bias alloc alloc children kind '
         'hi bias scale hi bias alloc last purr token unwrap token unwrap spot1 bounds diff sub '
         'error error free vector free abort free resume').split()
LINKS = dict(text.LINKS, children=('8children', 4, 0x5b83370),
             vector=('drop_in_place', 4, 0x5956600), lookup=('lookup', 9, 0x64e5a60, 0x3c087b0),
             char=('3fmtc', 9, 0x64dfee8, 0x168a370), integer=('3impy', 9, 0x64df6c8, 0x1689420),
             kind=('kind', 9, 0x64e5a58, 0x4497070),
             abort=('panic_in_cleanup', 9, 0x64df4c0, 0x1680cab))
DATA = dict(text.DATA, at=(0x45a1d0, 4), hash=(0x45a124, 4), join=(0x433517, 3),
            last=(0x7db4e9, 1), purr=(0x7db4e1, 9))
LOC = dict(text.LOC, spot1=0x6492f08)


def compile_row():
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        subprocess.run(['rustc', '+1.95.0', '--edition', '2024', '--crate-type', 'staticlib',
                        '-Copt-level=3', '-Crelocation-model=pic', '-Coverflow-checks=yes',
                        '-Clto=thin', '-Ccodegen-units=4', '-Csave-temps', str(HERE/'slab.rs')],
                       cwd=tmp, check=True)
        return [ELFFile(io.BytesIO(p.read_bytes()))
                for p in sorted(Path(tmp).glob('slab.slab.*.rcgu.o'))]


def place(raw, rows):
    check(len(raw) == N, 'extent')
    b = bytearray(raw)
    prev = 0
    for role, r in zip(ROLES, rows, strict=True):
        i = r['offset']
        check(r["role"] == role, role)
        check(r['kind'] == (LINKS[role][1] if role in LINKS else 2)
              and r['addend'] == (4 if role == 'last' else -4)
              and i >= prev and b[i:i+4] == bytes(4), role)
        struct.pack_into('<i', b, i, r['base']+r['addend']-A-i)
        prev = i+4
    return bytes(b)


def run(objects, read, entries, rel):
    o, = [obj for obj in objects if obj.get_section_by_name('.text.slab')]
    s, = text.symbols(o).get_symbol_by_name('slab')
    idx = s['st_shndx']
    sec = o.get_section(idx)
    raw = sec.data()
    check(sec.name == '.text.slab' and s['st_value'] == 0 and s['st_info']['type'] == 'STT_FUNC'
          and len(raw) == s['st_size'] == N, 'slab')
    rows = []
    for r, role in zip(o.get_section_by_name('.rela.text.slab').iter_relocations(), ROLES, strict=True):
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
            check(text.source_location(objects, o, sym)[0].endswith('slab.rs'), role)
            n, line, col = struct.unpack('<QII', read('.data.rel.ro', base+8, 16))
            check(read('.rodata', rel[base], n) == b'l1/src/spot_meta.rs' and
                  (line, col) == {'token': (119, 33), 'diff': (1055, 9),
                                  'spot1': (590, 25)}[role], role)
        rows.append(dict(role=role, offset=r['r_offset'], kind=r['r_info_type'],
                         addend=r['r_addend'], symbol=stable(name), base=base))
    cie, frame, table = frame_parts(o, idx)
    return raw, rows, cie, frame, table


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    check(sha((HERE.parent/'RE-006-i3915-trailing-text/compare.py').read_bytes()) ==
          'fb5901b0ac3e9bca9ee6401a79fcd9354b16c80d50916df4de51957c643e80b9', 'format helper')
    check(sha((HERE.parent/'RE-006-i3915-children/verify.py').read_bytes()) ==
          'b09651b86e928a4aa8d950880421c3914a7ecc29dbc8b15c04a71477ac66648c', 'frame helper')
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
    # LLVM emits four extra DW_CFA_nop bytes at object section end.
    # Keep both lengths. Only compare the common CFI after checking the tail.
    target_fde = read('.eh_frame', entry['fde'], 84)
    check(len(f) == 88 and u32(f, 0) == 84 and u32(target_fde, 0) == 80
          and f[4:84] == target_fde[4:] and f[84:] == bytes(4), 'CFI')
    check(c == read('.eh_frame', entry['cie'], len(c))
          and u32(f, 12) == N and table == read('.gcc_except_table', entry['lsda'], len(table)), 'unwind')
    target = read('.text', A, N)
    placed = place(raw, rows)
    def diff(blob):
        return [(i, x, y) for i, (x, y) in enumerate(zip(blob, target, strict=True)) if x != y]
    residual = diff(placed)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for name, code, sym, dest in [('.rela.dyn', 6, 'memcpy', 0x64df508),
                                  ('.rela.plt', 7, '_Unwind_Resume', 0x63f0a50)]:
        section = elf.get_section_by_name(name)
        names = elf.get_section(section['sh_link'])
        slot, = [r['r_offset'] for r in section.iter_relocations() if r['r_info_type'] == code
                 and names.get_symbol(r['r_info_sym']).name == sym]
        if code == 6:
            check(slot == dest, sym)
        else:
            check(read('.plt', dest, 6) == b'\xff\x25'+struct.pack('<i', slot-dest-6), sym)

    def decode(a):
        return {i: (op, operands) for i, _, op, operands in
                cs.disasm_lite(read('.text', a, entries[a]['end']-a), a)}
    check(not residual, residual[:10])
    # Scan all direct E8 candidates, then require instruction boundaries
    # from the FDE starts. Track the result pointer into the following copy.
    callers = [
        # FDE, result address setup, call, copy source setup, size, memcpy, stack offset
        (0x58e1400, 0x58e1af9, 0x58e1b0c, 0x58e1b28, 0x58e1b30, 0x58e1b35, 0xd0),
        (0x58e1f40, 0x58e2639, 0x58e264c, 0x58e2668, 0x58e2670, 0x58e2675, 0xd0),
        (0x58e9e20, 0x58ea2fa, 0x58ea315, 0x58ea322, 0x58ea32a, 0x58ea32f, 0x340),
        (0x5905cf0, 0x590878d, 0x59087a8, 0x59087b5, 0x59087bd, 0x59087c2, 0x240),
        (0x590da50, 0x59104ed, 0x5910508, 0x5910515, 0x591051d, 0x5910522, 0x240),
        (0x5944560, 0x594485c, 0x5944867, 0x5944874, 0x594486c, 0x5944877, 0x40),
    ]
    code = elf.get_section_by_name('.text')
    blob = code.data()
    calls = []
    i = blob.find(b'\xe8')
    while 0 <= i <= len(blob)-5:
        va = code['sh_addr']+i
        if va+5+struct.unpack_from('<i', blob, i+1)[0] == A:
            calls.append(va)
        i = blob.find(b'\xe8', i+1)
    check(calls == [r[2] for r in callers] and A not in rel.values(), 'caller set')
    for caller, setup, site, src, size, copy, offset in callers:
        ins = decode(caller)
        addr = f'[rsp + {offset:#x}]'
        if caller == 0x5944560:
            check(ins[setup] == ('lea', 'r15, '+addr) and ins[setup+5] == ('mov', 'rdi, r15')
                  and ins[src] == ('mov', 'rsi, r15'), 'child result')
        else:
            check(ins[setup] == ('lea', 'rdi, '+addr) and ins[src] == ('lea', 'rsi, '+addr), 'row')
        check(ins[site] == ('call', hex(A)) and ins[size] == ('mov', 'edx, 0xa8')
              and ins[copy][0] == 'call'
              and read('.text', copy, 6) == b'\xff\x15'+struct.pack('<i', 0x64df508-copy-6), 'caller')
    ins = decode(A)
    check(ins[0x58eb458] == ('movsd', 'xmm0, qword ptr [rdx + 0xd8]')
          and ins[0x58eb876] == ('movlps', 'qword ptr [rbx + 0xa8], xmm0')
          and ins[0x58eb6e8] == ('call', '0x5b83370'), 'priority and collector')
    table_va = 0x7cf5b0
    dispatch = [table_va+d for d in struct.unpack('<11i', read('.rodata', table_va, 44))]
    check(len(set(dispatch)) == 11 and all(x in decode(0x4497070) for x in dispatch), 'kind')
    def reject(b, links):
        try:
            result = place(b, links)
        except ValueError:
            return
        check(result != target, 'accepted corruption')
    for i in range(N):
        bad = bytearray(raw)
        bad[i] ^= 1
        reject(bad, rows)
    for i, r in enumerate(rows):
        for change in (dict(base=r['base']+8), dict(kind=0), dict(addend=0)):
            reject(raw, rows[:i]+[dict(r, **change)]+rows[i+1:])
    reject(raw[:-1], rows)
    reject(raw, rows[:-1])
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print('two builds', hex(A), hex(A+N), 'raw', N-len(diff(raw)), '/', N,
          'RELA', len(rows), 'placed', sha(placed), 'residual', residual)
    print('CIE', len(c), 'FDE object/target', len(f), len(target_fde), 'LSDA', len(table), 'controls', N+3*len(rows)+2)
    print('168-byte copies of 176-byte results', [hex(x) for x in calls], '11 kind destinations')
    window = dict(id=PREFIX+'58eb380', target='node115', component='orderbook',
                  label='Spot slab order row, recursive children and optional priority (0x58eb380)',
                  start=A, end=A+N, target_body_sha256=sha(target),
                  source_kind='first-party clean-room rebuild',
                  boundary_basis='Complete node #115 .text FDE and rustc 1.95.0 STT_FUNC, removal and child callback xrefs, ELF RELA placement',
                  source=dict(path=PATH+'/bodies.bin', encoding='binary', offset=0,
                              body_sha256=sha(placed)), evidence=PATH+'/README.md', relocations=None)
    doc = dict(target=dict(path=NODE, sha256=SHA), windows=[window], entry=entry, raw_sha256=sha(raw),
               raw_diff=diff(raw), placed_diff=residual, relocations=rows, kind_destinations=dispatch,
               direct_calls=calls,
               object_cie=cie.hex(), object_fde=frame.hex(), cie=c.hex(), linked_fde=f.hex(), target_fde=target_fde.hex(), lsda=table.hex())
    files = {'windows.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode(),
             'bodies.bin': placed, 'unplaced.bin': raw}
    for name, contents in files.items():
        path = HERE/name
        if args.write:
            path.write_bytes(contents)
        check(path.read_bytes() == contents, name)
    if args.register:
        sys.path.insert(0, str(HERE.parent/'RE-006-node115-orderbook-fde-rebuild'))
        import register
        register.PACKET, register.PREFIX = PATH, PREFIX
        register.PINNED = (*files, 'README.md', 'compare_row.py', 'slab.rs')
        register.main()
    elif not args.write:
        known = {w['id']: w for w in text.byte_progress.load_registry(ROOT)['windows']}
        check(known[window['id']] == window, 'registered window')


if __name__ == '__main__':
    main()
