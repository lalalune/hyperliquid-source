"""RE-006 #3915. Rebuild perpetual slab, trigger and trailing projections."""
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

ITEMS = ROOT/'research/work-items'
PATH = 'research/work-items/'+HERE.name
PREFIX = 'node115-perp-order-rows-'
FMT = ITEMS/'RE-006-i3915-trailing-text'
sys.path.insert(0, str(ITEMS/'RE-006-i3915-slab-row'))
import compare_row as slab
from compare_row import NODE, SHA, check, fde_extents, frame_parts, linked_frame, sha, text, u32, stable

SLAB, TRIGGER = 0x58eb9d0, 0x58ed0f0
MAPPED, MAIN = 0x58ec4f0, 0x5a20830
SPECS = {
    SLAB: ('slab', 1230, 'alloc memcpy scale hi bias alloc alloc children kind hi bias scale '
           'hi bias market unwrap diff sub error error vector abort free free resume'),
    MAPPED: ('mapped', 1483, 'hi bias scale alloc memcpy scale describe hi bias minus one round '
             'hi bias denominator one round inf top top half cap hi bias scale kind hi bias '
             'market unwrap market unwrap diff sub error diff sub vector free abort free resume'),
    TRIGGER: ('trigger', 1389, 'alloc memcpy hi bias scale scale below above hi bias str amount '
              'template format children kind hi bias market unwrap market unwrap diff sub diff sub '
              'error vector abort free free resume')
}
LINKS = dict(slab.LINKS, children=('8children', 4, 0x5b72fa0),
             describe=('8describe', 4, MAIN), round=('round', 9, 0x64e1890, 0x63efe40))
DATA = dict(text.DATA, template=(0x43697b, 12), minus=(0x458f20, 8), one=(0x4592b0, 8),
            inf=(0x459010, 8), top=(0x459090, 8), half=(0x459360, 8), cap=(0x458d58, 8))
LOC = {'market': (0x64768a8, 163, 38), 'diff': (0x6478258, 287, 28)}


def build(a, read, rel, entries):
    crate, size, roles = SPECS[a]
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        flags = ['rustc', '+1.95.0', '--edition', '2024', '-Copt-level=3', '-Coverflow-checks=yes']
        extra = []
        if a == TRIGGER:
            subprocess.run(flags+['-Crelocation-model=pie', '--crate-type=rlib', '-Cembed-bitcode=yes',
                                  str(FMT/'amount.rs')], cwd=tmp, check=True)
            extra = ['--extern', 'amount=libamount.rlib']
        subprocess.run(flags+['-Crelocation-model=pic', '--crate-type=staticlib', '-Ccodegen-units=4',
                              '-Clto=thin', '-Csave-temps', *extra, str(HERE/(crate+'.rs'))],
                       cwd=tmp, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(tmp).glob(crate+'.*.rcgu.o'))
                   if p.name.startswith((crate+'.'+crate+'.', crate+'.amount.'))]
    fragment = '6normal17h' if a == TRIGGER else '6mapped17h'
    (o, s), = [(o, s) for o in objects for s in text.symbols(o).iter_symbols()
               if (s.name == 'slab' if a == SLAB else fragment in s.name)
               and s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF']
    sec = o.get_section(s['st_shndx'])
    check(sec.name == '.text.'+s.name and s['st_value'] == 0 and s['st_size'] == sec.data_size == size
          and entries[a]['end'] == a+size, ('function', crate, sec.data_size))
    rows = []
    for r, role in zip(o.get_section_by_name('.rela'+sec.name).iter_relocations(), roles.split(), strict=True):
        sym = text.symbols(o).get_symbol(r['r_info_sym'])
        name = text.name_of(o, sym)
        if role in LINKS:
            fragment, _, base, *slot = LINKS[role]
            check(fragment in name, role)
            if slot:
                check(rel[base] == slot[0] and slot[0] in entries, role)
            elif role not in ('memcpy', 'resume'):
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
            base, line, col = LOC[role]
            path, src_line, src_col = text.source_location(objects, o, sym)
            name += f'@market.rs:{src_line}:{src_col}'
            n, l, c = struct.unpack('<QII', read('.data.rel.ro', base+8, 16))
            check((src_line, src_col) == {'market': (56, 24), 'diff': (76, 15)}[role], 'source')
            check(Path(path).name == 'market.rs' and read('.rodata', rel[base], n) == b'l1/src/perp_meta.rs'
                  and (l, c) == (line, col), role)
        rows.append(dict(role=role, offset=r['r_offset'], kind=r['r_info_type'],
                         addend=r['r_addend'], symbol=stable(name), base=base))
    return sec.data(), rows, *frame_parts(o, s['st_shndx'])


def place(A, raw, rows):
    check(len(raw) == SPECS[A][1], 'extent')
    b = bytearray(raw)
    prev = 0
    for role, r in zip(SPECS[A][2].split(), rows, strict=True):
        i = r['offset']
        check(r["role"] == role, role)
        check(r['kind'] == (LINKS[role][1] if role in LINKS else 2)
              and r['addend'] == -4
              and i >= prev and b[i:i+4] == bytes(4), role)
        struct.pack_into('<i', b, i, r['base']+r['addend']-A-i)
        prev = i+4
    return bytes(b)


def compare(A, read, entries, rel, calls, offset):
    crate, N, _ = SPECS[A]
    entry = entries[A]
    first = build(A, read, rel, entries)
    check(first == build(A, read, rel, entries), 'two builds')
    raw, rows, cie, frame, table = first
    personality, = [va for va, dst in rel.items() if dst == 0x5cad7b0]
    c, f = linked_frame(cie, frame, entry, personality)
    # Slab only. LLVM emits four extra DW_CFA_nop bytes at object section end.
    # Keep both lengths. Only compare the common CFI after checking the tail.
    target_fde = read('.eh_frame', entry['fde'], 84)
    check(len(f) == (88 if A == SLAB else 84) and u32(f, 0) == len(f)-4 and u32(target_fde, 0) == 80
          and f[4:84] == target_fde[4:] and f[84:] == bytes(len(f)-84), 'CFI')
    check(c == read('.eh_frame', entry['cie'], len(c))
          and u32(f, 12) == N and table == read('.gcc_except_table', entry['lsda'], len(table)), 'unwind')
    target = read('.text', A, N)
    placed = place(A, raw, rows)
    def diff(blob):
        return [(i, x, y) for i, (x, y) in enumerate(zip(blob, target, strict=True)) if x != y]
    residual = diff(placed)
    check(not residual, residual[:10])
    def reject(b, links):
        try:
            result = place(A, b, links)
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
    for key in ('cie', 'fde', 'start', 'lsda'):
        wrong = dict(entry)
        wrong[key] += 4
        check(linked_frame(cie, frame, wrong, personality) != (c, f), 'frame shift')
    check(table and bytes([table[0] ^ 1])+table[1:] != read('.gcc_except_table', entry['lsda'], len(table)),
          'LSDA corruption')
    print('two builds', hex(A), hex(A+N), 'raw', N-len(diff(raw)), '/', N,
          'RELA', len(rows), 'placed', sha(placed), 'residual', residual)
    print('CIE', len(c), 'FDE object/target', len(f), len(target_fde), 'LSDA', len(table), 'controls', N+3*len(rows)+7)
    print('direct calls', [hex(x) for x in calls])
    label = 'trailing order row' if A == MAPPED else f'{crate} order row and recursive children'
    window = dict(id=PREFIX+f'{A:x}', target='node115', component='orderbook',
                  label=f'Perpetual {label} ({A:#x})',
                  start=A, end=A+N, target_body_sha256=sha(target),
                  source_kind='first-party clean-room rebuild',
                  boundary_basis='Complete node #115 .text FDE and rustc 1.95.0 STT_FUNC, direct and child callback xrefs, ELF RELA placement',
                  source=dict(path=PATH+'/bodies.bin', encoding='binary', offset=offset,
                              body_sha256=sha(placed)), evidence=PATH+'/README.md', relocations=None)
    details = dict(entry=entry, raw_sha256=sha(raw), raw_diff=diff(raw), placed_diff=residual,
                   relocations=rows, direct_calls=calls, object_cie=cie.hex(), object_fde=frame.hex(),
                   cie=c.hex(), linked_fde=f.hex(), target_fde=target_fde.hex(), lsda=table.hex())
    return window, details, raw, placed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    check(sha((ITEMS/'RE-006-i3915-trailing-text/compare.py').read_bytes()) ==
          'fb5901b0ac3e9bca9ee6401a79fcd9354b16c80d50916df4de51957c643e80b9', 'format helper')
    check(sha((ITEMS/'RE-006-i3915-children/verify.py').read_bytes()) ==
          'b09651b86e928a4aa8d950880421c3914a7ecc29dbc8b15c04a71477ac66648c', 'frame helper')
    check(sha((ITEMS/'RE-006-i3915-slab-row/compare_row.py').read_bytes()) ==
          '3bf6799966a6f7dca0a068ca9101ff5705e56fa07ea3c54e9247b6916cc73154', 'bindings')
    check(sha((FMT/'amount.rs').read_bytes()) ==
          '707326cffa55a701e2a34682ba996476656617cbf48d7688b7d3f5a1298e122c', 'amount')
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
    check(sum(e['start'] in (*SPECS, MAIN) for e in records) == 4, 'duplicate FDE')
    rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_info_type'] == 8}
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
    callers = [
        # FDE, result address setup, call, copy source setup, size, memcpy, stack offset
        (0x58e2a80, 0x58e31d8, 0x58e31ee, 0x58e3205, 0x58e320d, 0x58e3212, 0x1e0),
        (0x58e36c0, 0x58e3e18, 0x58e3e2e, 0x58e3e45, 0x58e3e4d, 0x58e3e52, 0x1e0),
        (0x58ea8d0, 0x58eadaa, 0x58eadc5, 0x58eadd2, 0x58eadda, 0x58eaddf, 0x340),
        (0x5901dd0, 0x590444a, 0x5904460, 0x590446d, 0x5904475, 0x590447a, 0x300),
        (0x5909b30, 0x590c1aa, 0x590c1c0, 0x590c1cd, 0x590c1d5, 0x590c1da, 0x300),
        (0x59448b0, 0x5944be3, 0x5944bee, 0x5944bfb, 0x5944bf3, 0x5944bfe, 0x58),
    ]
    triggers = [(0x58e2a80, 0x58e2d6c), (0x58e36c0, 0x58e39ac), (0x58ea8d0, 0x58eb0b6),
                (0x58ef750, 0x58efb90), (0x58f1c20, 0x58f2060), (0x59448b0, 0x5944baa)]
    mapped = [(0x58e2a80, 0x58e2d90), (0x58e36c0, 0x58e39d0), (0x58ef750, 0x58efc2c),
              (0x58f1c20, 0x58f20fc), (0x5919780, 0x5919a83), (0x5919fc0, 0x591a2c3),
              (0x59448b0, 0x5944bc3)]
    calls = {a: [] for a in (*SPECS, MAIN)}
    code = elf.get_section_by_name('.text')
    blob = code.data()
    i = blob.find(b'\xe8')
    while 0 <= i <= len(blob)-5:
        va = code['sh_addr']+i
        dest = va+5+struct.unpack_from('<i', blob, i+1)[0]
        if dest in calls:
            calls[dest].append(va)
        i = blob.find(b'\xe8', i+1)
    check(calls[SLAB] == [r[2] for r in callers] and calls[TRIGGER] == [r[1] for r in triggers]
          and not set(calls).intersection(rel.values()), 'caller set')
    check(calls[MAPPED] == [r[1] for r in mapped] and calls[MAIN] == [0x58ec6af], 'trailing calls')
    for caller, site in mapped:
        check(decode(caller)[site] == ('call', hex(MAPPED)), 'trailing xref')
    # Two insert paths use the same inner market projection with different
    # outer table locations. Keep these observations outside the window set.
    insertions = []
    for start, ptr, fee in [(0x5919780, 0x1338, 0x5495680), (0x5919fc0, 0x7c8, 0x5495210)]:
        ins = decode(start)
        check(entries[start]['end'] == start+2109, 'insert extent')
        expected = {
            0x15: 'mov r12, rcx', 0x1b: 'cmp qword ptr [rsi + 0x110], rdx',
            0x22: f'jne {start+0x141:#x}', 0x2b: 'mov r15, rdx',
            0x5a: 'mov qword ptr [rsp + 0x18], r9', 0x64: 'mov qword ptr [rsp + 0x70], r15',
            0x24b: 'mov r15, qword ptr [rsp + 0x18]', 0x253: f'call {fee:#x}',
            0x258: 'mov rbp, qword ptr [rsp + 0x70]',
            0x28a: 'mov r13, qword ptr [r15 + 0x38]', 0x28e: 'mov rax, r13',
            0x291: 'inc rax', 0x294: 'mov rcx, 0xffffffffffffffff', 0x29b: 'cmovne rcx, rax',
            0x29f: 'mov qword ptr [r15 + 0x38], rcx',
            0x2a3: 'movabs rcx, 0x346dc5d63886594b', 0x2ad: 'mov rax, rbp',
            0x2b0: 'mul rcx', 0x2b3: 'mov r14, rdx', 0x2b6: 'shr r14, 0xb',
            0x2ba: f'cmp r14, qword ptr [r15 + {ptr+8:#x}]', 0x2c1: f'jae {start+0x771:#x}',
            0x2c7: f'mov rbx, qword ptr [r15 + {ptr:#x}]', 0x2e5: 'imul rax, r14, 0x510',
            0x2ec: 'add rbx, rax', 0x2ef: 'lea rdi, [rsp + 0x480]', 0x2f7: 'mov rsi, rbp',
            0x2fa: 'mov rdx, r12', 0x2fd: 'mov rcx, r13', 0x300: 'mov r8, rbx',
            0x303: f'call {MAPPED:#x}', 0x308: 'mov qword ptr [rsp + 8], r13',
            0x35e: 'lea r13, [rsp + 0x1c0]', 0x366: 'mov edx, 0xd8',
            0x36b: 'mov rdi, r13', 0x36e: 'mov rsi, r12',
            0x385: 'mov rdx, qword ptr [rsp + 8]', 0x38a: 'mov rcx, r13', 0x38d: 'call 0x4dd7010',
        }
        for delta, op in expected.items():
            check(' '.join(ins[start+delta]) == op, (hex(start+delta), op, ins[start+delta]))
        copy = start+0x371
        check(read('.text', copy, 6) == b'\xff\x15'+struct.pack('<i', 0x64df508-copy-6), 'insert copy')
        insertions.append(dict(entry=entries[start], checks={hex(start+k): v for k, v in expected.items()},
                               copy=copy, stride=0x510, table_pointer_offset=ptr))
    body = decode(MAPPED)
    check(body[0x58ec6af] == ('call', hex(MAIN)) and body[0x58ec6a1] == ('lea', 'rdi, [rsp + 0x68]')
          and body[0x58ec963] == ('movups', 'xmmword ptr [r14 + 0x18], xmm0')
          and body[0x58ec96d] == ('mov', 'qword ptr [r14 + 0x28], rax'), 'condition')
    for caller, site in triggers:
        check(decode(caller)[site] == ('call', hex(TRIGGER)), 'trigger xref')
    for caller, setup, site, src, size, copy, offset in callers:
        ins = decode(caller)
        addr = f'[rsp + {offset:#x}]'
        if caller == 0x59448b0:
            check(ins[setup] == ('lea', 'r15, '+addr) and ins[setup+5] == ('mov', 'rdi, r15')
                  and ins[src] == ('mov', 'rsi, r15'), 'child result')
        else:
            check(ins[setup] == ('lea', 'rdi, '+addr) and ins[src] == ('lea', 'rsi, '+addr), 'row')
        check(ins[site] == ('call', hex(SLAB)) and ins[size] == ('mov', 'edx, 0xa8')
              and ins[copy][0] == 'call'
              and read('.text', copy, 6) == b'\xff\x15'+struct.pack('<i', 0x64df508-copy-6), 'caller')
    for a, site in [(SLAB, 0x58ebc6c), (TRIGGER, 0x58ed440)]:
        check(decode(a)[site] == ('call', '0x5b72fa0'), 'collector')
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    doc = dict(target=dict(path=NODE, sha256=SHA), windows=[], comparisons=[], insertions=insertions)
    raw = placed = b''
    for a in SPECS:
        w, detail, before, after = compare(a, read, entries, rel, calls[a], len(raw))
        doc['windows'].append(w)
        doc['comparisons'].append(detail)
        raw += before
        placed += after
    import condition
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        result = condition.rebuild(Path(tmp), read, rel, entries)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        check(result == condition.rebuild(Path(tmp), read, rel, entries), 'condition drift')
    before, after, details, metadata = result
    for detail in details:
        e = detail['entry']
        print(hex(e['start']), 'raw', detail['stats']['raw_equal_bytes'], '/', e['end']-e['start'],
              'RELA', len(detail['relocations']), 'placed', detail['placed_sha256'], 'CFI padding delta',
              detail['padding_delta'], 'LSDA', len(detail['lsda'])//2, 'controls', detail['controls'])
    print('two condition builds agree, 3 vtables, 9 shifted slots rejected')
    check(details[0]['entry']['start'] == MAIN and details[0]['offset'] == 0, 'condition order')
    doc['condition'] = dict(offset=len(raw), results=details, metadata=metadata, direct_calls=calls[MAIN])
    doc['windows'].append(dict(id=PREFIX+'5a20830', target='node115', component='orderbook',
                              label='Perpetual trailing order description (0x5a20830)',
                              start=MAIN, end=entries[MAIN]['end'], target_body_sha256=details[0]['placed_sha256'],
                              source_kind='first-party clean-room rebuild',
                              boundary_basis='Complete #115 FDE and rustc 1.95.0 STT_FUNC, caller 0x58ec6af, ELF RELA placement',
                              source=dict(path=PATH+'/bodies.bin', encoding='binary', offset=len(raw),
                                          body_sha256=details[0]['placed_sha256']),
                              evidence=PATH+'/README.md', relocations=None))
    raw += before
    placed += after
    files = {'windows.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode(),
             'bodies.bin': placed, 'unplaced.bin': raw}
    for name, contents in files.items():
        path = HERE/name
        if args.write:
            path.write_bytes(contents)
        check(path.read_bytes() == contents, name)
    if args.register:
        sys.path.insert(0, str(ITEMS/'RE-006-node115-orderbook-fde-rebuild'))
        import register
        register.PACKET, register.PREFIX = PATH, PREFIX
        register.PINNED = (*files, 'README.md', 'rows.py', 'slab.rs', 'trigger.rs', 'market.rs',
                           'row.rs', 'children.rs', 'mapped.rs', 'trailing.rs', 'condition.py')
        register.main()
    elif not args.write:
        known = {w['id']: w for w in text.byte_progress.load_registry(ROOT)['windows']}
        check(all(known[w['id']] == w for w in doc['windows']), 'registered windows')


if __name__ == '__main__':
    main()
