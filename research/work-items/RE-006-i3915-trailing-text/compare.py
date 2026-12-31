"""RE-006 #3915. Rebuild trailing trigger description and follow fmt callbacks."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PATH = HERE.relative_to(ROOT).as_posix()
ITEMS = ROOT/'research/work-items'
sys.path.insert(0, str(ITEMS/'RE-006-i3915-children'))
from verify import (NODE, SHA, byte_progress, check, fde_extents, frame_parts,
                    linked_frame, sha, source_location, stable, u32)

MAIN = 0x5a20e80
PREFIX = 'node115-trailing-condition-'
# Binding hypotheses from the target. Same role sequence for both to_string paths.
PRICE = 'hi bias scale '
TEXT = PRICE + 'float writer empty write '
ROLES = ('above below ' + PRICE + 'str amount pair format ' + TEXT*2
         + 'alloc alloc hi bias denominator hundred amount percent format string full format '
         + 'free '*3 + 'token unwrap '*3 + 'message debug string_loc expect '*2
         + 'spot bounds '*2 + 'diff sub '*2 + 'spot bounds diff sub error error free free free resume')
# Symbol fragment, relocation kind, destination, optional GOT pointee.
LINKS = {
    'str': ('$$RF$T$', 2, 0x5616320), 'string': ('3fmt7Display3fmt', 2, 0x59dbfb0),
    'amount': ('amount..Amount', 9, 0x64e5a68, 0x44e5c20),
    'float': ('5floatd', 9, 0x64e0a78, 0x1688740),
    'format': ('format_inner', 9, 0x64df6e8, 0x141e3a0),
    'write': ('3fmt5write', 9, 0x64df6f0, 0x1680500),
    'pad': ('Formatter3pad', 9, 0x64df720, 0x167fa70),
    'unwrap': ('option13unwrap_failed', 9, 0x64df830, 0x1680c10),
    'expect': ('result13unwrap_failed', 9, 0x64df6a0, 0x1680c30),
    'bounds': ('panic_bounds_check', 9, 0x64df620, 0x1680cbf),
    'sub': ('panic_const_sub_overflow', 9, 0x64df848, 0x1681e40),
    'alloc': ('_rjem_malloc', 9, 0x64df480, 0x6355830),
    'free': ('_rjem_sdallocx', 9, 0x64df4a0, 0x635de30),
    'error': ('handle_error', 9, 0x64df498, 0x141e264),
    'memcpy': ('memcpy', 9, 0x64df508),
    'reserve': ('do_reserve_and_handle', 4, 0x5963a10),
    'resume': ('_Unwind_Resume', 4, 0x63f0a50),
}
DATA = {
    'above': (0x93a7a2, 5), 'below': (0x93a79d, 5), 'pair': (0x444a44, 5),
    'percent': (0x431ae6, 4), 'empty': (0x43b857, 2), 'full': (0x44f673, 39),
    'hi': (0x451210, 16), 'bias': (0x450170, 16), 'scale': (0x91b7c0, 2048),
    'denominator': (0x459510, 8), 'hundred': (0x459498, 8),
    'message': (0x93a961, 55), 'error_text': (0x93a108, 5),
}
LOC = {'token': 0x64768d8, 'spot': 0x6476678, 'diff': 0x6476a30, 'string_loc': 0x64b80e8}
TABLES = {'writer': (0x64b80b8, [0x5a4b8d0, 24, 8, 0x59dbf00, 0x59dbdf0, 0x4f2cdb0]),
          'nested': (0x649f870, [0x4f32a80, 24, 8, 0x4eff4e0, 0x4eff3d0, 0x4f2cdb0]),
          'debug': (0x64b8358, [0, 0, 1, 0x59dbc20])}
# Select local methods in the object containing their vtable.
SPECS = {
    MAIN: ('trailing', ROLES), 0x5616320: ('$$RF$T$', 'pad'),
    0x44e5c20: ('amount..Amount', 'float empty write'),
    0x59dbfb0: ('3fmt7Display3fmt', 'pad'), 0x59dbc20: ('5ErrorNt', 'error_text'),
    0x4f2cdb0: ('9write_fmt', 'nested write'),
}
for _, (drop, _, _, string, char, _) in [TABLES['writer'], TABLES['nested']]:
    SPECS[drop] = ('drop_in_place', 'free')
    SPECS[string] = ('9write_str', 'memcpy reserve')
    SPECS[char] = ('10write_char', 'reserve')


def build(tmp):
    flags = ['rustc', '+1.95.0', '--edition', '2024', '-Copt-level=3', '-Coverflow-checks=yes']
    subprocess.run(flags + ['-Crelocation-model=pie', '--crate-type=rlib', '-Cembed-bitcode=yes',
                            str(HERE/'amount.rs')], cwd=tmp, check=True)
    subprocess.run(flags + ['-Crelocation-model=pic', '--crate-type=staticlib', '-Ccodegen-units=4',
                            '-Clto=thin', '-Csave-temps', '--extern', 'amount=libamount.rlib',
                            str(HERE/'trailing.rs')], cwd=tmp, check=True)
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(tmp.glob('trailing.*.rcgu.o'))
            if p.name.startswith(('trailing.trailing.', 'trailing.amount.'))]


def name_of(o, s):
    return s.name or o.get_section(s["st_shndx"]).name


def symbols(o):
    return o.get_section_by_name('.symtab')


def definition(objects, o, s):
    if s['st_shndx'] != 'SHN_UNDEF':
        return o, s
    pair, = [(e, z) for e in objects for z in symbols(e).get_symbol_by_name(s.name) or []
             if z['st_shndx'] != 'SHN_UNDEF']
    return pair


def place(a, raw, rows, names):
    b = bytearray(raw)
    last = 0
    for r, role in zip(rows, names.split(), strict=True):
        k = LINKS[role][1] if role in LINKS else 2
        i = r['offset']
        check(r['role'] == role and r['kind'] == k and r['width'] == 4 and r['addend'] == -4
              and i >= last and b[i:i+4] == bytes(4), 'RELA')
        struct.pack_into('<i', b, i, r['dest']-4-a-i)
        last = i+4
    return bytes(b)


def controls(a, raw, rows, names, target):
    def reject(b, rr):
        try:
            candidate = place(a, b, rr, names)
        except ValueError:
            return
        check(candidate != target, 'accepted corruption')
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        reject(bad, rows)
    for i, r in enumerate(rows):
        for change in (dict(dest=r['dest']+8), dict(kind=0), dict(addend=0)):
            reject(raw, rows[:i]+[dict(r, **change)]+rows[i+1:])
    reject(raw[:-1], rows)
    reject(raw, rows[:-1])
    return len(raw)+3*len(rows)+2


def compare(objects, read, relative, fdes, personality):
    functions = [(o, s) for o in objects for s in symbols(o).iter_symbols()
                 if s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF']
    selected = {}
    for a, (frag, _) in SPECS.items():
        matches = [(o, s) for o, s in functions if (frag == s.name if a == MAIN else frag in s.name)]
        if len(matches) > 1:
            parent = 0x4f2cdb0 if a in TABLES['nested'][1][:5] else MAIN
            matches = [(o, s) for o, s in matches if o is selected[parent][0]]
        selected[a], = matches

    metadata = {}
    def bind(o, sym, role):
        if role in LINKS:
            frag, _, dest, *pointee = LINKS[role]
            check(frag in name_of(o, sym), 'function '+role)
            if pointee:
                check(relative[dest] == pointee[0] and pointee[0] in fdes, 'GOT '+role)
            callee = pointee[0] if pointee else dest
            if callee in selected:
                same_symbol(o, sym, callee)
            return dest
        if role in LOC:
            dest = LOC[role]
            path, line, col = source_location(objects, o, sym)
            n, l, c = struct.unpack('<QII', read('.data.rel.ro', dest+8, 16))
            filename = read('.rodata', relative[dest], n).decode()
            if role == 'string_loc':
                check((path, line, col) == (filename, l, c), role)
            else:
                expected = {'token': (29, 23, 119, 33), 'spot': (35, 36, 590, 25),
                            'diff': (39, 9, 1055, 9)}
                check(path.endswith('/meta.rs') and filename == 'l1/src/spot_meta.rs'
                      and (line, col, l, c) == expected[role], role)
            metadata[role] = dict(address=dest, source=[Path(path).name, line, col],
                                  target=[filename, l, c])
            return dest
        obj, z = definition(objects, o, sym)
        sec = obj.get_section(z['st_shndx'])
        pos = z['st_value']
        if role in DATA:
            dest, n = DATA[role]
            blob = sec.data()[pos:pos+n]
            check(len(blob) == n and blob == read('.rodata', dest, n), 'literal '+role)
            metadata[role] = dict(address=dest, length=n, sha256=sha(blob))
            return dest
        dest, words = TABLES[role]
        check(pos == 0 and sec.data_size == 8*len(words), 'table extent')
        source = bytearray(sec.data())
        target = bytearray(read('.data.rel.ro', dest, len(source)))
        links = obj.get_section_by_name('.rela'+sec.name)
        slots = [i*8 for i, w in enumerate(words) if w in selected]
        check([i for i in range(0, len(source), 8) if dest+i in relative] == slots, 'vtable RELATIVE')
        for i, r in zip(slots, links.iter_relocations(), strict=True):
            check(r['r_offset'] == i and r['r_addend'] == 0 and r['r_info_type'] == 1
                  and source[i:i+8] == target[i:i+8] == bytes(8), 'table RELA')
            va = words[i//8]
            same_symbol(obj, symbols(obj).get_symbol(r['r_info_sym']), va)
            struct.pack_into('<Q', source, i, va)
            struct.pack_into('<Q', target, i, relative[dest+i])
            check(va == relative[dest+i], 'slot destination')
        check(source == target == struct.pack('<'+'Q'*len(words), *words), 'table '+role)
        for i in slots:
            bad = target.copy()
            struct.pack_into('<Q', bad, i, relative[dest+i]+8)
            check(bad != source, 'shifted vtable slot')
        metadata[role] = dict(address=dest, slots=slots, words=words, placed=source.hex())
        return dest

    def same_symbol(o, sym, dest):
        obj, s = definition(objects, o, sym)
        owner, func = selected[dest]
        check(obj is owner and s['st_shndx'] == func['st_shndx'] and s['st_value'] == 0,
              'symbol link '+hex(dest))

    results = []
    before, after = bytearray(), bytearray()
    for a, (_, roles) in SPECS.items():
        o, s = selected[a]
        idx = s['st_shndx']
        sec = o.get_section(idx)
        entry = fdes[a]
        n = entry['end']-a
        raw = sec.data()
        check(n == len(raw) == s['st_size'] and sec.name == '.text.'+s.name
              and not s['st_value'], 'extent '+hex(a))
        target = read('.text', a, n)
        rows = []
        rel = o.get_section_by_name('.rela'+sec.name)
        check(rel['sh_info'] == idx, 'wrong section')
        for role, r in zip(roles.split(), rel.iter_relocations(), strict=True):
            sym = symbols(o).get_symbol(r['r_info_sym'])
            dest = bind(o, sym, role)
            rows.append(dict(role=role, offset=r['r_offset'], width=4, symbol=stable(name_of(o, sym)),
                             kind=r['r_info_type'], addend=r['r_addend'], dest=dest))
        blob = place(a, raw, rows, roles)
        check(blob == target, 'placement '+hex(a))
        stats = byte_progress.compare(raw, target, rows)
        check(not stats['non_relocation_difference_offsets'], 'non-RELA')
        cie, frame, table = frame_parts(o, idx)
        head, record = linked_frame(cie, frame, entry, personality)
        f = entry['fde']
        linked = read('.eh_frame', f, u32(read('.eh_frame', f, 4), 0)+4)
        check(head == read('.eh_frame', entry['cie'], len(head)), 'CIE')
        delta = len(record)-len(linked)
        check(abs(delta) in (0, 4) and record[4:]+bytes(max(-delta, 0)) ==
              linked[4:]+bytes(max(delta, 0)), 'CFI '+hex(a))
        check(bool(table) == bool(entry['lsda']) and
              (not table or table == read('.gcc_except_table', entry['lsda'], len(table))), 'LSDA')
        count = controls(a, raw, rows, roles, target)
        for key in ('cie', 'fde', 'start') + (('lsda',) if table else ()):
            wrong = dict(entry)
            wrong[key] += 4
            check(linked_frame(cie, frame, wrong, personality) != (head, record), 'frame shift')
            count += 1
        if table:
            bad = bytearray(table)
            bad[4] ^= 1
            check(bad != read('.gcc_except_table', entry['lsda'], len(table)), 'LSDA corruption')
            count += 1
        results.append(dict(entry=entry, symbol=stable(s.name), offset=len(after), stats=stats,
                            relocations=rows, raw_sha256=sha(raw), placed_sha256=sha(blob),
                            raw_differences=[[i, x, y] for i, (x, y) in enumerate(zip(raw, target)) if x != y],
                            object_fde=frame.hex(), placed_fde=record.hex(), target_fde=linked.hex(),
                            cie=head.hex(), lsda=table.hex(), padding_delta=delta, controls=count))
        before.extend(raw)
        after.extend(blob)
    check(set(metadata) == DATA.keys() | LOC.keys() | TABLES.keys(), 'metadata incomplete')
    return before, after, results, metadata


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    data = (ROOT/NODE).read_bytes()
    check(sha(data) == SHA, 'node')
    for path, digest in [
        ('RE-004-i3908-b5-prices-at-precision/harness/l1/src/meta.rs',
         'fbc32129b36d0e1833074a4b06950e4205cad1dd85fb6bc220ca462eb6e5b1d8'),
        ('RE-006-i3915-children/verify.py',
         'b09651b86e928a4aa8d950880421c3914a7ecc29dbc8b15c04a71477ac66648c'),
    ]:
        check(sha((ITEMS/path).read_bytes()) == digest, path)
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    elf = ELFFile(io.BytesIO(data))
    def read(name, a, n):
        s = elf.get_section_by_name(name)
        i = a-s['sh_addr']
        check(0 <= i <= s['sh_size']-n, 'bounds')
        start = s['sh_offset']+i
        return data[start:start+n]

    records = fde_extents.eh_frame_records(data)[1]
    fdes = {r['start']: r for r in records}
    check(sum(r['start'] in SPECS for r in records) == len(SPECS), 'duplicate FDE')
    dyn = elf.get_section_by_name('.rela.dyn')
    relative = {r['r_offset']: r['r_addend'] for r in dyn.iter_relocations() if r['r_info_type'] == 8}
    personality, = [va for va, addr in relative.items() if addr == 0x5cad7b0]
    check(sha(read('.text', 0x5cad7b0, fdes[0x5cad7b0]['end']-0x5cad7b0)) ==
          'fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677', 'personality')
    for name, code, sym, dest in [('.rela.dyn', 6, 'memcpy', 0x64df508),
                                  ('.rela.plt', 7, '_Unwind_Resume', 0x63f0a50)]:
        rel = elf.get_section_by_name(name)
        names = elf.get_section(rel['sh_link'])
        slot, = [r['r_offset'] for r in rel.iter_relocations() if r['r_info_type'] == code
                 and names.get_symbol(r['r_info_sym']).name == sym]
        if code == 6:
            check(slot == dest, sym)
        else:
            check(read('.plt', dest, 6) == b'\xff\x25'+struct.pack('<i', slot-dest-6), sym)

    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def decode(a):
        return {i: (op, operands) for i, _, op, operands in
                cs.disasm_lite(read('.text', a, fdes[a]['end']-a), a)}
    caller = decode(0x58eeb20)
    check(decode(0x5944560)[0x5944849] == ('call', '0x58eeb20')
          and caller[0x58eeb50] == ('call', '0x58ecac0')
          and caller[0x58eedde] == ('lea', 'rdi, [rsp + 0x78]')
          and caller[0x58eedec] == ('call', hex(MAIN))
          and caller[0x58ef0fb] == ('movups', 'xmm0, xmmword ptr [rsp + 0x78]')
          and caller[0x58ef100] == ('movups', 'xmmword ptr [rbx + 0x18], xmm0')
          and caller[0x58ef104] == ('mov', 'rax, qword ptr [rsp + 0x88]')
          and caller[0x58ef10c] == ('mov', 'qword ptr [rbx + 0x28], rax'), 'condition field')
    print('0x5944849 -> 0x58eeb20, 0x58eedec -> 0x5a20e80 -> row +24..48')
    def run():
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            return compare(build(Path(tmp)), read, relative, fdes, personality)
    first = run()
    check(first == run(), 'rebuild drift')
    raw, placed, results, metadata = first
    for r in results:
        e = r['entry']
        print(hex(e['start']), 'raw', r['stats']['raw_equal_bytes'], '/', e['end']-e['start'],
              'RELA', len(r['relocations']), 'placed', r['placed_sha256'], 'CFI padding delta',
              r['padding_delta'], 'LSDA', len(r['lsda'])//2, 'controls', r['controls'])
    print('two builds agree, 3 vtables, 9 shifted slots rejected, literal bytes', sum(n for _, n in DATA.values()))
    window = dict(id=PREFIX+'5a20e80', target='node115', component='orderbook',
                  label='Spot trailing order activation, retracement and best condition (0x5a20e80)',
                  start=MAIN, end=fdes[MAIN]['end'], target_body_sha256=results[0]['placed_sha256'],
                  source_kind='first-party clean-room rebuild',
                  boundary_basis='Complete node #115 .text FDE and rustc 1.95.0 STT_FUNC, condition field in mapped child builder, ELF RELA placement',
                  source=dict(path=PATH+'/bodies.bin', encoding='binary', offset=0,
                              body_sha256=results[0]['placed_sha256']), evidence=PATH+'/README.md',
                  relocations=None)
    doc = dict(target=dict(path=NODE, sha256=SHA), windows=[window], results=results, metadata=metadata)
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
        register.PINNED = (*files, 'README.md', 'compare.py', 'trailing.rs', 'amount.rs')
        register.main()
    elif not args.write:
        known = {w['id']: w for w in byte_progress.load_registry(ROOT)['windows']}
        check(known[window['id']] == window, 'registered window')


if __name__ == '__main__':
    main()
