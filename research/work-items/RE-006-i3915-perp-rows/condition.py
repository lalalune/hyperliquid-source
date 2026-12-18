"""Formatter replay adapted from the MIT trailing-text comparator for perp_meta."""
import io
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile
from compare import (LINKS, TABLES, DATA, PRICE, TEXT, SPECS as SPOT, byte_progress, check, controls,
                     definition, frame_parts, linked_frame, name_of, place, sha, source_location,
                     stable, symbols, u32)

HERE = Path(__file__).resolve().parent
FMT = HERE.parents[2]/'research/work-items/RE-006-i3915-trailing-text'
MAIN = 0x5a20830
LOC = {'market': 0x64768a8, 'diff': 0x6478258, 'string_loc': 0x64b80e8}
ROLES = ('above below ' + PRICE + 'str amount pair format ' + TEXT*2
         + 'alloc alloc hi bias denominator hundred amount percent format string full format '
         + 'free '*3 + 'market unwrap '*3 + 'message debug string_loc expect '*2
         + 'diff sub '*3 + 'error error free free free resume')
SPECS = {MAIN: ('trailing', ROLES)}
SPECS.update((a, spec) for a, spec in SPOT.items() if spec[0] != 'trailing')


def build(tmp):
    flags = ['rustc', '+1.95.0', '--edition', '2024', '-Copt-level=3', '-Coverflow-checks=yes']
    subprocess.run(flags + ['-Crelocation-model=pie', '--crate-type=rlib', '-Cembed-bitcode=yes',
                            str(FMT/'amount.rs')], cwd=tmp, check=True)
    subprocess.run(flags + ['-Crelocation-model=pic', '--crate-type=staticlib', '-Ccodegen-units=4',
                            '-Clto=thin', '-Csave-temps', '--extern', 'amount=libamount.rlib',
                            str(HERE/'trailing.rs')], cwd=tmp, check=True)
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(tmp.glob('trailing.*.rcgu.o'))
            if p.name.startswith(('trailing.trailing.', 'trailing.amount.'))]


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
                expected = {'market': (56, 24, 163, 38), 'diff': (76, 15, 287, 28)}
                check(Path(path).name == 'market.rs' and filename == 'l1/src/perp_meta.rs'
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


def rebuild(tmp, read, relative, entries):
    personality, = [va for va, addr in relative.items() if addr == 0x5cad7b0]
    return compare(build(tmp), read, relative, entries, personality)
