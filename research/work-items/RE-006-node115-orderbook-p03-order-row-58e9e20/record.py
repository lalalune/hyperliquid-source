"""Static comparison of the node 115 order-to-row conversion pair 0x58e9e20..0x58ea8c9 and 0x58ea8d0..0x58eb379.

time.rs, types.rs and convert.rs are built with rustc 1.95.0 (ThinLTO, 2 codegen units). The two post-LTO instances of
convert::convert are placed at the target addresses with the destinations in CALLS and SLOTS, each of which is checked
against #115 first. Nothing built or captured is run, except the source's own tests. See README.md.
"""
import argparse
import io
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-006-i3915-trigger-row')]
import byte_progress
import compare_trigger as old

SIZE, CGU = 2729, 2
ROWS = {'spot': 0x58E9E20, 'perp': 0x58EA8D0}
FLAGS = ['rustc', '+1.95.0', '--edition', '2021', '-Copt-level=3', '-Coverflow-checks=yes']
ROLES = ('layout_error layout_error malloc memcpy slab memcpy malloc memcpy trigger free collect row_drop_a free memcpy '
         'free order_drop row_drop_a free row_drop_b abort abort free free resume').split()
# role: (symbol fragment, #115 callee per instance). The row drop exists twice in #115 and twice in the build.
CALLS = dict(slab=('_slab', 0x58EB380, 0x58EB9D0), trigger=('_trigger', 0x58ECAC0, 0x58ED0F0),
             collect=('12collect_rows', 0x5B304D0, 0x5B30830), row_drop_a=('types..Row', 0x5B1E430, 0x5B1E430),
             row_drop_b=('types..Row', 0x5953470, 0x5953470), order_drop=('types..Terms', 0x5957F70, 0x5957F70),
             resume=('_Unwind_Resume', 0x63F0A50, 0x63F0A50))
# role: (symbol fragment, GOT slot, resolved function or dynamic symbol)
SLOTS = dict(memcpy=('memcpy', 0x64DF508, 'memcpy'), malloc=('_rjem_malloc', 0x64DF480, 0x6355830),
             free=('_rjem_sdallocx', 0x64DF4A0, 0x635DE30), layout_error=('12handle_error', 0x64DF498, 0x141E264),
             abort=('16panic_in_cleanup', 0x64DF4C0, 0x1680CAB))
ITER = '    let rows = children.into_iter().map(|c| V::child(book, &user, meta, &id, &time, &linked, c));\n    row.children = collect_rows(rows);\n'
FIELDS = 'pub struct Resting { pub head: (Option<u64>, Option<u64>), pub untriggered: bool, pub sz: u64, pub orig: u64, pub priority: Option<u32>, pub user: User, pub tif: Tif, pub terms: Terms, pub id: u64 }'
CONTROLS = {
    'codegen-units-1': (1, []),
    'iterator-as-temporary': (CGU, [('convert.rs', ITER, ITER.split('\n')[1].replace('collect_rows(rows)', 'collect_rows(' + ITER.split('\n')[0][15:-1] + ')') + '\n')]),
    'record-declared-in-layout-order': (CGU, [('types.rs', FIELDS, '#[repr(C)]\npub struct Resting { pub head: (Option<u64>, Option<u64>), pub terms: Terms, pub priority: Option<u32>, pub sz: u64, pub orig: u64, pub id: u64, pub user: User, pub untriggered: bool, pub tif: Tif }')]),
    'no-unit-steering': (CGU, [('convert.rs', 'fill_i0 3 fill_i1 4 fill_i2 5 fill_i3 6 fill_i4 7 fill_i5 8 fill_i6 9 fill_i7 10', '')]),
}
check, sha, text = old.check, old.sha, old.text


class Node:
    def __init__(self):
        self.data = (ROOT / old.NODE).read_bytes()
        check(sha(self.data) == old.SHA, old.NODE)
        self.elf = ELFFile(io.BytesIO(self.data))
        self.entries = {e['start']: e for e in old.fde_extents.eh_frame_records(self.data)[1]}
        dyn = self.elf.get_section_by_name('.dynsym')
        self.rel = {r['r_offset']: r['r_addend'] if r['r_info_type'] == 8 else dyn.get_symbol(r['r_info_sym']).name
                    for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations()}

    def read(self, name, va, n):
        s = self.elf.get_section_by_name(name)
        check(0 <= va - s['sh_addr'] <= s['sh_size'] - n, name)
        pos = s['sh_offset'] + va - s['sh_addr']
        return self.data[pos:pos + n]

    def audit_destinations(self):
        for role, (_, *dests) in CALLS.items():
            check(all(role == 'resume' or d in self.entries for d in dests), role)
        for role, (_, slot, dest) in SLOTS.items():
            check(self.rel[slot] == dest and (isinstance(dest, str) or role in ('free', 'malloc') or dest in self.entries), role)


def build(tmp, cgu=CGU, edits=()):
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    files = {n: (HERE / n).read_text() for n in ('time.rs', 'types.rs', 'convert.rs')}
    for name, a, b in edits:
        check(files[name].count(a) == 1, 'control edit')
        files[name] = files[name].replace(a, b)
    for n, s in files.items():
        (tmp / n).write_text(s)

    def run(*args):
        r = subprocess.run(FLAGS + list(args), capture_output=True, text=True, cwd=tmp)
        check(r.returncode == 0, r.stderr[-3000:])
    rlib = ['--crate-type=rlib', '-Crelocation-model=pic', '-Cembed-bitcode=yes', '-Ldependency=.']
    run(*rlib, 'time.rs')
    run(*rlib, '-Ccodegen-units=2', '--extern', 'time=libtime.rlib', 'types.rs')
    run('--crate-type=staticlib', '-Crelocation-model=pic', '-Clto=thin', '-Ccodegen-units=%d' % cgu, '-Csave-temps',
        '-Ldependency=.', '--extern', 'types=libtypes.rlib', 'convert.rs')
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(tmp.glob('convert.convert.*.rcgu.o'))]


def bodies(objects):
    found = {}
    for o in objects:
        for s in o.get_section_by_name('.symtab').iter_symbols():
            if '7convert7convert17h' in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF':
                sec = o.get_section(s['st_shndx'])
                check(sec.name == '.text.' + s.name and s['st_value'] == 0 and s['st_size'] == sec.data_size, 'extent')
                used = [text.name_of(o, o.get_section_by_name('.symtab').get_symbol(r['r_info_sym']))
                        for r in o.get_section_by_name('.rela' + sec.name).iter_relocations()]
                n, = [n for n in ROWS if any(n + '_slab' in u for u in used)]
                check(n not in found, 'duplicate')
                found[n] = o, s, sec
    check(sorted(found) == sorted(ROWS), 'instances')
    return found


def examine(objects, node, n):
    o, s, sec = bodies(objects)[n]
    rows = []
    check(sec.data_size == SIZE, 'size')
    for r, role in zip(o.get_section_by_name('.rela' + sec.name).iter_relocations(), ROLES, strict=True):
        sym = o.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        name, kind = text.name_of(o, sym), 4
        if role in CALLS:
            frag, *dests = CALLS[role]
            dest = dests[list(ROWS).index(n)]
            check(frag in name, role + ' ' + name)
        else:
            frag, dest, _ = SLOTS[role]
            kind = 9
            check(frag in name, role + ' ' + name)
        check((r['r_info_type'], r['r_addend']) == (kind, -4), 'field ' + role)
        rows.append(dict(offset=r['r_offset'], kind=kind, symbol=old.slab.stable(name),
                         role=role, base=dest, addend=-4, width=4))
    return sec.data(), rows, old.frame_parts(o, s['st_shndx'])


def place(raw, rows, start):
    blob = bytearray(raw)
    for r in rows:
        struct.pack_into('<i', blob, r['offset'], r['base'] + r['addend'] - start - r['offset'])
    return bytes(blob)


def audit(out, write):
    node = Node()
    node.audit_destinations()
    first, second = build(out / 'a'), build(out / 'b')
    blob, records = b'', []
    for n, start in ROWS.items():
        entry = node.entries[start]
        check(entry['end'] == start + SIZE, 'FDE extent')
        target = node.read('.text', start, SIZE)
        raw, rows, parts = got = examine(first, node, n)
        check(got == examine(second, node, n), 'two builds')
        check(all(raw[r['offset']:r['offset'] + 4] == bytes(4) for r in rows), 'field contents')
        check(place(raw, rows, start) == target, 'full placement')
        stats = byte_progress.compare(raw, target, rows)
        check(stats['relocation_qualified'] and stats['relocation_bytes'] == 4 * len(rows), 'non-field difference')
        mask = {r['offset'] + j for r in rows for j in range(4)}
        for i in set(range(SIZE)) - mask:
            bad = bytearray(raw)
            bad[i] ^= 1
            check(place(bad, rows, start) != target, 'non-field mutation')
        for i, r in enumerate(rows):
            check(place(raw, rows[:i] + [dict(r, base=r['base'] + 1)] + rows[i + 1:], start) != target, 'wrong destination')
        personality, = [va for va, dest in node.rel.items() if dest == 0x5cad7b0]
        cie, _ = old.linked_frame(*parts[:2], entry, personality)
        lsda = node.read('.gcc_except_table', entry['lsda'], len(parts[2]))
        unwind = dict(cie_equal=cie == node.read('.eh_frame', entry['cie'], len(cie)), lsda_length=len(lsda),
                      lsda_differing_offsets=[i for i, (a, b) in enumerate(zip(parts[2], lsda)) if a != b])
        records.append(dict(start=start, end=start + SIZE, instance=n, target_body_sha256=sha(target), source_offset=len(blob),
                            source_length=SIZE, source_body_sha256=sha(raw), codegen_units=CGU, stats=stats, relocations=rows, unwind=unwind))
        blob += raw
        print(hex(start), 'raw', stats['raw_equal_bytes'], '/', SIZE, 'fields', len(rows), 'placed', SIZE, '/', SIZE)
        print('  unwind', json.dumps(unwind, sort_keys=True))
        print('  rejected', SIZE - len(mask), 'byte mutations and', len(rows), 'shifted destinations')
    controls = {}
    for key, (cgu, edits) in CONTROLS.items():
        found = bodies(build(out / key, cgu, edits))
        controls[key] = {hex(ROWS[n]): dict(length=found[n][2].data_size, body_sha256=sha(found[n][2].data())) for n in ROWS}
        for n in ROWS:
            check(found[n][2].data() != blob[SIZE * list(ROWS).index(n):][:SIZE], 'control equals ' + key)
        print('(negative)', key, 'lengths', [v['length'] for v in controls[key].values()])
    result = dict(target_sha256=old.SHA, toolchain='rustc 1.95.0', records=records, controls=controls)
    for name, data in (('bodies.bin', blob), ('compiled.json', (json.dumps(result, indent=1, sort_keys=True) + '\n').encode())):
        if write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, 'drift in ' + name)
        print(name, sha(data))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
