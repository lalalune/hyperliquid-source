"""Static comparison of the node 115 waiting-trigger insertion pair 0x5919780..0x5919fbd and 0x5919fc0..0x591a7fd.

types.rs and insert.rs are built with rustc 1.95.0 (ThinLTO, 2 codegen units). The two post-LTO instances of
insert::insert are placed at the target addresses with the destinations in CALLS, SLOTS and DATA, each of which is
checked against #115 first. Nothing built or captured is run, except the source's own test. See README.md.
"""
import argparse
import io
import json
import re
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

SIZE, CGU = 2109, 2
ROWS = {600: (0x5919780, 0x5495680), 234: (0x5919FC0, 0x5495210)}
COUNTS = {600: 0x15a8, 234: 0xa38}
FLAGS = ['rustc', '+1.95.0', '--edition', '2024', '-Copt-level=3', '-Coverflow-checks=yes']
ROLES = ('memcmp free free count_search gate error_drop row user_entry user_or_default memcpy wait_insert free free '
         'hash_user find stats_or_default count_entry count_or_default digest memcpy grow memcpy grow memcpy message '
         'error_vtable location unwrap event_drop abort event_drop abort row_drop error_drop abort order_drop resume '
         'row_drop order_drop resume abort').split()
# role: (symbol fragment, #115 callee). Entries of one generic stub share a fragment.
CALLS = dict(count_search=('12count_search', 0x57f3e50), gate=('4gate', None), error_drop=('types..L1Err', 0x44e0810),
             row=('6insert3row', 0x58ec4f0), user_entry=('10user_entry', 0x4dc5eb0),
             user_or_default=('15user_or_default', 0x4da81b0), wait_insert=('11wait_insert', 0x4dd7010),
             hash_user=('9hash_user', 0x4ef4560), find=('6insert4find', 0x4eff000),
             stats_or_default=('16stats_or_default', 0x582c250), count_entry=('10user_entry', 0x4dc85c0),
             count_or_default=('15user_or_default', 0x4da4fb0), digest=('6digest', 0x421dc00),
             event_drop=('types..Event', 0x5947550), row_drop=('types..Row', 0x5953470),
             order_drop=('types..Terms', 0x5957f70), resume=('_Unwind_Resume', 0x63f0a50))
# role: (symbol fragment, GOT slot, resolved function or dynamic symbol)
SLOTS = dict(memcmp=('memcmp', 0x64dfb50, 'memcmp'), memcpy=('memcpy', 0x64df508, 'memcpy'),
             free=('_rjem_sdallocx', 0x64df4a0, 0x635de30), grow=('8grow_one', 0x64e5a28, 0x59630a0),
             unwrap=('13unwrap_failed', 0x64df6a0, 0x1680c30), abort=('16panic_in_cleanup', 0x64df4c0, 0x1680cab))
DATA = dict(message=0x7d3212, error_vtable=0x648c5f8, location=0x648b990)
MESSAGE = b'called `Result::unwrap()` on an `Err` value'
VTABLE = (0x44e0810, 112, 16, 0x46ef6d0)  # drop, size, alignment, Debug::fmt
LOCATION = (b'l1/src/dex_registry/clearinghouses.rs', 11, 29)
CONTROLS = {
    'codegen-units-16': (16, []),
    'error-without-aligned-payload': (CGU, [('types.rs', 'pub struct Wide(pub u128, pub [u64; 10]);', 'pub struct Wide(pub [u64; 12]);')]),
    'scope-as-temporary': (CGU, [('insert.rs', 'gate(ex, &scope)', 'gate(ex, &Scope::User { user: *user, reduce_only: order.terms.reduce_only })'),
                                 ('insert.rs', '    let scope = Scope::User { user: *user, reduce_only: order.terms.reduce_only };\n', '')]),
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
        for role, (_, dest) in CALLS.items():
            check(dest is None or role == 'resume' or dest in self.entries, role)
        for _, gate in ROWS.values():
            check(gate in self.entries, 'gate')
        for role, (_, slot, dest) in SLOTS.items():
            check(self.rel[slot] == dest and (isinstance(dest, str) or role == 'free' or dest in self.entries), role)
        check(self.read('.rodata', DATA['message'], len(MESSAGE)) == MESSAGE, 'message')
        v = DATA['error_vtable']
        size, align = struct.unpack('<QQ', self.read('.data.rel.ro', v + 8, 16))
        check((self.rel[v], size, align, self.rel[v + 24]) == VTABLE, 'error vtable')
        n, line, col = struct.unpack('<QII', self.read('.data.rel.ro', DATA['location'] + 8, 16))
        check((self.read('.rodata', self.rel[DATA['location']], n), line, col) == LOCATION, 'location')


def build(tmp, cgu=CGU, edits=()):
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    files = {n: (HERE / n).read_text() for n in ('types.rs', 'insert.rs')}
    for name, a, b in edits:
        check(files[name].count(a) == 1, 'control edit')
        files[name] = files[name].replace(a, b)
    if any('u64; 12' in b for _, _, b in edits):
        check('same(size_of::<Result<u64, L1Err>>(), 0x70)' in files['insert.rs'], 'layout assert')
        files['insert.rs'] = files['insert.rs'].replace('same(size_of::<Result<u64, L1Err>>(), 0x70)', 'same(size_of::<Result<u64, L1Err>>(), 0x68)')
    for n, s in files.items():
        (tmp / n).write_text(s)

    def run(*args):
        r = subprocess.run(FLAGS + list(args), capture_output=True, text=True, cwd=tmp)
        check(r.returncode == 0, r.stderr[-3000:])
    run('--crate-type=rlib', '-Crelocation-model=pic', '-Cembed-bitcode=yes', 'types.rs')
    run('--crate-type=staticlib', '-Crelocation-model=pic', '-Clto=thin', '-Ccodegen-units=%d' % cgu, '-Csave-temps',
        '--extern', 'types=libtypes.rlib', 'insert.rs')
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(tmp.glob('insert.insert.*.rcgu.o'))]


def bodies(objects):
    found = {}
    for o in objects:
        for s in o.get_section_by_name('.symtab').iter_symbols():
            if '6insert6insert17h' in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF':
                sec = o.get_section(s['st_shndx'])
                check(sec.name == '.text.' + s.name and s['st_value'] == 0 and s['st_size'] == sec.data_size, 'extent')
                n, = [n for n, off in COUNTS.items() if struct.pack('<I', off) in sec.data()]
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
            frag, dest = CALLS[role]
            dest = dest or ROWS[n][1]
            check(frag in name, role + ' ' + name)
        elif role in SLOTS:
            frag, dest, _ = SLOTS[role]
            kind = 9
            check(frag in name, role + ' ' + name)
        else:
            dest, kind = DATA[role], 2
            if role == 'message':
                obj, z = text.definition(objects, o, sym)
                p = z['st_value'] + r['r_addend'] + 4
                check(obj.get_section(z['st_shndx']).data()[p:p + len(MESSAGE)] == MESSAGE, 'built message')
        check((r['r_info_type'], r['r_addend']) == (kind, -4), 'field ' + role)
        rows.append(dict(offset=r['r_offset'], kind=kind, symbol=re.sub(r'(Lanon\.)[0-9a-f]+', r'\1', old.slab.stable(name)),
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
    for n, (start, _) in ROWS.items():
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
        records.append(dict(start=start, end=start + SIZE, layout_words=n, target_body_sha256=sha(target), source_offset=len(blob),
                            source_length=SIZE, source_body_sha256=sha(raw), codegen_units=CGU, stats=stats, relocations=rows, unwind=unwind))
        blob += raw
        print(hex(start), 'raw', stats['raw_equal_bytes'], '/', SIZE, 'fields', len(rows), 'placed', SIZE, '/', SIZE)
        print('  unwind', json.dumps(unwind))
        print('  rejected', SIZE - len(mask), 'byte mutations and', len(rows), 'shifted destinations')
    controls = {}
    for key, (cgu, edits) in CONTROLS.items():
        found = bodies(build(out / key, cgu, edits))
        controls[key] = {hex(ROWS[n][0]): dict(length=found[n][2].data_size, body_sha256=sha(found[n][2].data())) for n in ROWS}
        for n in ROWS:
            check(found[n][2].data() != blob[SIZE * list(ROWS).index(n):][:SIZE], 'control equals ' + key)
        print('(negative)', key, 'lengths', [v['length'] for v in controls[key].values()])
    result = dict(target_sha256=old.SHA, toolchain='rustc 1.95.0', records=records, controls=controls)
    for name, data in (('bodies.bin', blob), ('compiled.json', (json.dumps(result, indent=1) + '\n').encode())):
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
