"""Static comparison of the node 115 spot trigger row builder 0x58ecac0..0x58ed0e1 (complete extent).

amount.rs, meta.rs and trigger.rs are built as three ThinLTO inputs with rustc 1.95.0. The post-LTO body of
trigger::normal is placed at the target address with the destination table that RE-006-i3915-trigger-row checks against
#115 (literals, GOT slots, call targets, panic Locations). Nothing built here is run except the source's own tests.

The metadata input is built with LLVM -likely-branch-weight=1024. At the default 2000 two cold blocks swap places. The
control build keeps that difference on record. See README.md: the flag is not inferred to be original.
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

ROW, SIZE = old.ROW, 1569
WEIGHT, CONTROLS = 1024, (1200, 2000)
FLAGS = ['rustc', '+1.95.0', '--edition', '2024', '-Copt-level=3', '-Coverflow-checks=yes']
ROLES = ('lookup at char hash char integer join format hi bias scale alloc last purr scale '
         'describe scale children kind hi bias token unwrap token unwrap token unwrap spot1 '
         'bounds diff sub diff sub error vector abort free resume free resume').split()
NODE_LOC = {'token': (119, 33), 'diff': (1055, 9), 'spot1': (590, 25)}
FILES = {'token': 'meta.rs', 'diff': 'trigger.rs', 'spot1': 'trigger.rs'}
check, sha, text = old.check, old.sha, old.text


class Node:
    def __init__(self):
        self.data = (ROOT / old.NODE).read_bytes()
        check(sha(self.data) == old.SHA, old.NODE)
        self.elf = ELFFile(io.BytesIO(self.data))
        self.entries = {e['start']: e for e in old.fde_extents.eh_frame_records(self.data)[1]}
        self.rel = {r['r_offset']: r['r_addend'] for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations()
                    if r['r_info_type'] == 8}

    def read(self, name, va, n):
        s = self.elf.get_section_by_name(name)
        check(0 <= va - s['sh_addr'] <= s['sh_size'] - n, name)
        pos = s['sh_offset'] + va - s['sh_addr']
        return self.data[pos:pos + n]


def build(tmp, weight):
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)

    def run(*args):
        r = subprocess.run(FLAGS + list(args), capture_output=True, text=True, cwd=tmp)
        check(r.returncode == 0, r.stderr[-3000:])
    run('-Crelocation-model=pie', '--crate-type=rlib', '-Cembed-bitcode=yes', str(HERE / 'amount.rs'))
    run('-Crelocation-model=pic', '--crate-type=rlib', '-Cembed-bitcode=yes', '-Ccodegen-units=1',
        '-Cllvm-args=-likely-branch-weight=%d' % weight, str(HERE / 'meta.rs'))
    run('-Crelocation-model=pic', '--crate-type=staticlib', '-Ccodegen-units=64', '-Clto=thin', '-Csave-temps',
        '--extern', 'amount=libamount.rlib', '--extern', 'meta=libmeta.rlib', str(HERE / 'trigger.rs'))
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(tmp.glob('trigger.*.rcgu.o'))
            if p.name.startswith(('trigger.trigger.', 'trigger.amount.', 'trigger.meta.'))]


def examine(objects, node):
    (o, s), = [(o, s) for o in objects for s in text.symbols(o).iter_symbols()
               if '6normal17h' in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF']
    sec = o.get_section(s['st_shndx'])
    check(sec.name == '.text.' + s.name and s['st_value'] == 0 and s['st_size'] == sec.data_size == SIZE, 'extent')
    rows, data = [], {}
    for r, role in zip(o.get_section_by_name('.rela' + sec.name).iter_relocations(), ROLES, strict=True):
        sym = text.symbols(o).get_symbol(r['r_info_sym'])
        name, kind, addend = text.name_of(o, sym), 2, 4 if role == 'last' else -4
        if role in old.LINKS:
            frag, kind, dest, *slot = old.LINKS[role]
            check(frag in name, name)
            check(node.rel[dest] == slot[0] and slot[0] in node.entries if slot
                  else role == 'resume' or dest in node.entries, role)
        elif role in old.DATA:
            va, length = old.DATA[role]
            obj, z = text.definition(objects, o, sym)
            start = z['st_value'] + r['r_addend'] + 4
            literal = obj.get_section(z['st_shndx']).data()[start:start + length]
            check(literal == node.read('.rodata', va, length), role)
            data[role] = dict(address=va, size=length, sha256=sha(literal))
            dest = va - r['r_addend'] - 4
        else:
            dest = old.LOC[role]
            file, line, col = text.source_location(objects, o, sym)
            length, a, b = struct.unpack('<QII', node.read('.data.rel.ro', dest + 8, 16))
            check(Path(file).name == FILES[role] and (a, b) == NODE_LOC[role]
                  and node.read('.rodata', node.rel[dest], length) == b'l1/src/spot_meta.rs', role)
        check((r['r_info_type'], r['r_addend']) == (kind, addend), 'field ' + role)
        rows.append(dict(offset=r['r_offset'], kind=kind, symbol=old.slab.stable(name), role=role, base=dest,
                         addend=addend, width=4))
    return sec.data(), rows, data, old.frame_parts(o, s['st_shndx'])


def place(raw, rows):
    blob = bytearray(raw)
    for r in rows:
        struct.pack_into('<i', blob, r['offset'], r['base'] + r['addend'] - ROW - r['offset'])
    return bytes(blob)


def audit(out, write):
    node = Node()
    entry = node.entries[ROW]
    check(entry['end'] == ROW + SIZE, 'FDE extent')
    target = node.read('.text', ROW, SIZE)
    raw, rows, data, parts = first = examine(build(out / 'a', WEIGHT), node)
    check(first == examine(build(out / 'b', WEIGHT), node), 'two builds')
    check(all(raw[r['offset']:r['offset'] + 4] == bytes(4) for r in rows), 'field contents')
    check(place(raw, rows) == target, 'full placement')
    stats = byte_progress.compare(raw, target, [dict(offset=r['offset'], width=4, kind=r['kind'], symbol=r['symbol'],
                                                     addend=r['addend'], base=r['base'], role=r['role']) for r in rows])
    check(stats['relocation_qualified'] and stats['relocation_bytes'] == 4 * len(rows), 'non-field difference')
    controls = []
    for w in CONTROLS:
        body, fields, _, _ = examine(build(out / str(w), w), node)
        diff = [i for i, (x, y) in enumerate(zip(place(body, fields), target, strict=True)) if x != y]
        controls.append(dict(likely_branch_weight=w, body_sha256=sha(body), placed_differences=diff))
    check(not controls[0]['placed_differences'] and controls[0]['body_sha256'] == sha(raw), 'second weight')
    mask = {r['offset'] + j for r in rows for j in range(4)}
    for i in set(range(SIZE)) - mask:
        bad = bytearray(raw)
        bad[i] ^= 1
        check(place(bad, rows) != target, 'non-field mutation')
    for i, r in enumerate(rows):
        check(place(raw, rows[:i] + [dict(r, base=r['base'] + 1)] + rows[i + 1:]) != target, 'wrong destination')
    personality, = [va for va, dest in node.rel.items() if dest == 0x5cad7b0]
    cie, fde = old.linked_frame(*parts[:2], entry, personality)
    linked = node.read('.eh_frame', entry['fde'], 4 + old.u32(node.read('.eh_frame', entry['fde'], 4), 0))
    lsda = node.read('.gcc_except_table', entry['lsda'], len(parts[2]))
    unwind = dict(cie_equal=cie == node.read('.eh_frame', entry['cie'], len(cie)), fde_equal=fde == linked,
                  lsda_equal=parts[2] == lsda, object_fde=fde.hex(), node_fde=linked.hex())
    rec = dict(start=ROW, end=ROW + SIZE, target_body_sha256=sha(target), source_offset=0, source_length=SIZE,
               source_body_sha256=sha(raw), metadata_likely_branch_weight=WEIGHT, stats=stats, relocations=rows,
               data=data, node_locations=NODE_LOC, unwind=unwind, controls=controls)
    print(hex(ROW), 'raw', stats['raw_equal_bytes'], '/', SIZE, 'fields', len(rows), 'placed', SIZE, '/', SIZE)
    print('unwind', {k: v for k, v in unwind.items() if k.endswith('equal')})
    for c in controls:
        print('metadata weight', c['likely_branch_weight'], 'placed differences', len(c['placed_differences']))
    print('rejected', SIZE - len(mask), 'byte mutations and', len(rows), 'shifted destinations')
    result = dict(target_sha256=old.SHA, toolchain='rustc 1.95.0', records=[rec])
    for name, blob in (('bodies.bin', raw), ('compiled.json', (json.dumps(result, indent=1) + '\n').encode())):
        if write:
            (HERE / name).write_bytes(blob)
        check((HERE / name).read_bytes() == blob, 'drift in ' + name)
        print(name, sha(blob))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    audit(args.out.resolve(), args.write)
