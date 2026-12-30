#!/usr/bin/env python3
"""MIT. #3915. Recheck the upper crossed-book panic formatters against #115."""
import argparse
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHARD = ROOT / 'research/byte-windows/ob-crossed.json'
CASES = (
    # Book callback, caller, LEA of callback, top orders, collector,
    # eight formatting callbacks, unwind destructor.
    (0x59404e0, 0x58e74c0, 0x58e88e3, 0x50eae70, 0x4d55040,
     (0x50d8b50, 0x4e39300, 0x4d9afe0, 0x4e040d0, 0x4d9b0a0, 0x4d9b330, 0x57d13a0, 0x57d0db0),
     0x594cfe0),
    (0x5941250, 0x58e8970, 0x58e9d93, 0x50eadd0, 0x4d54360,
     (0x50d8c90, 0x4e39300, 0x4d9afe0, 0x4e042e0, 0x53d5490, 0x4d9b800, 0x57d1470, 0x57d0ce0),
     0x594cfb0),
)
GOT = {0x64df6f0: 0x1680500, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab,
       0x64efa28: 0x5cad7b0}
FORMAT = 0x44bac0
TREE_DROP = 0x52448f0
RESUME = 0x63f0a50


def _strict_object_pairs_214_2134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(value, why):
    if not value:
        raise ValueError(why)


def reject(why, action):
    try:
        action()
    except ValueError as error:
        check(str(error) == why, 'wrong rejection: ' + str(error))
    else:
        raise ValueError('accepted corrupt ' + why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def word(b, i):
    return struct.unpack_from('<I', b, i)[0]


def record(b, i):
    return b[i:i + 4 + word(b, i)]


def extract(folder):
    objects = []
    for path in sorted(folder.glob('crossed.crossed_fmt.*.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if obj.get_section_by_name('.text.book_a'):
            objects.append(obj)
    obj, = objects
    syms = obj.get_section_by_name('.symtab')
    eh = obj.get_section_by_name('.eh_frame').data()
    refs = {}
    for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        if r['r_info_type'] == 2 and r['r_addend'] == 0:
            refs[sym.name or sym['st_shndx']] = r['r_offset']
    result = []
    for name in ['book_a', 'book_b']:
        symbol, = syms.get_symbol_by_name(name)
        ix = symbol['st_shndx']
        section = obj.get_section(ix)
        body = section.data()
        check((symbol['st_value'], symbol['st_size'], symbol['st_info']['type'], section.name) ==
              (0, len(body), 'STT_FUNC', '.text.' + name), 'object extent')
        rels, names = [], []
        for r in obj.get_section_by_name('.rela' + section.name).iter_relocations():
            sym = syms.get_symbol(r['r_info_sym'])
            dest = sym.name or obj.get_section(sym['st_shndx']).name
            field = dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'])
            if dest.startswith('.Lanon.'):
                base = sym['st_value']
                data = obj.get_section(sym['st_shndx']).data()
                field['template'] = data[base:base + sym['st_size']].hex()
                dest = 'template'
            else:
                check(sym['st_value'] == 0, 'symbol offset')
            names.append(dest.removeprefix('.text.'))
            rels.append(field)
        demangled = subprocess.check_output(['c++filt', '-s', 'rust', '-i', *names], text=True)
        for row, decoded in zip(rels, demangled.splitlines(), strict=True):
            row['symbol'] = decoded
        pc = refs[ix]
        exc = obj.get_section_index('.gcc_except_table.' + name)
        cie = pc - 4 - word(eh, pc - 4)
        check(refs[exc] == pc + 9 and refs['DW.ref.rust_eh_personality'] == cie + 19 and
              word(eh, pc + 4) == len(body), 'object unwind references')
        result.append(dict(symbol=name, body=body.hex(), fields=rels,
                           cie=record(eh, cie).hex(), fde=record(eh, pc - 8).hex(),
                           lsda=obj.get_section(exc).data().hex()))
    return result


class Node:
    def __init__(self):
        self.blob = TARGET.read_bytes()
        check(sha(self.blob) == SHA, 'wrong artifact')
        self.elf = ELFFile(io.BytesIO(self.blob))
        _, rows, _ = fde_extents(self.blob)
        self.fdes = {r['start']: r for r in rows if r['section'] == '.text'}
        rel = self.elf.get_section_by_name('.rela.dyn').data()
        self.pointers = {a: d for a, k, d in struct.iter_unpack('<QQq', rel) if k == 8}
        for slot, dest in GOT.items():
            check(self.pointers[slot] == dest and dest in self.fdes, 'GOT')
        plt = self.elf.get_section_by_name('.rela.plt')
        st = self.elf.get_section(plt['sh_link'])
        resume, = [r for r in plt.iter_relocations() if r['r_info_type'] == 7 and
                   st.get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
        self.edge(RESUME, 'ff25', resume['r_offset'], '.plt')
        path, line, col = struct.unpack('<QII', self.read(0x64b6548, 16, '.data.rel.ro'))
        check((self.read(self.pointers[0x64b6540], path, '.rodata'), line, col) ==
              (b'l1/src/book/book/mod.rs', 1153, 17), 'panic Location')
        msg = b'\x15book is crossed book=\xc0\x05 bbo=\xc0\x0c top_orders=\xc0\x00'
        check(self.read(0x43f060, len(msg), '.rodata') == msg, 'crossed template')

    def read(self, a, n, section='.text'):
        sec = self.elf.get_section_by_name(section)
        off = a - sec['sh_addr']
        check(0 <= off <= sec['sh_size'] - n, section)
        p = sec['sh_offset'] + off
        return self.blob[p:p+n]

    def edge(self, a, op, dest, section='.text'):
        op = bytes.fromhex(op)
        data = self.read(a, len(op) + 4, section)
        check(data.startswith(op) and a + len(data) + struct.unpack_from('<i', data, len(op))[0] == dest,
              f'wrong reference at {a:#x}')

    def check_case(self, i):
        start, caller, lea, top, collect, callbacks, cleanup = CASES[i]
        check(self.fdes[start]['end'] == start + 490 and self.fdes[caller]['end'] == caller + 5288,
              'target extent')
        # The panic path takes the address of this formatter, followed by BBO and top orders.
        self.edge(lea - 18, 'e8', top)
        self.edge(lea, '488d05', start)
        self.edge(lea + 0x42, '488d3d', 0x43f060)
        self.edge(lea + 0x49, '488d15', 0x64b6540)
        self.edge(lea + 0x58, 'ff15', 0x64df6b8)
        for dest in (*callbacks, top, collect, cleanup, TREE_DROP):
            check(dest in self.fdes, 'helper FDE')
        check(self.fdes[collect]['end'] == collect + 476 and
              self.read(collect + 0x145, 6) == bytes.fromhex('4883f940763b'), 'threshold')
        check(self.fdes[cleanup]['end'] == cleanup + 39, 'cleanup extent')
        self.edge(cleanup + 18, 'e9', TREE_DROP)
        self.edge(cleanup + 33, 'ff25', 0x64df4a0)
        print(f'caller {caller:#x} LEA {lea:#x} -> {start:#x}, '
              f'collector {collect:#x}, cleanup {cleanup:#x}')

    def unwind(self, start, obj):
        row = self.fdes[start]
        c, f, lsda = row['cie'], row['fde'], row['lsda']
        cie, frame, table = [bytearray.fromhex(obj[k]) for k in ('cie', 'fde', 'lsda')]
        check(not word(cie, 19) and not word(frame, 8) and not word(frame, 17), 'frame addends')
        struct.pack_into('<i', cie, 19, 0x64efa28 - c - 19)
        struct.pack_into('<Ii', frame, 4, f + 4 - c, start - f - 8)
        struct.pack_into('<i', frame, 17, lsda - f - 17)
        check(len(cie) == 32 and self.read(c, len(cie), '.eh_frame') == cie, 'CIE')
        check(len(frame) == 60 and self.read(f, len(frame), '.eh_frame') == frame, 'FDE')
        check(len(table) == 40 and self.read(lsda, len(table), '.gcc_except_table') == table, 'LSDA')
        return dict(cie=c, fde=f, lsda=lsda, personality=0x64efa28)


def expected(i):
    start, _, _, _, collect, callbacks, cleanup = CASES[i]
    k = i + 3
    ty = f'&crossed_fmt::Slot<{k}>'
    yield 0xa5, 4, (f'<crossed_fmt::L1Map<usize, {ty}> as core::iter::traits::collect::'
                    f'FromIterator<(usize, {ty})>>::from_iter::<crossed_fmt::Scan<{k}>>'), collect
    types = [f'&crossed_fmt::SideMap<{k}>', '&crossed_fmt::Field<7, 1>', '&crossed_fmt::Field<9, 2>',
             f'crossed_fmt::Orders<{k}>', f'&crossed_fmt::Field<1, {k}>',
             f'&crossed_fmt::Field<4, {k}>', f'&crossed_fmt::Field<1, {k}, 1>',
             f'&crossed_fmt::Field<1, {k}, 2>']
    for off, name, dest in zip((0xb6, 0xcc, 0xe2, 0xf3, 0x10c, 0x128, 0x144, 0x160),
                               types, callbacks, strict=True):
        yield off, 2, f'<{name} as core::fmt::Debug>::fmt', dest
    yield 0x16f, 2, 'template', FORMAT
    yield 0x180, 9, 'core::fmt::write', 0x64df6f0
    yield 0x1a8, 9, '_rjem_sdallocx', 0x64df4a0
    yield 0x1b9, 4, f'<alloc::collections::btree::map::BTreeMap<usize, {ty}> as core::ops::drop::Drop>::drop', TREE_DROP
    yield 0x1d8, 4, f'core::ptr::drop_in_place::<crossed_fmt::Orders<{k}>>', cleanup
    yield 0x1e0, 4, '_Unwind_Resume', RESUME
    yield 0x1e6, 9, 'core::panicking::panic_in_cleanup', 0x64df4c0


def place(node, i, obj):
    start = CASES[i][0]
    out = bytearray.fromhex(obj['body'])
    check(len(out) == 490, 'extent')
    for field, (off, kind, name, dest) in zip(obj['fields'], expected(i), strict=True):
        check((field['offset'], field['kind'], field['addend'], field['symbol']) ==
              (off, kind, -4, name) and word(out, off) == 0, 'RELA')
        if name == 'template':
            literal = bytes.fromhex(field['template'])
            check(len(literal) == 132 and literal == node.read(dest, 132, '.rodata'), 'template')
        op = {2: '488d05', 4: 'e8', 9: 'ff15'}[kind] if dest != FORMAT else '488d15'
        check(out[off-len(bytes.fromhex(op)):off] == bytes.fromhex(op), 'object opcode')
        node.edge(start + off - len(bytes.fromhex(op)), op, dest)
        struct.pack_into('<i', out, off, dest + field['addend'] - (start + off))
    return bytes(out)


def compare(body, target):
    check(len(body) == len(target), 'extent')
    check(body == target, 'text')


def replay(objects,slot):
    import callbacks
    node = Node()
    print(HERE.name, 'node #115', SHA)
    windows, records, blob = [], [], bytearray()
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for i, obj in enumerate(objects):
        node.check_case(i)
        start = CASES[i][0]
        body = bytes.fromhex(obj['body'])
        target = node.read(start, 490)
        placed = place(node, i, obj)
        compare(placed, target)
        ins = list(dis.disasm(placed, start))
        check(ins[-1].address + ins[-1].size == start + len(body) and
              sum(op.mnemonic == 'call' for op in ins) == 7, 'decoded body')
        unwind = node.unwind(start, obj)
        diff = [k for k in range(490) if body[k] != target[k]]
        print(f'{start:#x}..{start+490:#x} raw {490-len(diff)}/490, placed 490/490, masks 0')
        print('raw differences', diff)
        print('relocations', [(hex(o), k, hex(d)) for o, k, _, d in expected(i)])
        print('CFI and exception table', {k: hex(v) for k, v in unwind.items()})
        fields = obj['fields']
        for k in range(len(placed)):
            bad = bytearray(placed)
            bad[k] ^= 1
            reject('text', lambda: compare(bad, target))
        reject('extent', lambda: compare(placed[:-1], target))
        for k, f in enumerate(fields):
            changed = list(fields)
            changed[k] = dict(f, symbol=f['symbol'] + '_wrong')
            reject('RELA', lambda: place(node, i, dict(obj, fields=changed)))
        bad = list(fields)
        bad[9] = dict(fields[9], template='00' + fields[9]['template'][2:])
        reject('template', lambda: place(node, i, dict(obj, fields=bad)))
        for key in ('cie', 'fde', 'lsda'):
            data = bytearray.fromhex(obj[key])
            data[-1] ^= 1
            reject(key.upper(), lambda: node.unwind(start, dict(obj, **{key: data.hex()})))
        print('rejected 490 text mutations, short extent, 16 wrong symbols, template, CIE, FDE and LSDA')
        records.append(dict(start=start, raw_sha256=sha(body), target_sha256=sha(target),
                            placed_sha256=sha(placed), differences=diff, unwind=unwind,
                            destinations=[d for _, _, _, d in expected(i)]))
        windows.append(dict(id=f'node115-re006-crossed-book-fmt-{start:x}', target='node115',
            component='orderbook', label=f'Book debugging on the crossed-book panic path ({start:#x})',
            source_kind='Independent Rust 1.95.0 ThinLTO formatter with target-derived placement',
            boundary_basis='Complete #115 FDE, crossed-book caller, Rust symbol, CFI and LSDA',
            start=start, end=start+490, target_body_sha256=sha(target),
            evidence=REL+'/records.json', source=dict(path=REL+'/bodies.bin', encoding='binary',
            offset=len(blob), length=490, body_sha256=sha(placed)), relocations=None))
        blob.extend(placed)
    slot_files = callbacks.replay(node,windows,slot)
    return slot_files + [(HERE / 'records.json', (json.dumps(dict(node=SHA, objects=objects, records=records),
            indent=2) + '\n').encode()), (HERE / 'bodies.bin', bytes(blob)),
            (SHARD, (json.dumps(dict(schema_version=1, windows=windows), separators=(',', ':'))+'\n').encode())]


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=2, type=Path)
    parser.add_argument('--callbacks', nargs=2, type=Path)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.builds:
        a, b = args.builds
        check(a.resolve() != b.resolve(), 'different build paths')
        objects = extract(a)
        check(objects == extract(b), 'different builds')
        print('two builds agree on unplaced symbols, RELAs, literals and unwind records')
    else:
        check(not args.write, 'write requires two builds')
        objects = json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_214_2134)['objects']
    check(len(objects) == 2, 'both formatters')
    baseline = json.loads((HERE / 'negative.json').read_text())
    if args.baseline:
        check(extract(args.baseline) == baseline, 'baseline build')
    for obj, neg in zip(objects, baseline, strict=True):
        a, b = bytes.fromhex(obj['body']), bytes.fromhex(neg['body'])
        diff = [k for k, (u, v) in enumerate(zip(a, b, strict=True)) if u != v]
        check(diff[0] == 403 and obj['symbol'] == neg['symbol'], 'baseline')
        reject('text', lambda: compare(a, b))
        print(neg['symbol'], 'baseline differs at unplaced offsets', diff)
    if args.callbacks:
        import callbacks
        a, b = args.callbacks
        check(a.resolve() != b.resolve(), 'different build paths')
        slot = callbacks.extract(a)
        check(slot == callbacks.extract(b), 'different callback builds')
        print('two slot builds agree on code, RELAs, Location, helpers and unwind records')
    else:
        check(not args.write, 'write requires callback builds')
        slot = json.loads((HERE/'callbacks.json').read_text())['object']
    for path, data in replay(objects,slot):
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, path.name)
        print(path.name, sha(data))
