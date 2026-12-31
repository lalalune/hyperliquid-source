"""RE-011 #3917. Finished-withdrawals collect_seq from published rmp-serde."""
import argparse
from collections import defaultdict
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tools'))
import unwind_compare_115 as unwind

PREVIOUS = HERE.parent / 'RE-002-node115-state-sequence-writers'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA = 0x413B390
SIZE = 1445
# Observed GOT addresses, not inferred from the compiled object.
GOT = {0x6355830: 0x64DF480, 0x635DE30: 0x64DF4A0,
       0x1681DA0: 0x64DF520, 0x141E264: 0x64DF498}


def check(ok, label):
    if not ok:
        raise ValueError(label)


def demangle(name):
    return subprocess.check_output(['c++filt', '-s', 'rust', '-i', name], text=True).strip()


def functions(folder):
    index = defaultdict(list)
    for path in sorted(folder.glob('raw.o*')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            table = elf.get_section_by_name('.symtab')
            if table is None:
                continue
            for sym in table.iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    index[sym.name].append((path, sym['st_shndx'], sym['st_value'], sym['st_size']))
    return index


def location(elf, obj, table, symbol):
    section = symbol['st_shndx']
    check(symbol['st_size'] == 24, 'Location size')
    at = symbol['st_value']
    ptr, length, line, column = struct.unpack_from('<QQII', elf.get_section(section).data(), at)
    kind, index, add = obj.relocations(section)[at]
    check(kind == 1 and ptr == 0, 'Location pointer')
    name = table.get_symbol(index)
    begin = name['st_value'] + add
    data = elf.get_section(name['st_shndx']).data()[begin:begin+length]
    check(len(data) == length, 'Location filename')
    return [data.decode(), line, column]


def helper(entry, image, va):
    path, section, at, size = entry
    obj = unwind.Object(path.read_bytes())
    body, _ = obj.body(section, at, size)
    expected = image.fdes[va]['end'] - va
    offsets = []
    for pos, (kind, _, _) in sorted(obj.relocations(section).items()):
        if at <= pos < at + size:
            check(kind in (2, 4, 9, 41, 42) and pos + 4 <= at + size, 'helper field')
            offsets.append(pos - at)
    target = image.body(va, expected)
    same = unwind.same_code(body, [(off, 4) for off in offsets], target)
    return dict(size=size, target_size=expected, sha256=sha256(body).hexdigest(),
                fields=offsets, same_outside_fields=same)


def extract(folder, image, prior):
    index = functions(folder)
    name, = [s for s in index if all(t in s for t in (
        'rmp_serde', '14FallibleWriter', '11collect_seq', '6l1_map4Iter', '9UserNonce', '4Time'))]
    (path, section, at, size), = index[name]
    obj = unwind.Object(path.read_bytes())
    check(size == SIZE and at == 0, 'writer extent')
    body, _ = obj.body(section, at, size)
    verdict = unwind.cause(obj.frame(section, at), image.frame(VA))
    fields, helpers = [], {}
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name('.symtab')
        check(elf.get_section(section)['sh_size'] == SIZE, 'writer section')
        rels = sorted(obj.relocations(section).items())
        for (pos, (kind, idx, add)), (_, _, dst) in zip(rels, prior['references'], strict=True):
            symbol = table.get_symbol(idx)
            row = dict(offset=pos, kind=kind, addend=add)
            if kind == 2:
                row['location'] = location(elf, obj, table, symbol)
            else:
                label = symbol.name or elf.get_section(symbol['st_shndx']).name.removeprefix('.text.')
                row['symbol'] = demangle(label)
                if kind == 4 and label != '_Unwind_Resume':
                    entry, = index[label]
                    helpers[hex(dst)] = helper(entry, image, dst)
            fields.append(row)
    return dict(target_sha256=TARGET, symbol=demangle(name), code=body.hex(),
                fields=fields, unwind=verdict, direct_helpers=helpers)


def verify(row, image, prior):
    check(row['target_sha256'] == TARGET == unwind.SHA256, 'digest')
    check(row['unwind'] == 'equal', 'unwind')
    check(image.frame(VA)['range'] == prior['end'] - VA == SIZE, 'FDE')
    raw = bytes.fromhex(row['code'])
    check(len(raw) == SIZE, 'length')
    check(sha256(raw).hexdigest() == prior['source_body_sha256'], 'unlinked code')
    placed = bytearray(raw)
    fields = row['fields']
    check(len(fields) == 21, 'field count')
    for field, old, (_, _, dest) in zip(fields, prior['relocations'], prior['references'], strict=True):
        off = field['offset']
        # LLD plugin objects use GOTPCRELX in place of GOTPCREL. Keep the two
        # instruction bytes intact. No relaxation is used in this comparison.
        check((off, field['kind'], field['addend']) ==
              (old['offset'], 41 if old['kind'] == 9 else old['kind'], -4), 'relocation')
        check(old['width'] == 4 and old['addend'] == -4 and raw[off:off+4] == bytes(4),
              'field width or contents')
        if field['kind'] == 41:
            slot = GOT[dest]
            check(raw[off-2:off] == b'\xff\x15' and image.slots[slot] == hex(dest), 'indirect call')
            dest = slot
        elif field['kind'] == 2:
            check(off == 1327 and dest == 0x6481FF8, 'Location reference')
            start = image._offset('.data.rel.ro', dest)
            length, line, column = struct.unpack_from('<QII', image.data, start + 8)
            text = image._offset('.rodata', int(image.slots[dest], 16))
            path = image.data[text:text+length].decode()
            check(path.endswith('rmp-serde/src/encode.rs') and
                  field['location'] == ['rmp-serde/src/encode.rs', line, column], 'Location')
        else:
            check(field['kind'] == 4 and raw[off-1] == 0xe8, 'direct call')
        if off in (699, 722, 937, 963):
            kind = 'UserNonce' if off in (699, 937) else 'Time'
            writer = 'FallibleWriter' if off < 900 else 'Vec<u8>'
            check(writer in field['symbol'] and field['symbol'].endswith('::' + kind + '>'),
                  'tuple element')
        struct.pack_into('<i', placed, off, dest - (VA + off + 4))
    check(sha256(placed).hexdigest() == prior['target_body_sha256'] and
          placed == image.body(VA, SIZE), 'placed code')


def controls(row, image, prior):
    def reject(label, change):
        bad = deepcopy(row)
        change(bad)
        try:
            verify(bad, image, prior)
        except ValueError as exc:
            check(str(exc) == label, 'wrong control result')
        else:
            raise ValueError('accepted ' + label)

    def flip(r):
        code = bytearray.fromhex(r['code'])
        code[250] ^= 1
        r['code'] = code.hex()

    reject('unlinked code', flip)
    reject('length', lambda r: r.update(code=r['code'][:-2]))
    reject('field count', lambda r: r['fields'].pop())
    reject('relocation', lambda r: r['fields'][1].update(kind=4))
    reject('relocation', lambda r: r['fields'][2].update(addend=0))
    reject('relocation', lambda r: r['fields'][3].update(offset=621))
    reject('tuple element', lambda r: r['fields'][4].update(symbol=r['fields'][5]['symbol']))
    reject('Location', lambda r: r['fields'][15].update(location=['rmp-serde/src/encode.rs', 524, 17]))
    reject('unwind', lambda r: r.update(unwind='range'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('objects', type=Path, nargs='*')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = unwind.load_target()
    census = json.loads((PREVIOUS / 'census.json').read_text())
    prior, = [r for r in census['records'] if r['start'] == VA]
    saved = HERE / 'writer.json'
    if args.write:
        check(len(args.objects) == 1, 'one build required')
        row = extract(args.objects[0], image, prior)
        verify(row, image, prior)
        saved.write_text(json.dumps(row, indent=2, sort_keys=True) + '\n')
    row = json.loads(saved.read_text())
    verify(row, image, prior)
    controls(row, image, prior)
    print('node #115', TARGET, hex(VA), SIZE, 'bytes, 21 displacements, 9 controls rejected')
    print('unlinked', prior['source_body_sha256'], 'placed', prior['target_body_sha256'])
    for folder in args.objects:
        if not args.write:
            fresh = extract(folder, image, prior)
            verify(fresh, image, prior)
            check(fresh == row, 'object report drift')
        print(folder.parent.name, 'object and unwind equal, helper reports reproduced')


if __name__ == '__main__':
    main()
