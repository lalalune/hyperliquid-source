"""Follow the registered signer field through the two existing dependency FDEs."""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('registration', HERE/'census.py')
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
require = c.require
ADDRESS, HEX = 0x52f15d0, 0x2eabb50
SLOT = 0x64e4d08
DEST = {
    ADDRESS: [SLOT, c.TEXT, SLOT, 0x918556],
    HEX: [0x455d40, 0x455d40, 0x6460b18, 0x64df570, 0x6408a6, 0x6460ad0, 0x64df730,
          0x6460b30, 0x64df620, 0x6460b48, 0x64df620, 0x6460ae8, 0x64df620, 0x6460b00, 0x64df620],
}
INDIRECT = {SLOT: (HEX, 'impl_serde9serialize10to_hex_raw'), 0x64df570: (0x16817e0, 'slice_index_fail'),
            0x64df730: (0x1680e60, '5panic'), 0x64df620: (0x1680cbf, 'panic_bounds_check')}


def rhs(folder, name):
    """Resolve a constant exported from a sibling codegen unit."""
    values = []
    for path in folder.glob('vprofile.vprofile.*.o'):
        with path.open('rb') as fh:
            obj = ELFFile(fh)
            for sym in obj.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                idx = sym['st_shndx']
                if isinstance(idx, int):
                    values.append(obj.get_section(idx).data()[sym['st_value']:][:sym['st_size']])
    value, = values
    return value


def location(obj, sym, im, dst, rel):
    sec = obj.get_section(sym['st_shndx'])
    require(sym['st_value'] == 0 and len(sec.data()) == 24, 'Location size')
    ptr, = obj.get_section_by_name('.rela' + sec.name).iter_relocations()
    require((ptr['r_offset'], ptr['r_info_type'], ptr['r_addend']) == (0, 1, 0), 'path field')
    path = obj.get_section_by_name('.symtab').get_symbol(ptr['r_info_sym'])
    length, line, col = struct.unpack('<QII', sec.data()[8:])
    local = obj.get_section(path['st_shndx']).data()[path['st_value']:][:length]
    n, y, x = struct.unpack('<QII', im.at(dst+8, 16))
    require((length, n, line, col) == (69, 65, y, x) and rel[dst] == 0x43ec23
            and local.endswith(b'/impl-serde-0.4.0/src/serialize.rs')
            and im.at(rel[dst], n).endswith(b'/impl-serde/src/serialize.rs'), 'panic location')
    return dict(line=y, column=x, source_path_length=length, target_path_length=n)


def helpers(im, rel, folder, fs, names, text):
    bodies = bytearray()
    rows = []
    for a in [ADDRESS, HEX]:
        name = names[a]
        path, code, refs = fs[name]
        target = im.body(a)
        masks = [f for f, _ in refs]
        stats = c.compare(code, target, masks)
        require(stats['relocation_qualified'], 'helper bytes')
        edges = []
        with path.open('rb') as fh:
            obj = ELFFile(fh)
            for (m, sym), (mask, (kind, value)), dst in zip(c.operands(obj, name), refs, DEST[a], strict=True):
                off = m['offset']
                k = 9 if dst in INDIRECT else 4 if dst == c.TEXT else 2
                require(mask == m == dict(offset=off, kind=k, width=4, addend=-4)
                        and im.operand(a, off) == dst and code[off:off+4] == bytes(4), 'operand')
                edge = dict(destination=dst)
                if dst in INDIRECT:
                    va, role = INDIRECT[dst]
                    require(code[off-2:off] == b'\xff\x15' and kind == 'symbol' and role in value
                            and sym.name == value and rel[dst] == va, 'indirect call')
                    if dst == SLOT:
                        require(value == names[HEX], 'hex binding')
                    edge.update(symbol=value, resolved=va)
                elif dst == c.TEXT:
                    require(code[off-1] == 0xe8 and kind == 'symbol' and value == text, 'write_str')
                    edge.update(symbol=value)
                elif dst == 0x918556:
                    require(rhs(folder, sym.name) == im.at(dst, 14) == b'expected tuple', 'extension error')
                    edge.update(text='expected tuple')
                elif dst in rel:
                    edge.update(location(obj, sym, im, dst, rel))
                else:
                    data = bytes.fromhex(value)
                    require(kind == 'bytes' and data == im.at(dst, len(data)), 'literal')
                    edge.update(text=data.decode())
                edges.append(edge)
        rows.append(dict(start=a, end=im.ends[a], symbol=name, source_offset=len(bodies),
                         source_sha256=c.digest(code), target_sha256=c.digest(target),
                         object_sha256=c.digest(path.read_bytes()), comparison=stats, relocations=masks, edges=edges))
        bodies.extend(code)
    return rows, bytes(bodies)


def collect(im, rel, folder, *, boolean=False):
    fs = c.extract(folder)
    rows, bodies = c.measure(im, fs, address=True, boolean=boolean)
    require(bodies == (HERE/'bodies.bin').read_bytes(), 'registration bodies changed')
    name, = [e['symbol'] for e in rows[1]['edges'] if e['destination'] == ADDRESS]
    text, = {e['symbol'] for e in rows[0]['edges'] if e['destination'] == c.TEXT}
    digits, = {v for m, (k, v) in fs[name][2] if m['kind'] == 9}
    names = {ADDRESS: name, HEX: digits}
    extra, raw = helpers(im, rel, folder, fs, names, text)
    return dict(target_sha256=c.R.SHA, callers=rows, dependencies=extra), raw


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('folders', type=Path, nargs=4)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    first, second, checked, small = args.folders
    require(len({d.resolve() for d in args.folders}) == 4, 'distinct builds')
    im = c.R.Image(c.R.NODE.read_bytes())
    print('Linux x86-64 node #115', c.R.SHA)
    with c.R.NODE.open('rb') as fh:
        rel = {r['r_offset']: r['r_addend'] for r in ELFFile(fh).get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 8}
    doc, raw = collect(im, rel, first)
    require(collect(im, rel, second) == (doc, raw), 'repeat')
    require(collect(im, rel, checked)[1] == raw, 'overflow control')
    fs = c.extract(small)
    profile, = [b for n, (_, b, _) in fs.items() if 'CValidatorProfile$GT$9serialize' in n and len(b) > 100]
    require(len(profile) == 589, 'tuple control')
    print('Two builds agree. Overflow checks also qualify. Without the numeric tuple profile is 589 vs 940.')
    fs = c.extract(first)
    for row in doc['callers'] + doc['dependencies']:
        a = row['start']
        path, code, _ = fs[row['symbol']]
        if a in DEST:
            c.FIELDS[a] = DEST[a]
        c.mutate(im, row, code)
        c.frame.unwind(im, path, row['symbol'], a)
        print(hex(a), len(code), 'raw', row['comparison']['raw_equal_bytes'],
              'fixed', row['comparison']['non_relocation_bytes'], 'all single byte and length controls passed')
        for m, e in zip(row['relocations'], row['edges'], strict=True):
            print(m['offset'], hex(e['destination']), e.get('text') or
                  (hex(e['resolved']) if 'resolved' in e else
                   (str((e['line'], e['column'])) if 'line' in e else
                    ('separate' if 'separate' in e else 'fixed match'))))
    for name, data in [('address.bin', raw), ('address.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, c.digest(data))


if __name__ == '__main__':
    main()
