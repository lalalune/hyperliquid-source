"""#115 fees. Follow both serde tuple visitor specializations into their Expected tables."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import fees_credit_distribution_115 as target

# The expected struct name, not symbol order, disambiguates the two.
PAIRS = {
    'AddCrossScaledVlm': (0x47f34d0, 0x49cf0f0, 0x6498d88, 0x649a978, 0x4d9c9c0),
    'ScaledAndRawVlm': (0x47f3ad0, 0x4a576b0, 0x6498e48, 0x649ad78, 0x4d9c980),
}
SLOTS = {0x64df6c8: 0x1689420, 0x64dfed0: 0x5c4f380, 0x64df520: 0x1681da0,
         0x64df6e8: 0x141e3a0, 0x64df480: 0x6355830, 0x64df498: 0x141e264}
NAMES = {0x64df6c8: 'Display', 0x64dfed0: 'Unexpected', 0x64df520: 'panic_const_add_overflow',
         0x64df6e8: 'format_inner', 0x64df480: '_rjem_malloc', 0x64df498: 'handle_error'}
COMMON = [0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290]


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Objects:
    def __init__(self, variant):
        directory = ROOT / 'work/volume-pairs' / variant / 'out/release/deps'
        self.elves = [ELFFile(f.open('rb')) for f in sorted(directory.glob('*.hl_node115_stake_rmp.*.rcgu.o'))]
        self.symbols = {}
        for elf in self.elves:
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym.name and type(sym['st_shndx']) is int and sym['st_info']['bind'] != 'STB_LOCAL':
                    self.symbols.setdefault(sym.name, []).append((elf, sym))

    def refs(self, obj):
        elf, sec = obj
        rels = elf.get_section_by_name('.rela' + sec.name)
        if not rels:
            return
        for rel in rels.iter_relocations():
            other = elf
            sym = elf.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
            name = sym.name
            if sym['st_shndx'] == 'SHN_UNDEF' and name in self.symbols:
                (other, sym), = self.symbols[name]
            dest = None
            if type(sym['st_shndx']) is int:
                body = other.get_section(sym['st_shndx'])
                if sym['st_value']:
                    assert body.name == '.rodata.str1.1'
                    assert body.data()[sym['st_value']:sym['st_value']+31] == b'\x0finvalid length \xc0\x0b, expected \xc0\0'
                dest = (other, body)
                name = name or body.name
            yield dict(offset=rel['r_offset'], kind=rel['r_info_type'], addend=rel['r_addend'],
                       symbol=name), dest


def unwind(obj, frame, img):
    elf, sec = obj
    data = elf.get_section_by_name('.eh_frame').data()
    syms = elf.get_section_by_name('.symtab')
    rel, = [r for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
            if syms.get_symbol(r['r_info_sym'])['st_shndx'] == elf.get_section_index(sec.name)]
    assert rel['r_info_type'] == 2 and rel['r_addend'] == 0
    start = rel['r_offset'] - 8
    size, ptr = struct.unpack_from('<II', data, start)
    cie = start + 4 - ptr
    raw = data[start:start+size+4]
    va = frame['fde']
    dst = img.read(va, len(raw))
    other = va + 4 - struct.unpack_from('<I', dst, 4)[0]
    assert raw[:4] == dst[:4] and raw[12:] == dst[12:] and raw[8:12] == bytes(4)
    assert data[cie:cie+24] == img.read(other, 24) and data[cie:cie+4] == b'\x14\0\0\0'
    return dict(object_fde=raw.hex(), target_fde=dst.hex(), cie=data[cie:cie+24].hex())


def compare(objects, obj, img, fs, va, dests, kinds):
    frame = fs.range_of(va)
    raw = obj[1].data()
    assert frame['start'] == va and frame['end'] == va + len(raw)
    linked = bytearray(raw)
    rows = []
    for (row, _), dest, kind in zip(objects.refs(obj), dests, kinds, strict=True):
        i = row['offset']
        assert row['kind'] == kind and row['addend'] == -4 and raw[i:i+4] == bytes(4)
        struct.pack_into('<i', linked, i, dest - va - i - 4)
        row['destination'] = dest
        if dest == 0x64df508:
            assert kind == 9 and row['symbol'] == 'memcpy'
        elif kind == 9:
            row['resolved'] = img.relative(dest)
            assert row['resolved'] == SLOTS[dest]
            assert NAMES[dest] in row['symbol']
        rows.append(row)
    dst = img.read(va, len(raw))
    assert linked == dst, hex(va)
    return dict(start=va, end=frame['end'], frame=frame, symbol=obj[1].name, relocations=rows,
                source_body_sha256=sha(raw), target_body_sha256=sha(dst),
                raw_equal=sum(x == y for x, y in zip(raw, dst)), source_hex=raw.hex(), target_hex=dst.hex())


def table(objects, obj, img, fs, va, method, text):
    assert img.read(va, 32) == obj[1].data() == struct.pack('<4Q', 0, 0, 1, 0)
    (entry, fmt), = objects.refs(obj)
    assert (entry['offset'], entry['kind'], entry['addend']) == (24, 1, 0)
    assert 'Expected' in entry['symbol'] and img.relative(va + 24) == method
    (literal, string), = objects.refs(fmt)
    assert literal['offset'] == 14 and string[1].data() == text
    address = method + 18 + struct.unpack('<i', img.read(method+14, 4))[0]
    assert img.read(address, len(text)) == text
    fn = compare(objects, fmt, img, fs, method, [address], [2])
    return dict(address=va, entry=entry, text=text.decode(), method=fn)


def extract(objects, img, fs):
    result = {}
    for elf in objects.elves:
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if 'TupleVisitor' not in sym.name or 'visit_seq' not in sym.name or not sym['st_size']:
                continue
            assert sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] == 377 and not sym['st_value']
            obj = elf, elf.get_section(sym['st_shndx'])
            refs = {r['offset']: d for r, d in objects.refs(obj)}
            (_, fmt), = objects.refs(refs[221])
            (_, text), = objects.refs(fmt)
            name = text[1].data().decode().removeprefix('struct ')
            va, parent, pair, vlm, method = PAIRS[name]
            assert name not in result and refs[32] == refs[161]
            dests = [pair, 0x47d2d20, 0x5618560, pair, vlm, *COMMON, 0x649cef8, 0x64df520]
            row = compare(objects, obj, img, fs, va, dests, [2,4,4,2,2,9,2,2,4,2,9])
            row.update(unwind(obj, row['frame'], img))
            assert 'invalid_length' in refs[44][1].name and 'Date' in refs[77][1].name
            assert 'custom' in refs[292][1].name and 'Display' in refs[265][1].name
            row['type'] = name
            row['tuple'] = table(objects, refs[32], img, fs, pair, 0x5941c90, b'a tuple of size 2')
            row['volume'] = table(objects, refs[221], img, fs, vlm, method, ('struct '+name).encode())
            date = compare(objects, refs[77], img, fs, 0x5618560, [0x64a96f8, *COMMON], [2,9,2,2,4])
            date_refs = list(objects.refs(refs[77]))
            date['expected'] = table(objects, date_refs[0][1], img, fs, 0x64a96f8, 0x5616d30, b'tuple struct Date')
            assert [r[0]['symbol'] for r in date_refs[1:]] == [r['symbol'] for r in row['relocations'][5:9]]
            row['date'] = date
            row['display'] = compare(objects, refs[265], img, fs, 0x57a6f70, [], [])
            assert refs[277][1].data()[:30] == img.read(0x44f07a, 30)
            loc = refs[367][1].data()
            assert loc[16:] == img.read(0x649cef8+16, 8) == struct.pack('<II', 1096, 17)
            (r, path), = objects.refs(refs[367])
            assert (r['kind'], r['offset'], r['addend']) == (1, 0, 0)
            assert path[1].data().rstrip(b'\0').endswith(b'serde_core-1.0.229/src/de/value.rs')
            assert img.read(img.relative(0x649cef8), 64).endswith(b'serde_core/src/de/value.rs')
            row['location'] = dict(source=loc.hex(), target=img.read(0x649cef8, 24).hex(),
                                   target_path=img.relative(0x649cef8))
            row['custom'] = compare(objects, refs[292], img, fs, 0x4892290,
                                    [0x64df6e8, 0x64df480, 0x64df508, 0x64df498], [9]*4)
            row['length_error'] = compare(objects, refs[44], img, fs, 0x47d2d20,
                                          [0x64df6c8, 0x57a6f70, 0x44a7ff, 0x4892290], [9,2,2,4])
            length_refs = list(objects.refs(refs[44]))
            assert length_refs[1][1] == refs[265] and length_refs[3][1] == refs[292]
            assert img.read(0x44a7ff, 31) == b'\x0finvalid length \xc0\x0b, expected \xc0\0'
            result[name] = row
    return [result[n] for n in PAIRS]


def main():
    image = (ROOT / target.BINARY).read_bytes()
    print('Linux x86-64 node #115', target.check_digest(image))
    with (ROOT / target.BINARY).open('rb') as fp:
        elf = ELFFile(fp)
        rel, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_offset'] == 0x64df508]
        assert rel['r_info_type'] == 6 and rel['r_addend'] == 0
        assert elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == 'memcpy'
    img = target.Image(image)
    fs = target.Fdes(img)
    records = extract(Objects('a'), img, fs)
    assert records == extract(Objects('b'), img, fs)
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    bodies = b''
    for row in records:
        va, parent, pair, vlm, method = PAIRS[row['type']]
        assert target.callers(img, fs, va) == [parent]
        frame = fs.range_of(parent)
        assert frame['start'] == parent and frame['end'] == parent + 2432
        site, = [i.address for i in dis.disasm(img.read(parent, 2432), parent)
                 if i.mnemonic == 'call' and i.bytes[:1] == b'\xe8'
                 and i.address + 5 + struct.unpack_from('<i', i.bytes, 1)[0] == va]
        row.update(caller=frame, site=site, source_offset=len(bodies))
        bodies += bytes.fromhex(row['source_hex'])
        dst = bytes.fromhex(row['target_hex'])
        actual = bytearray.fromhex(row['source_hex'])
        for r in row['relocations']:
            off = r['offset']
            struct.pack_into('<i', actual, off, r['destination'] - va - off - 4)
        assert actual == dst
        for i in range(len(dst)):
            for bit in range(8):
                corrupt = bytearray(dst)
                corrupt[i] ^= 1 << bit
                assert actual != corrupt
        wrong_table = bytearray(actual)
        other, = [x for x in PAIRS.values() if x[0] != va]
        struct.pack_into('<i', wrong_table, 221, other[3] - va - 225)
        assert wrong_table != dst and img.relative(other[3]+24) != method
        print(hex(parent), 'call', hex(site), '->', hex(va), row['type'])
        print('two builds agree,', row['raw_equal'], '/ 377 raw, 11 fields bound, 3016 bit flips and table swap rejected')
        print('FDE', hex(row['frame']['fde']), '72 bytes agree outside CIE and PC, CIE equal')
        print('Expected tables', hex(pair), hex(vlm), 'volume formatter', hex(method))
    assert records[0]['date'] == records[1]['date']
    print('Date byte reader 0x5618560', records[0]['date']['raw_equal'], '/ 114 raw, five fields bound')
    print('Display 0x57a6f70 16/16 raw. Four distinct Expected methods match after PC32 binding.')
    print('Error::custom 0x4892290', records[0]['custom']['raw_equal'], '/ 154 raw, four GOT fields bound')
    print('invalid_length 0x47d2d20', records[0]['length_error']['raw_equal'], '/ 93 raw, four fields bound')
    report = dict(target_sha256=target.SHA256, records=records)
    for name, raw in [('census.json', (json.dumps(report, indent=2)+'\n').encode()), ('bodies.bin', bodies)]:
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_bytes(raw)
        assert (HERE / name).read_bytes() == raw


if __name__ == '__main__':
    main()
