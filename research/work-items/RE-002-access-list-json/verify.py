"""Compare complete Serde map entries and follow their sequence specializations."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path[:0] = ['research/work-items/RE-002-h1-reader-import',
                'research/work-items/RE-002-i3929-json-collect-seq-p10']
from reader import SHA, compare, digest, frames, inspect, read, slots
from json_seq_elf import Objects

HERE = Path(__file__).resolve().parent
KEYS, LIST, HASHES, ITEMS = 0x25ac080, 0x262d7e0, 0x25383b0, 0x25777e0
ITEM, HASH, ADDRESS = 0x22cf880, 0x298c550, 0x25b65a0
MODES = ('retained', 'default', 'newer', 'plain')


def callers():
    sites = []
    for site, dest, data, literal in (
            (0x2989c9c, LIST, 0x601908, b'accessList'),
            (0x2989cc2, KEYS, 0x601912, b'blobVersionedHashes'),
            (0x22cf8e6, ADDRESS, 0x5ea883, b'address'),
            (0x22cf910, KEYS, 0x5ea94d, b'storageKeys')):
        start = max(a for a in frames if a <= site)
        assert frames[start]['end'] >= site + 5
        raw = read(site-18, 23, '.text')
        assert raw[-5:] == b'\xe8' + struct.pack('<i', dest-site-5)
        length = raw[-13:-8] if site == 0x22cf910 else raw[-10:-5]
        assert length == b'\xba' + struct.pack('<I', len(literal))
        lea = site - {0x22cf910: 18, 0x22cf8e6: 15}.get(site, 12)
        assert read(lea, 7) == b'\x48\x8d\x35' + struct.pack('<i', data-lea-7)
        assert read(data, len(literal)) == literal
        sites.append(dict(parent=start, site=site, destination=dest, literal=literal.decode(),
                          address=data, instructions=raw.hex()))
    return sites


def extract(tag, mode):
    folder = Path('work/access-115', tag, mode)
    objects = Objects(folder)
    with ExitStack() as stack:
        funcs = {}
        for path in sorted(folder.glob('*.rcgu.o')):
            obj = ELFFile(stack.enter_context(path.open('rb')))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs.setdefault(sym.name, []).append((obj, sym))

        def edge(name, fragment):
            names = [val.removeprefix('.text.') for _, (kind, val) in objects.operands(name)
                     if kind == 'symbol' and fragment in val]
            result, = set(names)
            return result
        item, = [n for n in funcs if 'AccessListItem' in n and '9serialize17' in n]
        address, keys = [val.removeprefix('.text.') for _, (kind, val) in objects.operands(item)
                         if kind == 'symbol' and 'serialize_entry' in val]
        assert [bytes.fromhex(v) for _, (k, v) in objects.operands(item) if k == 'bytes'
                and len(v) > 2] == [b'address', b'storageKeys']
        access, = [n for n in funcs if 'serialize_entry' in n and n not in (keys, address)]
        hashes = edge(keys, 'collect_seq')
        items = edge(access, 'collect_seq')
        assert edge(items, 'AccessListItem') == item
        names = [(keys, KEYS), (access, LIST), (hashes, HASHES), (items, ITEMS),
                 (item, ITEM), (address, ADDRESS)]
        if mode != 'default':
            names.append((edge(hashes, 'FixedBytes'), HASH))
        if mode != 'plain':
            names.extend([(edge(keys, 'format_escaped_str'), 0x25bf160),
                          (edge(keys, 'write_all'), 0x22f2f70)])
        result = []
        for name, a in names:
            pair, = funcs[name]
            body, row = inspect(*pair, a)
            row['variant'] = mode
            if row.get('relocation_qualified'):
                fields = row['relocations']
                for f, (r, (kind, value)) in zip(fields, objects.operands(name), strict=True):
                    assert all(f[k] == v for k, v in r.items() if k != 'width')
                    dest = int(f['destination'], 16)
                    if kind == 'bytes':
                        buf = bytes.fromhex(value)
                        assert read(dest, len(buf)) == buf
                        f['data_hex'] = value
                    elif kind == 'location':
                        length, line, col = struct.unpack('<QII', read(dest+8, 16))
                        assert read(slots[dest], length).endswith(b'z_vendor/serde_json/src/ser.rs')
                        assert value[0].endswith('/src/ser.rs') and value[1:] == [line, col] == [641, 42]
                        f['location'] = value
                    else:
                        assert kind == 'symbol'
                controls(body, row)
            result.append((body, row))
        group = {row['start']: row for _, row in result}
        expected = {KEYS, LIST, HASHES, ITEMS, ADDRESS}
        if mode == 'default':
            expected -= {HASHES, ADDRESS}
        if mode == 'plain':
            expected = {HASHES, ITEMS}
        assert {a for a, r in group.items() if r.get('relocation_qualified')} == expected
        for a in expected:
            row = group[a]
            refs = {r['offset']: r for r in row['relocations']}
            assert row['frame']['lsda'] is None and all(r['addend'] == -4 for r in refs.values())
            if a in (KEYS, LIST, ADDRESS):
                dest = {KEYS: HASHES, LIST: ITEMS, ADDRESS: 0x298b480}[a]
                assert refs[130]['destination'] == hex(dest)
                if a != ADDRESS:
                    assert refs[130]['symbol'].removeprefix('.text.') == group[dest]['symbol']
                assert refs[80]['destination'] == '0x25bf160'
                assert refs[56]['destination'] == refs[105]['destination'] == '0x22f2f70'
                assert refs[148]['relative'] == '0x5c54780' and refs[173]['relative'] == '0x1680e60'
                assert refs[162]['location'][1:] == [641, 42]
            else:
                dest = HASH if a == HASHES else ITEM
                for pos in (57, 129):
                    assert refs[pos]['destination'] == hex(dest)
                    assert refs[pos]['symbol'].removeprefix('.text.') == group[dest]['symbol']
                assert all(refs[pos]['destination'] == '0x22f2f70' for pos in (32, 113, 164))
                assert refs[203]['relative'] == '0x5c54780'
        if mode == 'retained':
            assert group[KEYS]['symbol'] != group[LIST]['symbol'] and result[0][0] == result[1][0]
            for body, row in result[2:4]:
                other = ITEMS if row['start'] == HASHES else HASHES
                assert not compare(body, read(other, len(body)), row['relocations'])['relocation_qualified']
        return result


def controls(body, row):
    a = row['start']
    fields = row['relocations']
    assert all(0 <= r['offset'] and r['offset'] + 4 <= len(body) for r in fields), 'relocation outside body'
    t = read(a, len(body))
    for shift in (-1, 1):
        assert not compare(body, read(a+shift, len(body)), fields)['relocation_qualified']
    for r in fields:
        assert not compare(body, t, [f for f in fields if f != r])['relocation_qualified']
    mask = {r['offset']+j for r in fields for j in range(4)}
    for i in set(range(len(body))) - mask:
        bad = body[:i] + bytes([body[i]^1]) + body[i+1:]
        assert not compare(bad, t, fields)['relocation_qualified']


def main():
    assert len(sys.argv) in (3, 4) and sys.argv[1] != sys.argv[2]
    data, rows = bytearray(), []
    for mode in MODES:
        first, second = [extract(tag, mode) for tag in sys.argv[1:3]]
        assert first == second
        for body, row in first:
            rows.append(dict(row, source_offset=len(data)))
            data.extend(body)
            print(mode, hex(row['start']), len(body), row['end']-row['start'],
                  row.get('raw_equal_bytes'), row.get('equal_non_relocation_bytes'),
                  row.get('relocation_qualified'))
    doc = dict(target_sha256=SHA, bodies_sha256=digest(data), callers=callers(), records=rows)
    for name, raw in [('bodies.bin', data), ('records.json', (json.dumps(doc, indent=1)+'\n').encode())]:
        if sys.argv[3:] == ['--write']:
            (HERE/name).write_bytes(raw)
        else:
            assert not sys.argv[3:] and (HERE/name).read_bytes() == raw


if __name__ == '__main__':
    main()
