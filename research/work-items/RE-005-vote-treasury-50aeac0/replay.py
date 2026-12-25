"""RE-005 #3912. Follow the three treasury call sites into the two buffered writers."""
from pathlib import Path
import runpy
import sys

from elftools.elf.elffile import ELFFile

B = runpy.run_path('research/work-items/RE-005-buffered-fields-50b22c0/census.py')
R = B['R']
from byte_progress import compare, digest, require

USER, ADDRESS, PARENT = 0x50aeac0, 0x50b2bb0, 0x50cee10
NESTED = 0x4fe57a0
FIELDS = {
    USER: [0x935ee7, NESTED, 0x64df480, 0x45a0ec, 0x64e5f98, 0x64df490, 0x50f0be0,
           0x64df4c0, 0x50f0be0, 0x63f0a50, 0x64df4c0],
    ADDRESS: [0x935ee7, NESTED, 0x64e5f98, 0x50f0be0, 0x63f0a50, 0x64df4c0],
}
KEYS = [b'treasuryStaker', b'treasuryEvmAddress', b'evmRebalanceContract']
CALLS = [3615, 3656, 3700]
WRITERS = [USER, ADDRESS, ADDRESS]


def objects(root):
    fs = {}
    for path in sorted((Path(root)/R.TRIPLE/'release/deps').glob('indented-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for name, body, refs in R.read_object(path)[0]:
            fs[name] = path, body, refs
    return fs


def address_literal(fs, name):
    # ThinLTO keeps the seven-byte name in another codegen unit.
    values = []
    for path in {row[0] for row in fs.values()}:
        with path.open('rb') as f:
            obj = ELFFile(f)
            for sym in obj.get_section_by_name('.symtab').get_symbol_by_name(name) or []:
                if type(sym['st_shndx']) is int:
                    assert sym['st_size'] == 7
                    start = sym['st_value']
                    values.append(obj.get_section(sym['st_shndx']).data()[start:start+7])
    assert values == [b'Address']
    return 'bytes', values[0].hex()


def measure(im, rel, fs, va, name, links):
    path, code, refs = fs[name]
    masks = [mask for mask, _ in refs]
    with path.open('rb') as f:
        assert masks == [mask for mask, _ in B['N']['operands'](ELFFile(f), name)]
    stats = compare(code, im.body(va), masks)
    assert stats['relocation_qualified']
    edges = []
    for (m, (kind, value)), dest in zip(refs, FIELDS[va], strict=True):
        pos = m['offset']
        assert code[pos:pos+4] == bytes(4) and im.operand(va, pos) == dest
        edge = dict(destination=hex(dest))
        if dest in B['NAMES']:
            typ = 2
            literal = B['NAMES'][dest].encode()
            assert kind == 'bytes' and bytes.fromhex(value) == literal == im.at(dest, len(literal))
            edge['literal'] = literal.decode()
        else:
            assert kind == 'symbol'
            if dest in B['SLOTS']:
                typ = 9
                role, addr = B['SLOTS'][dest]
                assert rel[dest] == addr and code[pos-2:pos] == b'\xff\x15'
                edge['pointee'] = hex(addr)
            else:
                typ = 4
                role = B['DIRECT'][dest]
                addr = dest
                assert code[pos-1] == 0xe8
            assert role in value and links.setdefault(dest, value) == value
            edge['role'] = role
            if value in fs:
                _, helper, fields = fs[value]
                target = im.body(addr)
                edge['sizes'] = len(helper), len(target)
                edge['qualified'] = len(helper) == len(target) and compare(
                    helper, target, [r for r, _ in fields])['relocation_qualified']
            else:
                assert role in ('_rjem_malloc', 'grow_one', '_Unwind_Resume')
        assert m == dict(offset=pos, width=4, kind=typ, addend=-4)
        edges.append(edge)
    return dict(start=va, comparison=stats, relocations=masks, edges=edges)


def collect(im, rel, root, frames):
    fs = objects(root)
    (_, body, refs), = [v for n, v in fs.items() if 'ValidatorL1VoteAction' in n and '9serialize17h' in n]
    assert len(body) == 5987 and len(im.body(PARENT)) == 5483
    assert im.ends[0x4d81e00] > 0x4d835ee and im.at(0x4d835ee, 1) == b'\xe8'
    assert im.operand(0x4d835ee, 1) == PARENT
    assert len(im.body(0x50d20a0)) == 5115
    assert im.ends[0x4d89700] > 0x4d8aeee and im.at(0x4d8aeee, 1) == b'\xe8'
    assert im.operand(0x4d8aeee, 1) == 0x50d20a0
    names = {}
    calls = [(i, m, v) for i, (m, (k, v)) in enumerate(refs) if k == 'symbol' and '12buffer_field' in v]
    for (i, mask, name), key, site, va, local, literal in zip(
            calls, KEYS, CALLS, WRITERS, [3711, 3749, 3790], [0x91b63e, 0x91b64c, 0x91b65e], strict=True):
        assert mask == dict(offset=local, kind=4, width=4, addend=-4) and body[local-1] == 0xe8
        key_mask, value = refs[i-1]
        assert value == ('bytes', key.hex()) and key_mask['kind'] == 2
        assert names.setdefault(va, name) == name
        for parent, delta in [(PARENT, 0), (0x50d20a0, 144)]:
            call = parent + site - delta - 1
            start = call - (23 if key == KEYS[-1] else 20)
            assert im.operand(start, 3) == literal and im.at(literal, len(key)) == key
            assert im.at(start, 3) == b'\x48\x8d\x35'
            assert im.at(start+15, 5) == b'\xba' + len(key).to_bytes(4, 'little')
            assert im.at(call, 1) == b'\xe8' and im.operand(call, 1) == va
            if frames:
                print(key.decode(), 'pretty object field', local, 'target call', hex(call), hex(va),
                      im.at(start, call+5-start).hex())
    assert len(set(names.values())) == 2
    links = {}
    records = []
    for va, name in names.items():
        path, code, fields = fs[name]
        assert len(code) == {USER: 410, ADDRESS: 242}[va]
        first, (kind, sym) = fields[0]
        assert first['offset'] == 24 and kind == 'symbol'
        fs[name] = path, code, [(first, address_literal(fs, sym)), *fields[1:]]
        row = measure(im, rel, fs, va, name, links)
        if frames:
            B['mutations'](im, row, code)
            print(hex(va), hex(im.ends[va]), row['comparison'])
            print('object', code.hex())
            print('node', im.body(va).hex())
            for mask, edge in zip(row['relocations'], row['edges'], strict=True):
                print(mask, edge)
            B['unwind'](im, path, name, va)
        records.append((code, row['relocations']))
    _, nested, fields = fs[links[NESTED]]
    assert len(nested) == len(im.body(NESTED)) == 295
    assert compare(nested, im.body(NESTED), [m for m, _ in fields])['relocation_qualified']
    return records, digest(body)


def main(first, second, control):
    require(__debug__, 'assertions required')
    assert len({Path(f).resolve() for f in [first, second, control]}) == 3
    im, rel = R.Image(R.NODE.read_bytes()), B['N']['dynamic']()
    print('RE-005 #3912 Linux x86-64 #115', R.SHA)
    B['FIELDS'].update(FIELDS)
    B['DIRECT'][NESTED] = 'serialize_newtype_struct'
    B['NAMES'].update({0x935ee7: 'Address', 0x45a0ec: 'User'})
    records = collect(im, rel, first, True)
    assert records == collect(im, rel, second, False)
    print('two builds agree, length and per-byte mutations rejected, unmatched parent', records[1])
    B['witnesses'](im)
    fs = objects(control)
    (_, body, refs), = [v for n, v in fs.items() if 'ValidatorL1VoteAction' in n and '9serialize17h' in n]
    sizes = [len(fs[n][1]) for _, (k, n) in refs if k == 'symbol' and '12buffer_field' in n]
    print('control', len(body), sizes, digest(body))
    assert sizes == [418, 242, 242]
    writer, = [fs[n] for _, (k, n) in refs if k == 'symbol' and '12buffer_field' in n
               and len(fs[n][1]) == 418]
    assert any(v == ('bytes', KEYS[0].hex()) for _, v in writer[2])
    assert not any(v == ('bytes', KEYS[0].hex()) for _, v in refs)


if __name__ == '__main__':
    main(*sys.argv[1:])
