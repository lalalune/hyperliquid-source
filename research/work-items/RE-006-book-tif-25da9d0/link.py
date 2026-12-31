"""RE-006 #3915. Place the lower Tif writer, its five-entry switch and CFI."""
import itertools
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
OLD = ITEMS/'RE-006-i3915-lower-tif-json'
PACKET = str(ITEMS/HERE.name)
ID = 'node115-re006-lower-tif-json-25da9d0'
sys.path.insert(0, str(ITEMS/'RE-006-book-payload-51953f0'))
from payload import CF, census, digest, edge, matches, place, rel

A, B = 0x25da9d0, 0x25daaaa
PARENT = 0x2598f40
NAMES = (b'Alo', b'Ioc', b'Gtc', b'FrontendMarket', b'LiquidationMarket')


def build():
    with TemporaryDirectory(dir='work') as tmp:
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                        '-j', '3', '--manifest-path', str(OLD/'Cargo.toml'), '--target-dir', tmp,
                        '--', '--emit=obj', '-C', 'relocation-model=pie',
                        '-C', 'symbol-mangling-version=v0'], check=True)
        path, = (Path(tmp)/'release/deps').glob('lower_tif_json-*.o')
        return census.Obj(path)


def switch(obj, fn, pool, va):
    sec = fn[2][0][2]['st_shndx']
    assert obj.bytes(sec) == bytes(20)
    entries = []
    for pos, (kind, sym, add) in sorted(obj.relocs[sec].items()):
        assert (pos, kind, sym['st_shndx'], sym['st_value']) == (4*len(entries), 2, fn[3], 0)
        entries.append(add-pos)
    assert len(set(entries)) == len(entries) == 5
    assert all(0 <= d < B-A for d in entries)
    # Each PC32 addend includes the byte index of its own slot.
    def encode(base, arms):
        return struct.pack('<5i', *(A+d-base for d in arms))
    sites = []
    for i in range(0, len(pool)-19, 4):
        if struct.unpack_from('<i', pool, i)[0] == A+entries[0]-va-i:
            if pool[i:i+20] == encode(va+i, entries):
                sites.append(va+i)
    base, = sites
    placed = encode(base, entries)
    for order in itertools.permutations(entries):
        assert (encode(base, order) == placed) == (list(order) == entries)
    print('table', hex(base), entries, placed.hex(), '119 other permutations rejected')
    return base, entries, placed


def check(t, ct, obj):
    fn, = [f for f in obj.funcs if f[0].endswith('9write_tif')]
    name, raw, fields, section, off = fn
    assert off == 0 and raw == obj.bytes(section) == (OLD/'bodies.bin').read_bytes()
    assert len(raw) == B-A and t.fde[A] == B
    assert list(matches(t, raw, fields)) == [A]
    assert not census.operand_check(t, obj, fn, A)[1]
    CF['frame'](ct, obj, fn, A)
    assert edge(t, PARENT, 0x2fc) == edge(t, 0x260cdc0, 0x87) == A
    helpers = {'ob_tif_escape': edge(t, PARENT, 0x17c),
               'ob_tif_reserve': edge(t, PARENT, 0x13c)}
    assert helpers['ob_tif_reserve'] == edge(t, 0x260cdc0, 0xe3)
    va, offset, size, _ = t.sec['.rodata']
    pool = t.raw[offset:offset+size]
    table, arms, data = switch(obj, fn, pool, va)
    assert t.read(table, 20) == data
    key = rel(t, PARENT+0x2aa)
    assert key == rel(t, 0x25dd560+0x3a1) and t.read(key, 3) == b'tif'
    names = b''.join(NAMES)
    pools = [va+m.start() for m in re.finditer(names, pool)]
    assert len(pools) == 4
    base, = [p for p in pools if p < key and t.read(p+len(names), key-p-len(names)) ==
             b'variant index 0 <= i < 5Token']
    print('tif', hex(key), 'pools', [hex(p) for p in pools], 'selected', hex(base))
    rows = census.rows_for(fn)
    plan, literals = {}, {}
    assert len(fields) == 9
    for row, (i, k, s, add) in zip(rows, fields, strict=True):
        assert s['st_value'] == 0 and add == -4
        if i == 0x29:
            assert k == 2
            dest = table
        elif k == 2:
            value = obj.bytes(s['st_shndx'])
            assert value in NAMES
            literals[i] = names.index(value)
            dest = base+literals[i]
            assert t.read(dest, len(value)) == value
            row['literal'] = value.decode()
        else:
            assert k == 4
            dest = helpers[s.name]
            model, = [f for f in obj.funcs if f[0] == s.name]
            row.update(model_size=len(model[1]), target_size=t.fde[dest]-dest)
        print(hex(i), k, hex(dest), row.get('literal', s.name), row.get('model_size'), row.get('target_size'))
        row['destination'] = plan[i] = dest
    assert len(set(literals.values())) == len(literals) == 5
    expected = t.read(A, B-A)
    before = census.byte_progress.compare(raw, expected, rows)
    assert before['relocation_qualified'] and before['raw_equal_bytes'] == 182
    body = place(raw, A, rows, plan)
    assert body == expected
    for other in pools:
        alt = plan | {i: other+d for i, d in literals.items()}
        assert (place(raw, A, rows, alt) == expected) == (other == base)
    for i, d in plan.items():
        assert place(raw, A, rows, plan | {i: d+1}) != expected
    for i in range(len(body)):
        assert not census.byte_progress.compare(CF['flip'](body, i), expected, [])['relocation_qualified']
    print('text', name, digest(raw), '->', digest(body), '182 -> 218/218')
    print('rejected 3 alternate pools, 9 shifts, 218 flips')
    return body, dict(target_sha256=census.SHA, start=A, end=B, source=name,
                      raw_sha256=digest(raw), placed_sha256=digest(body), before=before,
                      relocations=rows, table_va=table, arm_offsets=arms, table_hex=data.hex())


def main():
    assert __debug__
    print(census.SHA)
    t, ct = census.Target(), CF['Target']()
    body, record = check(t, ct, build())
    assert (body, record) == check(t, ct, build())
    w = dict(id=ID, label='Tif JSON writer: five variants and quoted buffer append',
             component='orderbook', target='node115', start=A, end=B,
             target_body_sha256=digest(body), source_kind='independently authored Rust rebuild',
             boundary_basis='Complete #115 FDE, two Rust 1.95.0 builds, nine RELAs placed, switch and CFI checked',
             source=dict(path=PACKET+'/bodies.bin', encoding='binary', offset=0, body_sha256=digest(body)),
             evidence=PACKET+'/README.md', relocations=None)
    windows = dict(target=dict(sha256=census.SHA), windows=[w])
    for path, data in [('bodies.bin', body), ('records.json', record), ('windows.json', windows)]:
        if isinstance(data, dict):
            data = (json.dumps(data, indent=1, sort_keys=True)+'\n').encode()
        if '--write' in sys.argv:
            (HERE/path).write_bytes(data)
        assert (HERE/path).read_bytes() == data
    if '--register' in sys.argv:
        assert HERE.parent == ITEMS.resolve()
        shard = json.loads(Path('research/byte-windows/fp-orderbook.json').read_text())
        prior, = [r for r in shard['windows'] if r['id'].startswith(ID)]
        assert prior == w or (prior['id'] == ID and (prior['start'], prior['end']) == (A, B)
                              and prior['source']['path'] == str(OLD/'bodies.bin')
                              and prior['source']['body_sha256'] == record['raw_sha256'])
        register = runpy.run_path(str(ITEMS/'RE-006-node115-orderbook-hyperliquidity-points/register.py'))['main']
        register.__globals__.update(PACKET=PACKET, PREFIX=ID)
        register()


if __name__ == '__main__':
    main()
