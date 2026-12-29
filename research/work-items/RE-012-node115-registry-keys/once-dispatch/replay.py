"""Recover the two role pairs in each TCP lazy registry from compiler table edges."""
from pathlib import Path
import json
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
parent = runpy.run_path(str(HERE.parent/'getter-placement/replay.py'))
place, key = parent['place'], parent['key']


def initializer(units, getter, slot, im, fdes):
    owner, _, section, _ = getter
    fragment, size, pc = key.SLOTS[slot]
    static, = {s for _, _, _, s in owner.rela(section) if fragment in s[0]}
    obj, section, pos = units.data(owner, static)
    assert pos == 0 and len(obj.data[section]) == size
    (ref,) = obj.rela(section)
    assert ref[:3] == (0, 1, 0) and im.relative()[slot] == pc
    child = units.func(obj, ref[3])
    code = child[3]
    native = im.read(pc, fdes[pc][0])
    print(hex(slot), '->', hex(pc), 'initializer source/target', len(code), len(native))
    if size == 64:
        prev, _ = place.inputs('tcp-stream-polls', pc)
        assert code == prev
    else:
        assert len(code) != len(native)
    return dict(slot=slot, pc=pc, symbol=key.stable(child[1]), source=code.hex(),
                target=native.hex(), source_size=len(code), target_size=len(native))


def run(directory, im, data, fdes, rel):
    report, _, children = parent['run'](directory, im, data, fdes)
    slots = [0x64fdc60, 0x64fdc20, 0x64fdcb0, 0x64fdcc0]
    tables = [b['address'] for row in report['bodies'] for b in row['bindings'] if 'methods' in b]
    assert tables == list(key.TABLES)
    getters = parent['getters'](directory)
    out = dict(target=place.SHA, tables=[], bodies=[])
    blob = bytearray()
    for i, (va, slot) in enumerate(zip(tables, slots, strict=True)):
        _, units, getter = getters[i//2]
        init = initializer(units, getter, slot, im, fdes)
        if i % 2 == 0:
            other = getters[1-i//2][1]
            name = "7Traffic3get" if i == 0 else "11Compression3get"
            alternate = key.select(other.group, name, 0)
            init["alternate"] = initializer(other, alternate, slot, im, fdes)
        table = bytearray(im.read(va, 40))
        assert struct.unpack('<5Q', table) == (0, 8, 8, 0, 0)
        raw = table.hex()
        for j, (pc, u, func) in enumerate(children[2*i:2*i+2]):
            cell = va+24+8*j
            assert rel[cell] == pc and units.binary == u.binary
            struct.pack_into('<Q', table, cell-va, pc)
            obj, name, section, code = func
            src, row = place.inputs('registry-keys', pc)
            assert src == code and key.stable(name) == row['symbol']
            task = i%2 == 0
            at, branch = (26, b'\xff\x20') if task else (34, b'\xff\x13')
            assert code[at:at+2] == branch
            loc = 0x6497390 if i < 2 else 0x6497590
            fields = []
            for r, addr, old in zip(obj.rela(section), (loc, 0x64df830, 0x64dffd0),
                                    row['relocations'], strict=True):
                off, kind, add, sym = r
                assert old == dict(offset=off, kind=kind, addend=add)
                assert kind == (2 if addr == loc else 9) and add == -4
                assert code[off:off+4] == bytes(4)
                fields.append((off, addr+add))
            result, linked = place.compare(data, fdes, code, row, [fields])
            hits = [int(a, 16) for a, _ in result['hits']]
            assert set(hits) == set(key.TABLES[va])
            other, = set(hits)-{pc}
            assert other != rel[cell] and rel[va+32-8*j] == other
            bound = [key.bind(im, u, pc, linked, obj, r, []) for r in obj.rela(section)]
            assert json.loads(json.dumps(bound)) == row['bindings']
            trials = result.pop('trials')
            result.update(offset=len(blob), cell=cell, swapped=other, indirect=pc+at,
                          trials=len(trials), bindings=bound)
            out['bodies'].append(result)
            blob.extend(linked)
        out['tables'].append(dict(va=va, raw=raw, relocated=table.hex(), initializer=init))
    assert len(blob) == 572 and len(out['bodies']) == 8
    return out, blob


if __name__ == '__main__':
    print(place.SHA, sys.version.split()[0])
    im = key.image()
    image = place.image()
    a, b = [run(d, im, *image) for d in sys.argv[1:]]
    assert a == b
    (HERE/'placed.hex').write_text(a[1].hex()+'\n', encoding="utf-8")
    (HERE/'results.json').write_text(json.dumps(a[0], indent=1)+'\n', encoding="utf-8")
