"""Place reporting-enabled getter sections at every compatible #115 text FDE."""
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]/'RE-012-node115-client-deadlines/reconnect-drop-placement'))
import place

key = SimpleNamespace(**runpy.run_path(str(HERE.parent/'replay.py')))
TRAFFIC, LZ4 = 0x4781450, 0x4785a10


def getters(directory):
    lib = key.Units(Path(directory), 'tcp-reports')
    local = key.Units(Path(directory), 'getters')
    ctor = key.select(local.group, 'Stream$LT$S$GT$3new', 0)
    for at, name in [(29, '7Traffic3get'), (66, '11Compression3get')]:
        first = local.child(ctor, at, name)
        assert first[1] == local.child(ctor, at+20, name)[1]
    return [(TRAFFIC, lib, key.select(lib.group, '7Traffic3get', 0)),
            (LZ4, local, first)]


def layout(pc, name, tables):
    # Map by symbol and role, without decoding the target displacement.
    if '11rustc_entry' in name:
        return 0x476f130 if pc == TRAFFIC else 0x476f010
    if name == 'anon':
        return next(tables)
    if name == '.LCPI':
        return 0x450790
    if name == '_Unwind_Resume':
        return 0x63f0a50
    if '9drop_slow' in name:
        return 0x64eb128  # 24-byte Arc allocation
    candidates = {**key.SLOTS, **key.GOT, 0x5c842e0: ('Timespec3now',)}
    addr, = (a for a, (fragment, *_) in candidates.items() if fragment in name)
    return addr


def run(directory, im, data, fdes):
    queue = []
    output = dict(target=place.SHA, edges=key.edges(im)[:6], bodies=[])
    blob = bytearray()
    for pc, units, func in getters(directory):
        obj, name, sec, code = func
        src, row = place.inputs('registry-keys', pc)
        assert src == code and key.stable(name) == row['symbol']
        fields = []
        task, registry, loc = ((0x6497340, 0x6497368, 0x6497328) if pc == TRAFFIC
                               else (0x6497518, 0x64974d8, 0x6497500))
        tables = iter([task, loc, registry, loc])
        rel = list(obj.rela(sec))
        for (off, kind, add, sym), old in zip(rel, row['relocations'], strict=True):
            assert old == dict(offset=off, kind=kind, addend=add)
            assert src[off:off+4] == bytes(4)
            fields.append((off, layout(pc, key.stable(sym[0]), tables)+add))
        assert not list(tables)
        result, linked = place.compare(data, fdes, src, row, [fields])
        assert result['hits'] == [(hex(pc), 0)]
        bound = [key.bind(im, units, pc, linked, obj, r, queue) for r in rel]
        assert json.loads(json.dumps(bound)) == row['bindings']
        other = "11Compression3get" if pc == TRAFFIC else "7Traffic3get"
        alt = key.select(units.group, other, 0)[3]
        dest = LZ4 if pc == TRAFFIC else TRAFFIC
        assert len(alt) != fdes[dest][0]
        result["same_probe_negative"] = [dest, len(alt), place.sha(alt), fdes[dest][0]]
        print(units.binary, other, "unmatched", len(alt), fdes[dest][0])
        result.update(offset=len(blob), bindings=bound)
        output['bodies'].append(result)
        blob.extend(linked)
    assert len(queue) == 8
    return output, blob, queue


if __name__ == '__main__':
    print(place.SHA, sys.version.split()[0])
    im = key.image()
    data, fdes, _ = place.image()
    a, b = [run(d, im, data, fdes)[:2] for d in sys.argv[1:]]
    assert a == b
    (HERE/'placed.hex').write_text(a[1].hex()+'\n', encoding="utf-8")
    (HERE/'results.json').write_text(json.dumps(a[0], indent=1)+'\n', encoding="utf-8")
