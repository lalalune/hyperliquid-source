"""Compare the connector's three result paths and their exception metadata."""
import json
import runpy
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
parent = SimpleNamespace(**runpy.run_path(str(HERE.parent/'connector-resume/replay.py')))
check, place = parent.check, parent.place
OUTCOMES = {0x4ece740: 0x5ab4123, 0x4ece1f0: 0x5ab415f, 0x4784d00: 0x5ab41c4}


def word(data, p):
    return struct.unpack_from('<i', data, p)[0]


def record(data, p):
    return data[p:p+4+word(data, p)]


def sites(raw):
    assert raw[:2] == b'\xff\x9b'
    p = 2

    def uleb():
        nonlocal p
        value = 0
        for shift in range(0, 35, 7):
            byte = raw[p]
            p += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError('oversize ULEB')

    type_end = uleb() + p
    assert type_end <= len(raw) and raw[p] == 1
    p += 1
    end = uleb() + p
    rows = []
    while p < end:
        rows.append([uleb() for _ in range(4)])
    assert p == end
    return rows


def unwind(data, fdes, pc, item):
    obj, _, sec, code = item
    rel = list(obj.rela('.eh_frame'))
    j, = (j for j, (_, _, _, sym) in enumerate(rel) if sym[1] == sec)
    at, kind, add, sym = rel[j]
    assert (kind, add, sym[2]) == (2, 0, 0)
    f = fdes[pc][1]
    source = record(obj.data['.eh_frame'], at-8)
    target = record(data, f)
    assert word(source, 12) == len(code) == word(target, 12)
    assert source[16] == target[16] == (0 if pc == 0x4ece1f0 else 4)
    linked = bytearray(source)
    cie = f+4-word(target, 4)
    assert cie == (0xca6ed8 if source[16] == 0 else 0x103d604)
    struct.pack_into('<ii', linked, 4, f+4-cie, pc-f-8)
    result = dict(fde=f, source=source.hex(), target=target.hex(), cie=cie)
    if source[16]:
        off, kind, add, sym = rel[j+1]
        assert (off, kind, add, sym[2]) == (at+9, 2, 0, 0)
        assert sym[1].startswith('.gcc_except_table.') and not list(obj.rela(sym[1]))
        lsda = obj.data[sym[1]]
        address = f+17+word(target, 17)
        assert 0x16c2c0 <= address <= 0x4303f4-len(lsda)
        struct.pack_into('<i', linked, 17, address-f-17)
        native = data[address:address+len(lsda)]
        assert lsda == native
        for i in range(len(lsda)):
            bad = bytearray(lsda)
            bad[i] ^= 1
            assert bad != native
        rows = sites(lsda)
        insns = {i.address for i in parent.capstone.Cs(parent.capstone.CS_ARCH_X86,
                 parent.capstone.CS_MODE_64).disasm(code, 0)}
        for start, size, pad, action in rows:
            assert start in insns and start+size in insns | {len(code)}
            assert pad in insns and action in (0, 1)
        result.update(lsda=address, raw=lsda.hex(), sites=rows)
        print(hex(pc), 'LSDA', hex(address), len(lsda), 'bytes', len(rows), 'rows')
        if pc == 0x4784d00:
            for call, landing in zip([0x1c, 0x30, 0x41, 0x55], [0xfe, 0xef, 0xe0, 0xd1]):
                assert [p for a, n, p, t in rows if a <= call < a+n and not t] == [landing]
                print('constructor', hex(pc+call), 'cleanup', hex(pc+landing))
    result.update(placed=linked.hex(), exact=linked == target)
    print(hex(pc), 'FDE source/target', len(source), len(target), 'placed exact', result['exact'])
    assert result['exact'] == (pc != 0x4784d00)
    if not result['exact']:
        assert len(source) == 72 and len(target) == 68
    return result


def run(directory, im, data, fdes):
    app = parent.group(directory)
    net = parent.group(directory, 'net_utils')
    dial = check.select(app, 'Stream$GT$7connect28', 0)
    src, row, fields = parent.placement(im, dial, parent.PC)
    assert place.link(src, parent.PC, fields) == im.read(parent.PC, len(src))
    results = dict(connector=unwind(data, fdes, parent.PC, dial), children=[])
    blob = bytearray()
    for pc, call in OUTCOMES.items():
        b, = (b for b in row['bindings'] if b.get('target') == pc)
        off = b['offset']
        size = 6 if pc == 0x4784d00 else 5
        assert parent.PC+off+4 == call+size
        name, = (sym[0] for at, _, _, sym in dial[0].rela(dial[2]) if at == off)
        child = check.child(dial, net+app, name.removeprefix('.text.'))
        raw, child_row, layout = parent.placement(im, child, pc)
        result, linked = place.compare(data, fdes, raw, child_row, [layout])
        assert result['hits'] == [(hex(pc), 0)]
        result.update(offset=len(blob), call=call, instruction=im.read(call, size).hex(),
                      unwind=unwind(data, fdes, pc, child))
        results['children'].append(result)
        blob.extend(linked)
        if pc == 0x4784d00:
            for frag, dest in [('Traffic3get', 0x4781450), ('Compression3get', 0x4785a10)]:
                getter = check.child(child, net, frag)[3]
                expected = fdes[dest][0]
                assert len(getter) != expected
                print(frag, 'unmatched source/target', len(getter), expected)
                result.setdefault('getter_gaps', []).append([dest, len(getter), place.sha(getter), expected])
    return results, blob


if __name__ == '__main__':
    print(place.SHA, sys.version.split()[0], parent.capstone.__version__)
    im = check.image()
    data, fdes, _ = place.image()
    a, b = [run(d, im, data, fdes) for d in sys.argv[1:]]
    assert a == b
    (HERE/'placed.hex').write_text(a[1].hex()+'\n', encoding="utf-8")
    (HERE/'results.json').write_text(json.dumps(a[0], indent=1)+'\n', encoding="utf-8")
