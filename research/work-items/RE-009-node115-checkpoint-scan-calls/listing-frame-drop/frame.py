"""Bind both LazyLock loops and their unwind paths to one compiler frame drop."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'listing-lazy'))
from lazy import FRAME, FREE, LAZY, listing
from compare_listing import body, capture, digest, eh_frame_records, read, resolve, u32


def extract(folder):
    funcs = list(listing(folder))
    [(obj, sec, name, raw, rels)] = [f for f in funcs if FRAME[0] in f[2]]
    [(caller, key, _, _, _)] = [f for f in funcs if LAZY[0] in f[2]]
    calls = [(p, k, a) for p, k, a, ref in caller.edges(key) if ref[0] == name]
    assert calls == [(p, 4, -4) for p in (78, 126, 238, 270)]
    assert rels == [(32, 9, -4), (172, 9, -4)]
    assert list(obj.edges(sec)) == [(*r, (FREE[0], '', 0)) for r in rels]
    eh = obj.data['.eh_frame']
    [(off, kind, add, (_, _, value))] = [e for e in obj.edges('.eh_frame')
                                         if e[3][1] == sec]
    assert (kind, add, value) == (2, 0, 0)
    start = off - 8
    base = start + 4 - u32(eh, start+4)
    cie = eh[base:base+4+u32(eh, base)]
    fde = eh[start:start+4+u32(eh, start)]
    assert cie[9:12] == b'zR\0' and fde[16] == 0
    assert fde[8:12] == bytes(4) and u32(fde, 12) == len(raw)
    assert [p for p, *_ in obj.edges('.eh_frame')
            if base <= p < base+len(cie) or start <= p < start+len(fde)] == [off]
    return name, calls, raw, rels, cie, fde


def main():
    node = capture()
    va = FRAME[1]
    result = extract(sys.argv[1])
    assert result == extract(sys.argv[2])
    name, calls, raw, rels, cie, fde = result
    print(sys.version.split()[0], name)
    caller = body(node, LAZY[1])
    for p, kind, add in calls:
        assert caller[p-1] == 0xe8 and resolve(caller, LAZY[1], p) == va
        print(hex(LAZY[1]+p-1), caller[p-1:p+4].hex(), kind, add, '->', hex(va))
    target = body(node, va)
    linked = bytearray(raw)
    for p, kind, add in rels:
        assert raw[p:p+4] == bytes(4) and resolve(target, va, p) == FREE[1]
        struct.pack_into('<i', linked, p, FREE[1]+add-va-p)
    assert linked == target
    print('GOTPCREL', rels, FREE[0], hex(FREE[1]))
    print('raw differences', [i for i, b in enumerate(raw) if b != target[i]])
    [frame] = [f for f in eh_frame_records(node.blob, node.sections)[1]
               if f['start'] == va]
    assert frame['lsda'] is None and frame['end'] == va+len(raw)
    c, f = frame['cie'], frame['fde']
    placed = bytearray(fde)
    struct.pack_into('<Ii', placed, 4, f+4-c, va-f-8)
    count = 0
    for addr, source, data in [(va, raw, linked), (c, cie, cie), (f, fde, placed)]:
        observed = read(node, addr, len(data))
        assert data == observed and data != read(node, addr+1, len(data))
        for i in range(len(data)):
            bad = bytearray(observed)
            bad[i] ^= 1
            assert bad != data
            count += 1
        print(hex(addr), len(data), 'source', digest(source), source.hex())
        print(hex(addr), len(data), 'target', digest(observed), observed.hex())
    print(count, 'byte controls and three shifted targets rejected')


if __name__ == '__main__':
    main()
