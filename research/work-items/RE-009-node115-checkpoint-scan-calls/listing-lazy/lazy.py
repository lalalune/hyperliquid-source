"""RE-009. Follow the listing destructors to the same LazyLock instance."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'listing-frames'))
from compare_listing import (Object, capture, compare, body, read, resolve,
                             DROPS, LAZY, RESUME, PANIC, FREE)

FRAME = ('BacktraceFrame', 0x1538cb0)
MSG, LOC, FILE = 0x467148, 0x63fe038, 0x442e47
ROLES = [FRAME, FRAME, FREE, ('anon.', MSG), ('anon.', LOC),
         ('panic_fmt', 0x64df6b8), FRAME, PANIC, FRAME, FREE, RESUME, PANIC]
CALLERS = {va: DROPS[va][0] for va in (0x14cb850, 0x14cbce0)}
CALLERS[0x14c5540] = '74drop_in_place$LT$anyhow..error..ErrorImpl'


def listing(folder):
    for path in sorted(Path(folder).glob('listing.listing*rcgu.o')):
        obj = Object(path.read_bytes())
        for sec, (name, raw, rels) in obj.functions.items():
            yield obj, sec, name, raw, rels


def data(folder):
    functions = list(listing(folder))
    [(obj, sec, name, _, _)] = [f for f in functions if LAZY[0] in f[2]]
    callers = []
    for va, key in CALLERS.items():
        [(o, s, _, raw, _)] = [f for f in functions if key in f[2]]
        [(off, kind, addend, _)] = [e for e in o.edges(s) if e[3][0] == name]
        assert (kind, addend, raw[off-1:off+4]) == (4, -4, b'\xe8'+bytes(4))
        callers.append((va, off))
    edges = list(obj.edges(sec))
    msg, loc = [edges[i][3][1] for i in (3, 4)]
    assert all(edges[i][3][2] == 0 for i in (3, 4))
    assert not list(obj.edges(msg))
    [(p, k, a, (_, file, v))] = obj.edges(loc)
    assert (p, k, a, v) == (0, 1, 0, 0)
    assert not list(obj.edges(file))
    return callers, obj.data[msg], obj.data[loc], obj.data[file]


def main():
    node = capture()
    compare(node, {LAZY[1]: (LAZY[0], ROLES)})
    result = data(sys.argv[1])
    assert result == data(sys.argv[2])
    callers, message, location, path = result
    for va, off in callers:
        code = body(node, va)
        assert code[off-1] == 0xe8 and resolve(code, va, off) == LAZY[1]
        print(hex(va+off-1), code[off-1:off+4].hex(), '->', hex(LAZY[1]))
    rel = node.relative()
    assert rel[0x64df6b8] == 0x1680e80 and rel[LOC] == FILE
    assert struct.unpack('<QQII', location) == (0, len(path)-1, 91, 18)
    assert path.endswith(b'\0') and len(message) == 60
    assert body(node, LAZY[1])[201:206] == struct.pack('<BI', 0xbe, 2*len(message)+1)
    print('panic_fmt 0x64df6b8 -> 0x1680e80, file RELATIVE', hex(FILE))
    print('source', message, location.hex(), path)
    assert read(node, LOC, 8) == bytes(8)
    for addr, source in [(MSG, message), (LOC, location), (FILE, path)]:
        target = read(node, addr, len(source))
        assert source == target and read(node, addr+1, len(source)) != source
        for i in range(len(source)):
            bad = bytearray(target)
            bad[i] ^= 1
            assert source != bad
        print(hex(addr), target.hex(), len(source), 'byte controls, shift rejected')
    resolved = struct.pack("<Q", rel[LOC]) + read(node, LOC+8, 16)
    assert struct.pack("<Q", FILE) + location[8:] == resolved
    assert struct.pack("<Q", FILE+1) + location[8:] != resolved


if __name__ == '__main__':
    main()
