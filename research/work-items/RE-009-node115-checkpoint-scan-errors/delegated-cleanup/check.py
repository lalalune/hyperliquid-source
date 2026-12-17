"""RE-009. Follow the MessageError<String> constructor and both destruction slots."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'diagnostic-construct'))
from check import SHA256, compare, dest, graph, load_image, require, sha


def main():
    im = load_image()
    print('RE-009 Linux x86-64 #115', SHA256, sys.version.split()[0])
    first = graph(sys.argv[1])
    require(first == graph(sys.argv[2]), 'independent builds')
    rel = im.relative()

    def body(va):
        p = im.offset(va)
        return im.blob[p:p + im.exact_fde(va)[1] - va]

    scan = 0x59ffa30
    for n in (0x14a, 0x73a, 0x8e3):
        x = body(scan)
        print('selector', hex(scan+n), x[n:n+5].hex())
        require(x[n] == 232 and dest(x, scan, n+1) == 0x4ece230, 'msg')
    msg, ctor = 0x4ece230, 0x4ece2a0
    table = dest(body(ctor), ctor, 8)
    require(dest(body(msg), msg, 66) == ctor and table == 0x649e478, 'constructor')
    require(rel[0x64df4a0] == 0x635de30, 'sdallocx slot')
    print('msg, ctor, table, allocator', *(hex(v) for v in (msg, ctor, table, rel[0x64df4a0])))
    records = []
    for index, va, expected, count in [
            (2, dest(body(ctor), ctor, 149), 0x4e4e1f0, 2),
            (3, rel[table], 0x4ecddc0, 4),
            (7, rel[table+32], 0x4ece1a0, 2)]:
        require(va == expected, 'dispatch')
        (name, b, rels), names = first[1][index]
        x = body(va)
        print(hex(va), name.split('17h')[0], b.hex(), x.hex(), names)
        fields = [dict(offset=n, kind=k, addend=a, width=4) for n,k,a in rels]
        require([n for n,_,_ in rels] == [n for n,_ in names], 'edges')
        require([(k,a) for _,k,a in rels] == [(4,-4)]+[(9,-4)]*count+[(4,-4)], 'fields')
        require('LazyLock' in names[0][1] and [s for _,s in names[1:]] ==
                ['_rjem_sdallocx']*count+['_Unwind_Resume'], 'symbols')
        def edges(data):
            return [dest(data, va, n) for n,_,_ in rels]
        refs = [0x582ae20]+[0x64df4a0]*count+[0x63f0a50]
        result = compare(b, x, fields)
        require(result['relocation_qualified'] and edges(x) == refs, 'comparison')
        records.append(dict(start=va, end=va+len(x), source_sha256=sha(b),
                            target_sha256=sha(x), relocations=fields, refs=refs, **result))
        for n in [0]+[off for off,_,_ in rels]:
            bad = bytearray(x)
            bad[n] ^= 1
            match = compare(b, bad, fields)['relocation_qualified']
            require((not match if n == 0 else match and edges(bad) != refs), 'control')
            print('rejected', hex(va+n), 'edge' if n else 'opcode')
    print(json.dumps(records, sort_keys=True))


if __name__ == '__main__':
    main()
