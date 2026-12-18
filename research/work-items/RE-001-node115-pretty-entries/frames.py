"""Check the caller edges and the FDE programs of three pretty writers."""
from pathlib import Path
import json
import struct
import sys
from census import HERE, CASES, pair, require, sha
import unwind_compare_115 as unwind

CALLERS = {v[1]: (k, v[4]-v[1]) for k,v in CASES.items()}


def main(build):
    node = pair.ELF.read_bytes()
    require(sha(node) == pair.SHA, 'wrong ELF')
    target = unwind.Image(node, unwind.TARGET_NAMES)
    print(pair.SHA)
    for caller, (expected, displacement) in CALLERS.items():
        site = caller + displacement
        require(site + 5 <= target.fdes[caller]['end'], 'caller bound')
        op = target.body(site, 5)
        dest = site + 5 + struct.unpack_from('<i', op, 1)[0]
        require(op[0] == 0xe8 and dest == expected, 'caller edge')
        print(hex(caller), hex(site), op.hex(), hex(dest))

    rows = json.loads((HERE / 'census.json').read_bytes())['records']
    functions = {}
    for path in sorted((build / 'release/deps').glob('l1map_pair_seq.l1map_pair_seq*.rcgu.o')):
        obj = unwind.Object(path.read_bytes())
        for names, section, offset, size in obj.functions():
            if size in (1143, 1212, 453):
                body, fields = obj.body(section, offset, size)
                functions[sha(body)] = obj.frame(section, offset), fields
    require(set(CASES) == {r['start'] for r in rows}, 'coverage')
    for r in rows:
        start = r['start']
        frame, fields = functions[r['source_body_sha256']]
        require(sorted(fields) == sorted((f['offset'], f['width']) for f in r['relocations']), 'fields')
        other = target.frame(start)
        result = unwind.cause(frame, other)
        print(hex(start), result, frame['range'], frame['cfa'].hex(), other['cfa'].hex())
        require(result in ('equal', 'padding') and other['lsda'] is None, 'unwind')
        require(unwind.cause(dict(frame, range=frame['range']-1), other) == 'range', 'range control')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
