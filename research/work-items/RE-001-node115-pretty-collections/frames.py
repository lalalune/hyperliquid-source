"""Check the caller edges and the FDE programs of both pretty writers."""
from pathlib import Path
import json
import struct
import sys
from census import HERE, START, pair, require, sha
import unwind_compare_115 as unwind

CALLERS = {0x465ba50: (START, 0x106), 0x3c43ae0: (0x45fbd30, 0xce)}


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
            if size in (824, 1888):
                body, fields = obj.body(section, offset, size)
                functions[sha(body)] = obj.frame(section, offset), fields
    require({START, 0x45fbd30} == {r['start'] for r in rows}, 'coverage')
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
