"""Check the caller edges and the FDE programs of the five outer writers."""
from pathlib import Path
import json
import struct
import sys
from census import HERE, SITES, pair, require, sha
import unwind_compare_115 as unwind

# Registered Compound::serialize_entry FDEs, each with an e8 at entry + 0x108.
CALLERS = {
    0x465a6f0: 0x45fc070,
    0x466cb70: 0x45fc070,
    0x46645f0: 0x45fc8b0,
    0x46659e0: 0x45ff6b0,
    0x466d0a0: 0x4616cb0,
    0x5098270: 0x50664e0,
}


def main(build):
    node = pair.ELF.read_bytes()
    require(sha(node) == pair.SHA, 'wrong ELF')
    target = unwind.Image(node, unwind.TARGET_NAMES)
    print(pair.SHA)
    for caller, expected in CALLERS.items():
        site = caller + 0x108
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
            if size in (2110, 2126):
                body, fields = obj.body(section, offset, size)
                functions[sha(body)] = obj.frame(section, offset), fields
    require(set(SITES) == {r['start'] for r in rows}, 'coverage')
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
