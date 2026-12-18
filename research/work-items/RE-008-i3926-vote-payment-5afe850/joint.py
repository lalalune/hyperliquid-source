"""Check the exact child referenced by each qualifying parent in one clean build."""
from pathlib import Path
import sys

from census import CASES, ROOT, SHA, compare, digest, eh_frame_records, require, symbols

raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
require(digest(raw) == SHA, 'wrong capture')
fdes = {r['start']: r['end'] for r in eh_frame_records(raw)[1]}
functions = list(symbols(Path(sys.argv[1]), joint=True))
defined = {s: (body, fields) for s, body, fields in functions}
require(len(defined) == len(functions), 'ambiguous build')
print('RE-008 #3926 joint build node115', SHA)
for child, size, writer, parent, site in CASES:
    pairs = 0
    for name, body, fields in functions:
        if 'UniqueKeyState' not in name or len(body) != fdes[parent] - parent:
            continue
        target = raw[parent-4096:fdes[parent]-4096]
        if not compare(body, target, fields)['relocation_qualified']:
            continue
        offset = site + 1 - parent
        field, = [r for r in fields if r['offset'] == offset]
        require(field['kind'] == 4 and field['addend'] == -4 and body[offset-1] == 0xe8, field)
        destination = site + 5 + int.from_bytes(target[offset:offset+4], 'little', signed=True)
        require(destination == child and fdes[child] == child + size, writer)
        called = field['symbol']
        require('UserUsd' in called, field)
        nested, rels = defined[called]
        require(len(nested) == size, called)
        expected = raw[child-4096:child-4096+size]
        require(compare(nested, expected, rels)['relocation_qualified'], called)
        print(writer, hex(parent), name, digest(body), 'PLT32', offset, hex(child), called, digest(nested))
        pairs += 1
    require(pairs > 0, writer)
    print(writer, 'matching parent/child symbol pairs', pairs, 'counted once')
