#!/usr/bin/env python3
"""Extract the three compiler drops and their linkage without opening the node."""
from hashlib import sha256
from pathlib import Path
import json
import runpy
import sys

source = Path('research/work-items/RE-009-i3910-shard-placement/extract.py')
if sha256(source.read_bytes()).hexdigest() != '37dd968c953d6adc2fb0423f920597d44dd0a14c6a5d9da1485159d5a17d287b':
    raise ValueError('unverified extractor')
lib = runpy.run_path(str(source))
require = lib['require']


class Drops(lib['Crate']):
    def wanted(self, name):
        return 'drop_in_place' in name and any(t in name for t in (
            'evm..routes..Slot', 'base..records..Registration', 'option..Option$LT$std..io..buffered..bufwriter..BufWriter'))


crate = Drops(Path(sys.argv[1]), 'hl-*.evm')
records = {}
for name in sorted(crate.symbols):
    row, refs = crate.record(name)
    n = len(bytes.fromhex(row['body']))
    require(n in (79, 103, 370) and n not in records, 'drop size')
    fde = bytearray.fromhex(row['fde'])
    print('size', n, 'CIE back-reference', fde[4:8].hex(), file=sys.stderr)
    fde[4:8] = bytes(4)
    row['fde'] = fde.hex()
    records[n] = row
    if n == 370:
        slot = refs
require(len(records) == 3, 'three drops')
for offset, size in ((294, 103), (346, 79)):
    linked, _ = crate.function(slot[offset])
    require(linked['body'] == records[size]['body'], 'local child')
require(slot[90][0] == records[103]['fields'][0][3] or
        lib['label'](slot[90][0]) == records[103]['fields'][0][3], 'buffered file specialization')
print(json.dumps(records, indent=2, sort_keys=True))
