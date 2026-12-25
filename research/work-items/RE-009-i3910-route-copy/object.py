#!/usr/bin/env python3
"""Extract complete compiler records without access to the node."""
import argparse
import json
import runpy
import sys
from hashlib import sha256
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument('deps', type=Path)
parser.add_argument('--extract', type=Path,
                    default=Path('research/work-items/RE-009-i3910-shard-placement/extract.py'))
args = parser.parse_args()
if sha256(args.extract.read_bytes()).hexdigest() != '37dd968c953d6adc2fb0423f920597d44dd0a14c6a5d9da1485159d5a17d287b':
    raise RuntimeError('unverified ELF extractor')
lib = runpy.run_path(str(args.extract))
require = lib['require']


class Witness(lib['Crate']):
    def wanted(self, name):
        return 'drop_in_place$LT$rt..loaded..Loaded$LT$' in name


crate = Witness(args.deps, 'rt')
records = {}
for name in sorted(crate.symbols):
    row, refs = crate.record(name)
    n = int(name.split('Loaded$LT$')[1].split('_usize')[0])
    require(n not in records and n in (5, 8, 14), 'loaded type')
    # Crate.record checks the CIE through this object-local back-reference.
    # The final image assigns a new one after folding equivalent CIEs.
    fde = bytearray.fromhex(row['fde'])
    print('N', n, 'object CIE pointer', fde[4:8].hex(), file=sys.stderr)
    fde[4:8] = bytes(4)
    row['fde'] = fde.hex()
    require(refs[60] == refs[112] and refs[85] == refs[135], 'normal and cleanup symbols')
    tree, _ = crate.function(refs[85])
    row['tree'] = tree
    writer, _ = crate.function(refs[60])
    row['writer_size'] = len(bytes.fromhex(writer['body']))
    records[n] = row
require(len(records) == 3, 'three distinct specializations')
print(json.dumps(records, sort_keys=True, indent=2))
