#!/usr/bin/env python3
"""Check the residual pair without relying on the FDE address census."""
from argparse import ArgumentParser
import json
from pathlib import Path
import re
from struct import iter_unpack, pack, unpack_from
import sys

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
parser = ArgumentParser(description=__doc__, allow_abbrev=False)
parser.add_argument('--root', type=Path, default=here.parents[2])
root = parser.parse_args().root.resolve()
sys.path.insert(0, str(root/'tools'))
import unwind_compare_115 as u
from inputs import NODE, UINT, compiler, frame, sha
from predict import Search
from unwind_compare_115 import require

compiled = compiler(root)
data = bytearray((root/u.TARGET).read_bytes())
require(sha(data) == NODE == u.SHA256, 'node #115')
text, = [r for r in u.sections(data) if r['name'] == '.text']
for a, row in compiled.items():
    pos, n = text['offset']+a-text['address'], len(row['raw'])//2
    data[pos:pos+n] = bytes(n)
image = u.Image(bytes(data), u.TARGET_NAMES)
for a in compiled:
    del image.fdes[a]
s = Search(image, compiled)
x, y = [int(v, 16) for v in json.loads((here/'refinement.json').read_bytes())['equivalent_pair']['candidates']]
pair = {x, y}
require(len(pair) == 2 and x in s.analogs(y) and s.refs(x) == s.refs(y)
        and frame(image, x) == frame(image, y), 'disjoint method equality')
require(s.child(UINT, 454)['fields'] == s.child(UINT, 1655)['fields'],
        'compiler references of the distinct methods')
print('PASS', NODE, 'redacted', len(compiled), 'roots')
print('PASS', hex(x), hex(y), 'size', s.fd[x], 'equal after normalizing displacements')
for k, (op, target) in s.refs(x).items():
    print('COMMON', k, op, hex(target))
base, blob = s.section('.text')
# Search overlapping instruction encodings even between FDEs.
for name, pattern, width in [('direct call/jump', rb'[\xe8\xe9]', 1),
                             ('RIP LEA', rb'(?=\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])', 2)]:
    hits = []
    for match in re.finditer(pattern, blob):
        k = match.start()+width
        if k+4 <= len(blob) and base+k+4+unpack_from('<i', blob, k)[0] in pair:
            hits.append(hex(base+match.start()))
    require(not hits, f'{name} unresolved hits {hits[:8]}')
    print('PASS', name, 'no matches in', len(blob), 'text bytes')
for name in ['.rela.dyn', '.rela.plt']:
    count = sum(v in pair for _, _, v in iter_unpack('<QQq', s.section(name)[1]))
    require(count == 0, 'addend reference')
    print('PASS', name, 'no matching addend')
require(all(pack('<Q', q) not in data for q in pair), 'absolute reference')
print('PASS no little-endian 64-bit absolute reference in redacted image')
