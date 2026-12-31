"""Replay the measured root and controls on the authenticated target without Cargo outputs."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, digest, frames, read

p = Path(__file__).resolve().parent
doc = json.loads((p/'records.json').read_bytes())
blob = (p/'bodies.bin').read_bytes()
assert doc['target_sha256'] == SHA
print('#115', SHA, flush=True)
offset = 0
assert [(r['mode'], r['units']) for r in doc['records']] == [
    ('remote', 3), ('remote', 2), ('event', 3), ('binary', 3), ('late', 3)]
for row in doc['records']:
    start, end = row['start'], row['end']
    assert start == 0x16f6f90 and frames[start] == row['frame'] and end == frames[start]['end']
    target = read(start, end-start, '.text')
    assert digest(target) == row['target_body_sha256'] and row['source_offset'] == offset
    code = blob[offset:offset+row['source_length']]
    assert digest(code) == row['source_body_sha256']
    offset += len(code)
    if len(code) == len(target):
        metrics = compare(code, target, row['relocations'])
        assert all(row[k] == v for k, v in metrics.items())
        assert metrics['relocation_qualified'] == (row['mode'] in ('remote', 'late'))
        if metrics['relocation_qualified']:
            assert read(frames[start]['lsda'], 236) == bytes.fromhex(row['lsda'])
            assert code[1609:1616].hex() == '4c8b3500000000'
            assert target[1609:1616].hex() == '49c7c6d0eeffff'
            assert not compare(code, target, row['relocations'][1:])['relocation_qualified']
        print(row['mode'], len(code), metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes'], flush=True)
    else:
        assert row['extent_mismatch'] and len(code) in (3820, 4910)
        print(row['mode'], len(code), 'extent mismatch', flush=True)
        for s in row.get('siblings', []):
            a = s['start']
            other = read(a, frames[a]['end']-a, '.text')
            assert digest(other) == s['sha256']
            check = compare(code, other, row['relocations'])
            assert len(check['non_relocation_difference_offsets']) == 84
            assert all(s[k] == v for k, v in check.items())
assert offset == len(blob)
caller = doc['records'][-1]['caller']
parent = read(0x17457f0, frames[0x17457f0]['end']-0x17457f0, '.text')
candidate = bytes.fromhex(caller['object_hex'])
assert digest(candidate) == caller['sha256'] and digest(parent) == caller['target_sha256']
metrics = compare(candidate, parent, caller['relocations'])
assert all(caller[k] == v for k, v in metrics.items())
assert metrics['non_relocation_difference_offsets'] == [10412, 10414]
print('0x17457f0', len(parent), metrics['non_relocation_difference_offsets'], flush=True)
