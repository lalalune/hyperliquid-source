"""Compare the same Vec specializations at ordinary opt-level 3 and 2."""
from pathlib import Path
import json
import sys

from compare import HERE, census, functions, digest

t = census.Target()
print('node115', census.SHA)
doc = json.loads((HERE/'census.json').read_bytes())
for level, directory in zip((3, 2), sys.argv[1:], strict=True):
    defs = functions(Path(directory))
    for w in doc['windows']:
        a = w['start']
        code = t.read(a, w['end']-a)
        symbol = w['symbol'].removeprefix('Vec::drop (layout model) ')
        fn, = [f for name, items in defs.items() if 'Vec' in name and census.demangle([name])[0] == symbol
               for _, f in items]
        raw = fn[1]
        print(level, hex(a), len(raw), len(code), digest(raw))
        if len(raw) == len(code):
            result = census.byte_progress.compare(raw, code, census.rows_for(fn))
            if not (not result['relocation_qualified']):
                raise AssertionError()
            print(result['raw_equal_bytes'], result['non_relocation_difference_offsets'])
