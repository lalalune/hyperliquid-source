"""Mutate the in-memory image after checking the node digest."""
from pathlib import Path
import sys
from census import CASES, elf, inspect

t = elf.Target()
objects = [elf.Obj(p) for p in sorted(Path(sys.argv[1]).glob('alt_evm_decode_bin-*.rcgu.o.rcgu.o'))]
original = t.read
for a, case in CASES.items():
    body, record = inspect(t, objects, a, case)
    points = {a, t.fde[a]-1, *(x+1 for _, x in case[2])}
    points.update(a + r['offset'] for r in record['relocations'])
    points.update(f['address'] for f in record['helpers'] if 'target_length' not in f)
    points.add(int(record['unwind']['fde'], 16)+12)
    if record['unwind']['lsda']:
        points.update([0x63f0a50, 0x63f0a52, int(record['unwind']['lsda'], 16)])
    points.update(x['address'] for x in record['constants'])
    for va in points:
        def corrupt(at, n):
            data = bytearray(original(at, n))
            if at <= va < at + len(data):
                data[va-at] ^= 1
            return bytes(data)
        t.read = corrupt
        try:
            inspect(t, objects, a, case)
        except (AssertionError, ValueError):
            pass
        else:
            raise AssertionError(f'accepted mutation {va:#x}')
        finally:
            t.read = original
    print(hex(a), len(points), 'target mutations rejected')
