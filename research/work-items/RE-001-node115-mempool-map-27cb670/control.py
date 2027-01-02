"""Test whether equal-length builds still have the expected cleanup code."""
import sys
from pathlib import Path
from compare import c, CASES, LAYOUT, MAP

t = c.Target()
print('six codegen units', c.SHA)
seen = set()
for path in c.objects(Path(sys.argv[1]), 'map_rows'):
    obj = c.Obj(path)
    for fn in obj.funcs:
        if 'MapVisitor' not in fn[0] or 'TransactionSigned' not in fn[0]:
            continue
        name = c.demangle([fn[0]])[0]
        if not name.startswith(f'<small_map::de::MapVisitor<{LAYOUT}>'):
            continue
        for a, (size, _, _, access, _) in CASES.items():
            method = 'visit_map' if access == MAP else 'visit_seq'
            if access not in name or f'::{method}::' not in name:
                continue
            body = fn[1]
            if not (len(body) == size and a not in seen):
                raise AssertionError()
            seen.add(a)
            dst = t.read(a, size)
            result = c.byte_progress.compare(body, dst, c.rows_for(fn))
            diff = result['non_relocation_difference_offsets']
            if not (len(diff) == (315 if a == 0x27d8150 else 8)):
                raise AssertionError()
            if not (not result['relocation_qualified']):
                raise AssertionError()
            adjust = bytes.fromhex('4883c718')
            if not (adjust in body and adjust not in dst):
                raise AssertionError()
            print(hex(a), 'size', size, 'unmasked differences', len(diff),
                  'first', diff[:4], 'add rdi,24 at source offset', hex(body.index(adjust)))
if not (seen == CASES.keys()):
    raise AssertionError()
