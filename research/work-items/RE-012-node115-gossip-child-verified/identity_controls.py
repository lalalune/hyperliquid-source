"""Negative controls for the function-body identity check in verify.py.

Each control replaces what a caller's PLT32 field resolves to and expects
compiled() to stop at 'caller target body': every other FUNC body in the
four probe objects, three single-bit changes of the matched body, and one
altered relocation row. Usage: identity_controls.py <build dir>.
"""
import sys
from pathlib import Path

import verify as V

root = Path(sys.argv[1])
im = V.x.load_image()
real = V.definitions
objects = [V.cli.Object(f.read_bytes()) for f in sorted((root/'child-4').glob('probe.probe.*rcgu.o'))]
bodies = {(b, tuple(f)) for o in objects for _, b, f in o.funcs}


def rejection(substitute):
    V.definitions = substitute
    try:
        V.compiled(im, root)
    except ValueError as err:
        return str(err)
    finally:
        V.definitions = real
    return 'accepted'


def swap(old, new):
    def resolve(objs, caller, label):
        return [new if d == old else d for d in real(objs, caller, label)]
    return resolve


V.compiled(im, root)
print('baseline accepted')
for start in V.FIELDS:
    _, end = im.exact_fde(start)
    match = 'insert_recursing' if start == V.TREE else 'binary_search_by'
    (body, rows), = {(b, tuple(f)) for o in objects for ns, b, f in o.funcs
                     if len(b) == end-start and any(match in n for n in ns)}
    old = (body, list(rows))
    others = [(b, list(f)) for b, f in bodies if (b, f) != (body, rows)]
    flips = []
    for pos in (0, len(body)//2, len(body)-1):
        bad = bytearray(body)
        bad[pos] ^= 1
        flips.append((bytes(bad), list(rows)))
    moved = (body, [(o, k, a-1) for o, k, a in rows] or [(0, 4, -4)])
    outcome = [rejection(swap(old, new)) for new in others + flips + [moved]]
    V.require(outcome == ['caller target body']*len(outcome), 'identity control accepted')
    print(hex(start), len(others), 'other bodies,', len(flips), 'bit flips and 1 relocation row rejected')
