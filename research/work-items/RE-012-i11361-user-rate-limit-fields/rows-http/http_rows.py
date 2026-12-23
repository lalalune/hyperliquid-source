# SPDX-License-Identifier: MIT
"""RE-012 #11361 from two exchange maps through HTTP reply arm 22."""
import hashlib
import inspect
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "volume-rows"))
import rows as r

check, user, M = r.check, r.user, r.M
fixtures = r.cases + [(r.empty, (20, n, M, 0)) for n in
                      (99, 100, 2**53+1, M-16, M)]
totals = r.rust(fixtures)
usage = [(142, 100, user), (7, 107, user), (142, 100, bytes(20))]
tests = [(i, a, b, key) for i in range(len(fixtures)) for a, b, key in usage]
inputs = ''.join(f'{totals[i][2]} {a if k == user else 0} {b if k == user else 0}\n'
                 for i, a, b, k in tests)

# Reuse the sibling's checked Cargo build and HTTP reader with this input set.
wire = here.parent / 'ready-json/wire.py'
source = wire.read_text().split('for i, (line, case) in enumerate(')[0]
check(source.count('input=c.inputs.encode()') == 1, "wire input")
ns = dict(__file__=str(wire), inputs=inputs)
exec(compile(source.replace('input=c.inputs.encode()', 'input=inputs.encode()'),
             str(wire), 'exec'), ns)
c = ns['c']


def configure(m, index, venues, charged, reserved, key):
    events = r.b.configure(m, None, venues, charged, reserved, key)
    r.install(m, fixtures[index])
    return events


# The previous path guard and event list assumed both volume hooks.
# Retain guard, cleanup, release and ready checks for real interpreted calls.
source = inspect.getsource(c.project)
old = '["fold"] + ["dex"]*len(volumes)'
check(source.count(old) == source.count('len(path) < 900') == 1, 'projection anchors')
source = source.replace('len(path) < 900', 'len(path) < 2000').replace(
    old, '["overflow"]*{4: 2, 5: 3, 6: 4, 7: 1}.get(fold, 0)')
env = dict(vars(c), configure=configure)
exec(compile(source, 'row projection', 'exec'), env)
print("projection", hashlib.sha256(source.encode()).hexdigest())


def project(test, patches=None):
    i, a, b, key = test
    payload, path = env['project']((i, fixtures[i][1:], a, b, key), patches)
    check(path.count(r.starts[0]) == path.count(r.starts[2]) == 1, "fold and spot")
    check(path.count(r.starts[1]) == 2*(len(fixtures[i])-1), "venue passes")
    body, steps = ns['render'](payload)
    return body, payload, path, steps


seen = set()
for test, expected in zip(tests, ns['lines'], strict=True):
    body, payload, path, steps = project(test)
    check(body == expected, f"body {test} {body!r} vs {expected!r}")
    seen.update(path)
    i, a, b, key = test
    print("PASS", i, fixtures[i], a, b, key == user, payload.hex(), len(path),
          steps, 200, "application/json", body.decode())
    if test == tests[9]:
        print("ordered VA", ' '.join(f'{v:x}' for v in path))
c.dump([*c.starts, *r.starts], seen)
for slot in c.slots:
    print('RELATIVE %#x -> %#x' % (slot, c.rel[slot]))
for start in ns['starts']:
    lo, hi = c.image.exact_fde(start)
    c.dump([start], {pc for pc in ns['seen'] if lo <= pc < hi})
for va, old, new in [(0x2a8b11f, 80, 88), (0x2a8b224, 64, 72),
                     (0x2b91a59, 96, 88), (0x2b91af3, 40, 8)]:
    check(c.image.blob[c.image.offset(va)] == old, "control byte")
    body, *_ = project(tests[9], {va: new})
    check(body != ns['lines'][9], "undetected field corruption")
    print("REJECT %x %02x -> %02x" % (va, old, new), body.decode())
