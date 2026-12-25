# SPDX-License-Identifier: MIT
"""RE-012 #11361 interpret three multi-entry tables through arm 22."""
import inspect
import struct
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'dense-volume'))
import dense as d

b, check = d.b, d.check
oracle = d.rust()
helpers = (0x2b6e540, 0x2b41610, 0x26fe6d0)
# Distinct usage membership. Include both delta signs and equality.
usage = {n: (3*n+10, 200-n) for n in range(32, 88)}
usage[50] = (155, 155)
inputs = ''.join('%d %d %d\n' % (v[3], *usage.get(n, (0, 0)))
                 for n, v in enumerate(oracle))

wire = here.parent / 'ready-json/wire.py'
source = wire.read_text().split('for i, (line, case) in enumerate(')[0]
check(source.count('input=c.inputs.encode()') == 1, 'wire input')
ns = dict(__file__=str(wire), inputs=inputs)
exec(compile(source.replace('input=c.inputs.encode()', 'input=inputs.encode()'),
             str(wire), 'exec'), ns)
c = ns['c']


def configure(m, n, venues, charged, reserved, key):
    events = b.configure(m, None, venues, 0, 0, None)
    d.install(m, oracle)
    m.real.update(helpers)
    mem = m.memory
    if override_default:
        mem.statics[b.rel[0x64e71a8]+8] = 321
    ids = list(range(32, 88, 2)) + list(range(33, 88, 2))
    for row, suffix in d.table(mem, b.exchange+0x14d8, b.dex+0x30000, ids, oracle, 96, 72):
        a, z = usage[suffix]
        mem.write(row+16, 8, a)
        mem.write(row+48, 8, z)
        mem.put_bytes(row+56, struct.pack('<iII', 1, 2, 3))
    step = m.step

    def observe(ins):
        pc = step(ins)
        if pc in (0x2a8a6a5, 0x2b919c2):
            observed.append(m.regs[b.x.RAX])
        return pc

    m.step = observe
    return events


source = inspect.getsource(c.project)
env = dict(vars(c), configure=configure)
for old, new in [('len(path) < 900', 'len(path) < 6000'),
                 ('["fold"] + ["dex"]*len(volumes)', '[]'),
                 ('request+8, user', 'request+8, key')]:
    check(source.count(old) == 1, 'projection anchor')
    source = source.replace(old, new)
exec(compile(source, 'dense projection', 'exec'), env)


observed = []
override_default = False


def project(n, patches=None):
    observed.clear()
    payload, path = env['project']((n, [0], 0, 0, d.key(n)), patches)
    for va in (*helpers, *d.helpers, *d.r.starts):
        count = {0x4717440:3, 0x45927a0:3, 0x3ee6740:2, 0x4716be0:2}.get(va, 1)
        check(path.count(va) == count, f'calls {va:x} {path.count(va)}')
    if not patches:
        index = (n-32)//2 + (n%2)*28
        ptr = b.dex+0x30000+index*96+8 if n in usage else b.rel[0x64e71a8]
        check(observed == [oracle[n][0], ptr], 'usage hash and pointer')
        check((0x2a8a6e0 in path) == (n in usage), 'usage membership')
    body, steps = ns['render'](payload)
    return body, payload, path, steps


seen = set()
for n, (values, expected) in enumerate(zip(oracle, ns['lines'], strict=True)):
    body, payload, path, steps = project(n)
    check(body == expected, f'{n} {body!r} vs {expected!r}')
    seen.update(path)
    print('PASS', n, values[3], usage.get(n), observed, path.count(0x26fe7b6), payload.hex(), len(path), steps,
          200, 'application/json', body.decode())
    if n == 43:
        print('ordered VA', ' '.join(f'{v:x}' for v in path))
c.dump([*c.starts, *d.r.starts, *d.helpers, *helpers], seen)
for slot in c.slots:
    print('RELATIVE %#x -> %#x' % (slot, c.rel[slot]))
for start in ns['starts']:
    lo, hi = c.image.exact_fde(start)
    c.dump([start], {pc for pc in ns['seen'] if lo <= pc < hi})
for va, old, new in [(0x26fe77d,88,72), (0x2a8a6ee,8,0),
                     (0x3ee67ef,144,128), (0x3ee6a69,104,88)]:
    check(c.image.blob[c.image.offset(va)] == old, 'control byte')
    body, *_ = project(43, {va:new})
    check(body != ns['lines'][43], 'missed corruption')
    print('REJECT %x %02x -> %02x' % (va, old, new), body.decode())
override_default = True
for n in (43, 90):
    body, *_ = project(n)
    expected = ns['lines'][n]
    if n == 90:
        expected = expected.replace(b'"nRequestsUsed":0', b'"nRequestsUsed":321')
        check(expected != ns['lines'][n], 'miss sensitivity')
    check(body == expected, 'default isolation')
    print('DEFAULT+8=321', n, body.decode())
