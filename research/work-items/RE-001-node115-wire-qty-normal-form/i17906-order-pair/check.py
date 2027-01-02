"""Static target preparation versus independent Order JSON output."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, 'tools')
import wire_qty_normal_form as wire
sys.path.insert(0, str(wire.PACKET / 'i17906-writer-growth'))
from growth import Image, unpack_from

if not __debug__:
    raise RuntimeError('requires assertions')

im = Image('node')
data = wire.TARGET.read_bytes()
if not (hashlib.sha256(data).hexdigest() == wire.SHA):
    raise AssertionError()
print('RE-001 node115', wire.SHA)
params = wire.parameters(data)


def body(start, digest):
    f = im.index[start]
    delta, size = unpack_from('<iI', im.get('.eh_frame', f+8, 8))
    if not (f+8+delta == start):
        raise AssertionError()
    b = im.get('.text', start, size)
    if not (hashlib.sha256(b).hexdigest() == digest):
        raise AssertionError()
    print('VA FDE size sha256', hex(start), hex(f), size, digest)
    return b


start = 0x2893980
order = body(start, '0817ce2bb47d90bd3d5161cd974fe135bd95b2007fddb9a21d69b3e8ab66e742')
qty = body(wire.START, wire.BODY_SHA)
print('order loads and calls', order[:70].hex())
print('quantity sign branch', qty[11:20].hex())
if not (qty[11:16] == bytes.fromhex('4885f60f88')):
    raise AssertionError()
if not (wire.START+20+unpack_from('<i', qty, 16)[0] == 0x41c5b3c):
    raise AssertionError()
for off in (49, 62):
    if not (order[off] == 0xe8):
        raise AssertionError()
    if not (start+off+5+unpack_from('<i', order, off+1)[0] == wire.START):
        raise AssertionError()

limit = 1 << 63
values = {0, limit-1, limit-2}
for base in [10**i for i in range(19)] + [2**32, 2**62, limit-1]:
    for k in range(9):
        unit = 10**k
        for delta in (-1, 0, 1):
            n = (base//unit+delta)*unit
            if 0 <= n < limit:
                values.add(n)
values = sorted(values)


def decimal(n):
    c, s = wire.limb_relation(n, params)
    if not (c * 10**(8-s) == n and (not s or c % 10)):
        raise AssertionError()
    digits = str(c).zfill(s+1)
    return digits[:-s]+'.'+digits[-s:] if s else digits


texts = {n: decimal(n) for n in values}
cases = [(p, s, flag) for p, s in zip(values, reversed(values))
         for flag in (0, 1)]
good = len(cases)
for bad in (limit, 2*limit-1):
    for p, s in ((bad, 1), (1, bad), (bad, bad)):
        cases.extend((p, s, flag) for flag in (0, 1))
stdin = ''.join(f'{p} {s} {flag}\n' for p, s, flag in cases)
out = subprocess.run([sys.argv[1]], input=stdin, text=True,
                     capture_output=True, check=True).stdout
print('stdin stdout SHA256', *(hashlib.sha256(x.encode()).hexdigest() for x in (stdin, out)))
rows = out.splitlines()


def check(case, row):
    p, s, flag = case
    if max(p, s) >= limit:
        if not (row == 'overflow'):
            raise AssertionError()
        return
    expected = dict(a=7, b=True, p=texts[p], s=texts[s], r=False,
                    t={'limit': {'tif': 'Gtc'}})
    if flag:
        expected['c'] = '0x00112233445566778899aabbccddeeff'
    if not (row == json.dumps(expected, indent=2).replace('\n', '')):
        raise AssertionError((case, row))


for i, (case, row) in enumerate(zip(cases, rows, strict=True)):
    check(case, row)
    if i < 2 or case[0] in (1, 10**8, 2**32, limit-1) or i >= good:
        print(case, row)
for label, case, row in [('swap', cases[0], rows[good-2]),
                         ('omission', cases[1], rows[0]),
                         ('nibble', cases[1], rows[1].replace('0x00', '0x0')),
                         ('scale', cases[0], rows[0].replace('"0"', '"0.0"')),
                         ('sign', cases[good], rows[0])]:
    try:
        check(case, row)
    except AssertionError:
        print('rejected', label)
    else:
        raise ValueError(label)
print('distinct quantities', len(values), 'valid pairs with flags', good,
      'overflow cases', len(cases)-good)
