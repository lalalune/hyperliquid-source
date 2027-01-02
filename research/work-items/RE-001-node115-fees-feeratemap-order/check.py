"""RE-001 #3913. Run from repository root after make fde-index."""
from collections import defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions required")

T = (0x2772fb0, 0x36cd3f0, 0x5616890)
msg = b'tuple struct FeeRateMapSerde'
image = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(image).hexdigest()
if not (digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
print('RE-001 #3913 node115', digest, 'Python', sys.version.split()[0])
index = Path('work/index/node-115-fde.tsv').read_bytes()
if not (sha256(index).hexdigest() == 'bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447'):
    raise AssertionError()
lo, hi = 0x430400, 0xb9ea40  # .rodata VA == file offset
delta = 0x1000  # .text VA minus file offset
blind = bytearray(image)
for a in T:
    blind[a-delta:a-delta+25] = bytes(25)


def copies(s):
    return tuple(m.start() for m in re.compile(re.escape(s)).finditer(blind, lo, hi))


groups = defaultdict(list)
held = []
for row in index.splitlines()[1:]:
    start, end, size, section, *_ = row.split()
    if section != b'.text' or size != b'25':
        continue
    a = int(start, 16)
    if not (int(end, 16) == a + 25):
        raise AssertionError()
    if a in T:
        held.append(a)
        continue
    body = blind[a-delta:a-delta+25]
    if body[:14].hex() != '488b3e488b4608488b4018488d35' or body[18] != 186 or body[23:] != b'\xff\xe0':
        continue
    p = a + 18 + unpack_from('<i', body, 14)[0]
    n = unpack_from('<I', body, 19)[0]
    if lo <= p < p+n <= hi:
        groups[bytes(blind[p:p+n])].append((a, p))
if not (tuple(held) == T and msg not in groups):
    raise AssertionError()

# Select by name, count and literal inventory BEFORE testing target order.
controls = []
passed = failed = 0
for s, rows in groups.items():
    if len(rows) != 3 or not s.startswith((b'struct ', b'tuple struct ', b'enum ', b'tuple variant ')):
        continue
    pool = copies(s)
    if len(pool) != 3:
        continue
    controls.extend(rows)
    ok = pool == tuple(p for a, p in rows)
    passed += ok
    failed += not ok
    print('pass' if ok else 'FAIL', s.decode(), *(f'{a:x}->{p:x}' for a, p in rows))
    if not ok:
        print('prefixes', *(f'{p:x}={bytes(blind[p:p+len(s)+8])!r}' for p in pool))
print('controls', passed, 'pass', failed, 'fail')
if not ((passed, failed) == (17, 1)):
    raise AssertionError()
# Split each axis independently, including the failed control. Use gaps
# between observed addresses, with no target-dependent distance threshold.
def bands(values):
    values = sorted(set(values))
    gaps = sorted(((y-x, x, y) for x, y in zip(values, values[1:])), reverse=True)
    if not (gaps[1][0] > gaps[2][0]):
        raise AssertionError()
    bounds = sorted((x+y)//2 for _, x, y in gaps[:2])
    if len(values) in (54, 52):
        print("split", *map(hex, bounds))
    return lambda v: sum(v > bound for bound in bounds)


code = bands(a for a, p in controls)
data = bands(p for a, p in controls)
print('band agreement', sum(code(a) == data(p) for a, p in controls), '/', len(controls))
if not (sum(code(a) == data(p) for a, p in controls) == 52):
    raise AssertionError()
for i in range(0, len(controls), 3):
    rest = controls[:i] + controls[i+3:]
    left = bands(a for a, p in rest)
    right = bands(p for a, p in rest)
    if not (all(left(a) == code(a) and right(p) == data(p) for a, p in controls[i:i+3])):
        raise AssertionError()
print("leave-one-group-out assignments stable 54/54")
pool = copies(msg)
for a in T:
    matches = [p for p in pool if data(p) == code(a)]
    print('band', code(a), hex(a), *map(hex, matches))
    if not (len(matches) == 1):
        raise AssertionError()

choices = [v for v in product(pool, repeat=3) if v[0] < v[1] < v[2]]
if not (len(pool) == 3 and len(choices) == 1):
    raise AssertionError()
prediction, = choices
if not (all(code(a) == data(p) for a, p in zip(T, prediction))):
    raise AssertionError()
print('ordered prediction', *map(hex, prediction))

base = Path(__file__).parent.parent / 'RE-001-node115-first-party-byte-census'
records = json.loads((base / 'census.json').read_bytes())['records']
source = (base / 'bodies.bin').read_bytes()
staged = []
for a, p in zip(T, prediction):
    r, = [x for x in records if x['start'] == a]
    if not (r['end'] == a+25 and r['expecting_string'].encode() == msg):
        raise AssertionError()
    if not (r['relocations'] == [dict(offset=14, kind=2, width=4, addend=-4)]):
        raise AssertionError()
    i = r['source_offset']
    raw = source[i:i+25]
    if not (sha256(raw).hexdigest() == r['source_body_sha256']):
        raise AssertionError()
    if not (raw[14:23] == bytes(4) + b'\xba' + pack('<I', len(msg))):
        raise AssertionError()
    candidates = {q: raw[:14] + pack('<i', q-a-18) + raw[18:] for q in pool}
    staged.append((a, p, r, raw, candidates))

for a, p, r, raw, candidates in staged:
    actual = image[a-delta:a-delta+25]
    placed = candidates[p]
    if not (sha256(actual).hexdigest() == r['target_body_sha256']):
        raise AssertionError()
    if not (placed == actual and placed[:14] + bytes(4) + placed[18:] == raw):
        raise AssertionError()
    if not (sum(x == y for x, y in zip(raw, actual)) == 21):
        raise AssertionError()
    if not ([q for q in pool if candidates[q] == actual] == [p]):
        raise AssertionError()
    for pos in (0, 14, 19, 24):
        bad = bytearray(placed)
        bad[pos] ^= 1
        if not (bad != actual):
            raise AssertionError()
    print(hex(a), 'before', raw.hex(), 'after=original', actual.hex(), sha256(actual).hexdigest())
    print('rejected', *(f'{q:x}:{candidates[q][14:18].hex()}' for q in pool if q != p))
print('raw windows 0->3/3 bytes 63->75/75 wrong copies rejected 6/6 bit flips rejected 12/12')
