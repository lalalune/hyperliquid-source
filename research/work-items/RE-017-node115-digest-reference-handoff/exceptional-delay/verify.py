"""Compare insertion clocks with the exceptional microsecond branch."""
from pathlib import Path
import hashlib
import math
import runpy
import struct
import subprocess as sp
import tempfile

base = Path(__file__).resolve().parent.parent / 'insertion-thresholds'
normal = runpy.run_path(str(base / 'verify.py'))
calendar = normal['calendar']
bound = 'pc=00000000063efe40..00000000063efeb1'
assert bound in calendar['frames']
print(bound)
normal['bind'](0x15ed977, 0x64e1890, 0x63efe40)
normal['witness'](0x63efe40, 0x63efeb1, 'dd46dae4d1f2461cfc75bdecf58b1d395710f64ea9c824a6b8e77f98b72d565f')

def read(va, fmt, value):
    raw = normal['data'][va:va+8]
    print(hex(va), raw.hex(), value)
    assert struct.unpack('<'+fmt, raw) == (value,)
    return value

scale = read(0x4599a0, 'd', 1e6)
cap = read(0x459090, 'd', 2.**64)
read(0x459360, 'd', 2.**63)
last = read(0x458d58, 'd', math.nextafter(cap, 0.))
sign = read(0x4559c0, 'Q', 1<<63)
bias = read(0x450e60, 'Q', 0x3fdfffffffffffff)

def bits(x):
    return struct.unpack('<Q', struct.pack('<d', x))[0]

def number(b):
    return struct.unpack('<d', struct.pack('<Q', b))[0]

def converted(x, factor=scale, nonfinite=0):
    product = x * factor
    adj = product + number((bits(product) & sign) | bias)
    exponent = ((bits(adj) >> 52) & 2047) - 1023
    if exponent < 52:
        adj = math.trunc(adj)
    bounded = min(max(adj, 0), cap) if math.isfinite(adj) else nonfinite
    micros = int(bounded) if bounded <= last else 2**64-1
    seconds = (micros * 0x431bde82d7b634db) >> 82
    nanos = (micros - seconds * 1000000) * 1000
    assert 0 <= nanos < 10**9
    return seconds * 10**9 + nanos

edge = bits(number(0x7fefffffffffffff) / scale)
samples = set(range(edge-32, edge+33))
for exp in range(2048):
    for frac in (0, 1, 1<<51, (1<<52)-1):
        for high in (0, sign):
            samples.add(high | exp<<52 | frac)
inputs = []
expected = bytearray()
controls = {'scale': (1., 0), 'infinite cap': (scale, cap)}
for b in sorted(samples):
    x = number(b)
    if 0 <= x < cap:
        continue
    ns = converted(x)
    assert ns in (0, (2**64-1)*1000)
    for name, params in list(controls.items()):
        if converted(x, *params) != ns:
            print('distinguishing', name, hex(b))
            del controls[name]
    for y, n, sec, frac in [(0,366,86399,1999999999), (-1,365,59,1), (262142,365,86399,0)]:
        args = y,n,sec,frac
        # The normal oracle applies the caller cap to exact rational seconds.
        primary = normal['oracle'](*args, normal['Fraction'](ns, 10**9))
        secondary = normal['oracle'](*args, 60.)
        inputs.append(f"{calendar['packed'](y,n)&0xffffffff} {sec} {frac} {b}\n")
        expected.extend(struct.pack('<iIIiII', *primary, *secondary))
assert not controls
with tempfile.TemporaryDirectory() as tmp:
    lib, exe = Path(tmp)/'libhandoff.rlib', Path(tmp)/'compare'
    rust = ['rustc','--edition=2024','-O']
    sp.run([*rust,'--crate-type=rlib','--crate-name=handoff','src/node115-digest-reference-handoff/lib.rs','-o',lib],check=True)
    sp.run([*rust,base/'compare.rs','--extern','handoff='+str(lib),'-o',exe],check=True)
    actual = sp.check_output([exe],input=''.join(inputs).encode())
    assert actual == expected
    print(len(inputs), 'exceptional deadline pairs', hashlib.sha256(actual).hexdigest())
