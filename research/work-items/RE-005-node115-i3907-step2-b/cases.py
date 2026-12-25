"""Independent #115 x86 interpretation of prefix-preserving writes."""
import hashlib
import importlib.util
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
RIG = HERE.parent / 'RE-005-i3907-ordered-varint-emulation/verify.py'
assert hashlib.sha256(RIG.read_bytes()).hexdigest() == 'c9ec5ca58f291d3ee884f224ffdb416d1ed15b2dcc43b5d1a9ed7835840a84d5'
spec = importlib.util.spec_from_file_location('prior', RIG)
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)
X = prior.X
BASE, OUT, ENC, VALUE, BLOB, PARTS = (X.HEAP_BASE + i for i in (0x3000, 0x100, 0x200, 0x300, 0x500, 0x1000))
SCALAR, OUTER, FIXED, TAG = 0x2935e30, 0x2cd6de0, 0x2a01300, 0x2935c50
VALUES = (0, 250, 251, 43981, 65535, 65536, 4294967295, 4294967296,
          81985529216486895, 18446744073709551615)
PREFIX = bytes.fromhex('d3e517')
NICHE = 1 << 63


def samples():
    for n in VALUES:
        for big in range(2):
            for free in range(11):
                yield 'u64', (n, big), free
    for i, n in enumerate(VALUES):
        for free in range(29):
            yield 'pair', (n, VALUES[(i+1) % 10], VALUES[(i+3) % 10]), free
    for n in (250, 251):
        for free in (0, 1, 2, 3, 4, 251, 252, 254, 255, 256, 261, 264, 265, 266, 269,
                     2313, 2314, 2316, 2317, 2325, 4372, 4373, 4387, 6431, 6432, 6433, 6434, 6435, 6436):
            yield 'fixed', (n,), free


def interpret(rig, kind, values, free):
    rig.begin(None)
    mem = rig.memory
    cap = len(PREFIX) + free
    rig.arena = BASE + ((cap + 31) & ~15)
    rig.sizes[BASE] = cap
    mem.put_bytes(BASE, PREFIX)
    mem.put_bytes(ENC, struct.pack('<5Q', 0, 0, cap, BASE, len(PREFIX)))
    rig.seen.clear()
    if kind == 'u64':
        n, big = values
        rig.run(SCALAR, {X.RDI: OUT, X.RSI: ENC + 16, X.RDX: big, X.RCX: n})
    else:
        if kind == 'pair':
            a, b, c = values
            mem.put_bytes(VALUE, struct.pack('<4Q', NICHE, b, c, a))
        else:
            n, = values
            mem.put_bytes(VALUE, struct.pack('<5Q', n, BLOB, n, NICHE + 3, PARTS))
            mem.write(VALUE + 0x98, 8, 0x9876543210fedcba)
            mem.put_bytes(BLOB, bytes((9 + j*3) % 256 for j in range(n)))
            for i, fields in enumerate(((250, 251), (65535, 65536), (2**32-1, 2**32))):
                data = bytes((5 + 13*j + 37*i) % 256 for j in range(2048))
                mem.put_bytes(PARTS + i*0x810, data + struct.pack('<QQ', *fields))
        rig.run(OUTER, {X.RDI: OUT, X.RSI: VALUE, X.RDX: ENC})
    assert mem.read(OUT, 8) == 8
    capacity, ptr, size = struct.unpack('<3Q', mem.bytes_at(ENC + 16, 24))
    assert capacity >= size and rig.sizes[ptr] == capacity
    assert mem.bytes_at(ptr, len(PREFIX)) == PREFIX
    assert mem.bytes_at(ptr + size, capacity - size) == bytes([X.STACK_MARK]) * (capacity-size)
    return capacity, mem.bytes_at(ptr, size)


def observations(image, patches=None):
    rig = prior.Rig(image, patches)
    rig.real |= {OUTER, FIXED, TAG}
    rows = []
    seen = {k: set() for k in ('u64', 'pair', 'fixed')}
    for kind, values, free in samples():
        capacity, data = interpret(rig, kind, values, free)
        seen[kind].update(rig.seen)
        rows.append((capacity, data, rig.requests))
    return rows, seen


def parse(stream):
    i = 0
    for _ in samples():
        cap, length = struct.unpack_from('<QQ', stream, i)
        i += 16
        assert length <= cap and i+length <= len(stream)
        yield cap, stream[i:i+length]
        i += length
    assert i == len(stream)
