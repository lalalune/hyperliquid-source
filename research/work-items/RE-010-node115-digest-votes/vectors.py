#!/usr/bin/env python3
"""Public recovery fixtures for r = s = 1 and even y. No signing or node execution."""
import ctypes
import hashlib
from pathlib import Path
import struct
import sys

P = 2**256 - 2**32 - 977
G = (0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
     0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)
Y = pow(8, (P + 1) // 4, P)
R = (1, Y if Y % 2 == 0 else P - Y)
permute = ctypes.CDLL('libnettle.so').nettle_sha3_permute
permute.argtypes = [ctypes.POINTER(ctypes.c_uint64)]
permute.restype = None


def add(left, right):
    if left is None:
        return right
    if right is None:
        return left
    x, y = left
    u, v = right
    if x == u and (v + y) % P == 0:
        return None
    if left == right:
        m = 3 * x * x * pow(2 * y, -1, P)
    else:
        m = (v - y) * pow(u - x, -1, P)
    a = (m * m - x - u) % P
    return a, (m * (x - a) - y) % P


def recover(public_digest):
    # The public verification relation for this fixture is R = zG + Q.
    q = R
    neg = G[0], -G[1] % P
    for bit in reversed(f'{int.from_bytes(public_digest, "big"):0256b}'):
        if bit == '1':
            q = add(q, neg)
        neg = add(neg, neg)
    x, y = q
    if (y*y - x*x*x - 7) % P:
        raise ValueError('point')
    xy = x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
    state = (ctypes.c_uint64 * 25).from_buffer_copy(xy + b'\1' + bytes(70) + b'\x80' + bytes(64))
    permute(state)
    return bytes(state)[12:32]


def encode(n):
    if n < 128:
        return bytes([n])
    size = next(i for i in range(4) if n.bit_length() <= (8 << i))
    return bytes([0xcc + size]) + n.to_bytes(1 << size, 'big')


def vectors():
    lines = ['height\tdigest\tpreimage\tsha256\taddress']
    limit = 0x0ccccccccccccccc
    for height in (0, 1, 127, 128, 255, 256, 65535, 65536, 2**32-1, 2**32,
                   limit-1, limit, 2**64-1):
        digest = bytes(range(32))
        title = b'0x' + digest.hex().encode('ascii')
        raw = b'\x92' + encode(height) + struct.pack('>BB', 0xd9, len(title)) + title
        hashed = hashlib.sha256(raw).digest()
        lines.append(str(height) + '\t' + '\t'.join(v.hex() for v in
                     (digest, raw, hashed, recover(hashed))))
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    target = Path(__file__).with_name('vectors.tsv')
    data = vectors()
    if sys.argv[1:] == ['--write']:
        target.write_text(data)
    if data.encode() != target.read_bytes():
        raise ValueError('fixture drift')
    print('13 independently computed public recovery vectors')
