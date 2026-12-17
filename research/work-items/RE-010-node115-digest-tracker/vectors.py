#!/usr/bin/env python3
"""Two public recovery parities, competing candidates and pruning cutoffs."""
import hashlib
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
source = HERE.parent / 'RE-010-node115-withdrawal-signatures/vectors.py'
spec = importlib.util.spec_from_file_location('public_points', source)
points = importlib.util.module_from_spec(spec)
spec.loader.exec_module(points)


def generate():
    rows = ['height\tbyte\tmessage_hash\teven\todd']
    for height, byte in [(65535, 0), (65535, 1), (15534, 0), (15535, 0),
                         (0, 1), (49999, 0), (50000, 1), (50001, 1)]:
        msg = b'\x92' + points.curve.encode(height) + b'\xd9\x420x' + bytes([byte]*32).hex().encode()
        digest = hashlib.sha256(msg).digest()
        addrs = [points.public_signer(digest, p) for p in (0, 1)]
        rows.append(f'{height}\t{byte}\t' + '\t'.join(v.hex() for v in [digest, *addrs]))
    return '\n'.join(rows)+'\n'


if __name__ == '__main__':
    path = HERE / 'votes.tsv'
    data = generate()
    if sys.argv[1:] == ['--write']:
        path.write_text(data)
    if path.read_bytes() != data.encode():
        raise ValueError('vote vector drift')
    print('16 public recovery addresses for eight candidate/height combinations verified')
