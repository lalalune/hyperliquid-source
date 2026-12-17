#!/usr/bin/env python3
"""Independent synthetic createVault MsgPack vectors, based on #115 0x46dba10."""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
source = HERE.parent / 'RE-010-node115-withdrawal-signatures/vectors.py'
spec = importlib.util.spec_from_file_location('abi', source)
abi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(abi)


def text(value):
    raw = value.encode()
    assert len(raw) <= 255
    if len(raw) < 32:
        return bytes([0xa0 + len(raw)]) + raw
    return bytes([0xd9, len(raw)]) + raw


def vector(name, description, initial):
    user = '0x' + '01' * 20
    payload = (b'\x92' + text(user) + b'\x84' + text('name') + text(name)
               + text('description') + text(description)
               + text('initialUsd') + b'\xce' + initial.to_bytes(4, 'big')
               + text('nonce') + b'\x07')
    return f'{payload.hex()} {abi.keccak(payload).hex()}\n'


if __name__ == '__main__':
    data = ''.join(vector(name, desc, initial) for name, desc, initial in [
        ('ABC', 'vault test', 200_000_000),
        ('ABC', 'vault test', 100_000_000),
        ('aBc', 'vault test', 200_000_000),
        ('a'*50, 'z'*250, 100_000_000),
        ('éé', 'z'*10, 100_000_000),
    ])
    path = HERE / 'addresses.txt'
    if sys.argv[1:] == ['--write']:
        path.write_text(data)
    if path.read_text() != data:
        raise SystemExit('vault fixture mismatch')
    print('5 synthetic MsgPack and Keccak-256 fixtures')
