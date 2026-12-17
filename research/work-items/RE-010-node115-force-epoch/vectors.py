#!/usr/bin/env python3
"""Arm 9. Independent public recovery vectors. No private material or signing."""
from functools import cache
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'public_curve', HERE.parent / 'RE-010-node115-withdrawal-signatures/vectors.py')
curve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(curve)
k, word = curve.keccak, curve.word


@cache
def fixture(mode, epoch, nonce):
    t = k(b'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')
    domain = k(t + k(b'Exchange') + k(b'1') + word(1337) + bytes(32))
    agent = k(b'Agent(string source,bytes32 connectionId)')
    source = b'a' if mode == 3 else b'b'
    abi = word(96) + word(epoch) + word(nonce) + word(18) + b'forceIncreaseEpoch' + bytes(14)
    inner = k(abi)
    message = k(b'\x19\x01' + domain + k(agent + k(source) + inner))
    even = curve.public_signer(message, 0)
    odd = curve.public_signer(message, 1)
    return inner, message, even, odd


def vectors():
    if k(b'').hex() != 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470':
        raise ValueError('Keccak')
    lines = ['mode\tepoch\tnonce\tconnection\tdigest\teven\todd']
    for mode in range(4):
        for epoch, nonce in ((0, 0), (9, 17), (0x0102030405060708, 0x1112131415161718),
                             (0x0ccccccccccccccb, 2**64-1)):
            parts = fixture(mode, epoch, nonce)
            lines.append('\t'.join([str(mode), str(epoch), str(nonce), *(x.hex() for x in parts)]))
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    data = vectors()
    path = HERE / 'vectors.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(data)
    if path.read_text() != data:
        raise ValueError('vectors')
    print('16 ABI and Agent digests, 32 recovered addresses')
