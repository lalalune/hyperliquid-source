#!/usr/bin/env python3
"""#115 arm 41. Independent ABI, EIP-712 and public signature recovery vectors."""
import ctypes
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
source = HERE.parent / 'RE-010-node115-digest-votes/vectors.py'
spec = importlib.util.spec_from_file_location('curve', source)
curve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(curve)


def keccak(data):
    pad = 136 - len(data) % 136
    data += b'\x81' if pad == 1 else b'\x01' + bytes(pad-2) + b'\x80'
    state = (ctypes.c_uint64 * 25)()
    for start in range(0, len(data), 136):
        for k in range(17):
            p = start + 8*k
            state[k] ^= int.from_bytes(data[p:p+8], 'little')
        curve.permute(state)
    return bytes(state)[:32]


def public_signer(digest, parity):
    # Q = R - zG for scalar pair (1, 1), with either y parity at x=1.
    x, y = curve.R
    q = (x, (-y % curve.P) if parity else y)
    point = curve.G[0], -curve.G[1] % curve.P
    bits = int.from_bytes(digest, 'big')
    while bits:
        if bits & 1:
            q = curve.add(q, point)
        bits >>= 1
        point = curve.add(point, point)
    result = keccak(word(q[0]) + word(q[1]))[-20:]
    if not parity and curve.recover(digest) != result:
        raise ValueError('inconsistent public address')
    return result


def word(n):
    return n.to_bytes(32, 'big')


def vectors():
    if keccak(b'').hex() != 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470':
        raise ValueError('Keccak')
    user = bytes(range(20))
    recipient = bytes(range(20, 40))
    t = keccak(b'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')
    agent = keccak(b'Agent(string source,bytes32 connectionId)')
    contracts = [bytes([0x44])*20, bytes([0x55])*20,
                 bytes.fromhex('08cfc1B6b2dCF36A1480b99353A354AA8AC56f89'),
                 bytes.fromhex('2Df1c51E09aECF9cacB7bc98cB1742757f163dF7')]
    result = ['mode\tamount\tnonce\tcontract\tabi_hash\tconnection_id\tdomain\tdigest\teven\todd']
    for mode, contract in enumerate(contracts):
        chain_id = 42161 if mode == 3 else 421614
        domain = keccak(t + keccak(b'Exchange') + keccak(b'1') + word(chain_id) + bytes(32))
        for amount, nonce in [(0, 0), (0x0102030405060708, 0x1112131415161718),
                               (0x0ccccccccccccccc - 1, 2**64-1)]:
            abi = (word(160) + bytes(12) + user + bytes(12) + recipient +
                   word(amount) + word(nonce) + word(17) + b'requestWithdrawal' + bytes(15))
            inner = keccak(abi)
            connection = keccak(bytes(12) + contract + inner)
            digest = keccak(b'\x19\x01' + domain + keccak(agent + keccak(b'a') + connection))
            parts = [contract, inner, connection, domain, digest, public_signer(digest, 0),
                     public_signer(digest, 1)]
            result.append('\t'.join([str(mode), str(amount), str(nonce)] + [p.hex() for p in parts]))
    return '\n'.join(result) + '\n'


if __name__ == '__main__':
    data = vectors()
    path = HERE / 'vectors.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(data)
    if path.read_bytes() != data.encode():
        raise ValueError('vectors differ')
    print('12 bridge digests and 24 public recovery addresses verified')
