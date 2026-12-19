#!/usr/bin/env python3
"""Independent recovery vectors for the two #115 bridge signature handlers.

0x44d7210 (ValidatorSignWithdrawal, request tag 5) and 0x44d69f0
(SignValidatorSetUpdate, request tag 4) build the request, derive the Agent
payload through 0x4526e40, hash it with 0x46e1cb0 and recover the signer with
0x1536a90. This file re-derives every digest and every recovered address with
its own Keccak-256, ABI, EIP-712 and secp256k1 arithmetic. It holds no private
key and signs nothing: each (r, s, v) is a fixed public value, and the address
is whatever the public recovery equation yields for it.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent

# ---------------------------------------------------------------- Keccak-256
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
      0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
      0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
      0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
      0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
       [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
M = (1 << 64) - 1


def rol(x, n):
    return ((x << n) | (x >> (64 - n))) & M if n else x


def permute(a):
    for rc in RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)]
             for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak(data):
    data = bytearray(data) + b'\x01'
    data += bytes(-len(data) % 136)
    data[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for start in range(0, len(data), 136):
        for k in range(17):
            a[k % 5][k // 5] ^= int.from_bytes(data[start + 8 * k:start + 8 * k + 8], 'little')
        a = permute(a)
    return b''.join(a[k % 5][k // 5].to_bytes(8, 'little') for k in range(4))


# ---------------------------------------------------------------- secp256k1
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        lam = 3 * p[0] * p[0] * pow(2 * p[1], -1, P) % P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    return x, (lam * (p[0] - x) - p[1]) % P


def mul(k, p):
    out = None
    while k:
        if k & 1:
            out = add(out, p)
        p = add(p, p)
        k >>= 1
    return out


def recovery_id(v):
    """0x1536a90 RC2..RC5 (node115-nested-certificate-decision/src/recover.rs)."""
    if v in (0, 27):
        return 0
    if v in (1, 28):
        return 1
    if 2 <= v <= 26 or 29 <= v <= 34:
        return None
    return ~v & 1


def recover(r, s, v, digest):
    """Address, or the wrapper's error kind (6: v rejected, 3: curve failure).

    Public secp256k1 recovery rules: compact parsing rejects r or s >= n,
    recovery rejects a zero scalar, an x without a curve point and the point
    at infinity. High s is accepted.
    """
    rid = recovery_id(v)
    if rid is None:
        return 6
    if r >= N or s >= N or r == 0 or s == 0:
        return 3
    x = r + N if rid & 2 else r
    if x >= P:
        return 3
    y2 = (x ** 3 + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return 3
    if y & 1 != rid & 1:
        y = P - y
    z = int.from_bytes(digest, 'big') % N
    rinv = pow(r, -1, N)
    q = add(mul(s * rinv % N, (x, y)), mul((-z * rinv) % N, G))
    if q is None:
        return 3
    return keccak(q[0].to_bytes(32, 'big') + q[1].to_bytes(32, 'big'))[12:]


# ---------------------------------------------------------------- requests
def word(n):
    return n.to_bytes(32, 'big')


def abi(tokens):
    """Solidity ABI tuple encoding for the token kinds of BridgeRequest."""
    head, tail = [], b''
    size = 32 * len(tokens)
    for kind, value in tokens:
        if kind == 'u64':
            head.append(word(value))
        elif kind == 'address':
            head.append(bytes(12) + value)
        else:
            head.append(word(size + len(tail)))
            if kind == 'string':
                tail += word(len(value)) + value + bytes(-len(value) % 32)
            elif kind == 'address[]':
                tail += word(len(value)) + b''.join(bytes(12) + a for a in value)
            elif kind == 'u64[]':
                tail += word(len(value)) + b''.join(word(n) for n in value)
    return b''.join(head) + tail


CONTRACT = {2: bytes.fromhex('08cfc1B6b2dCF36A1480b99353A354AA8AC56f89'),
            3: bytes.fromhex('2Df1c51E09aECF9cacB7bc98cB1742757f163dF7')}
ARB = {2: 421614, 3: 42161}
USER = bytes(range(20))
DEST = bytes(range(20, 40))
USD, NONCE = 900, 7
# Validator-set rows (power, hot, cold); the request lists them in descending
# (power, hot, cold) order, as ValidatorSetUpdate::request does.
EPOCH = 64
MEMBERS = [(100, bytes([0xa1]) * 20, bytes([0xc1]) * 20),
           (200, bytes([0xa2]) * 20, bytes([0xc2]) * 20),
           (300, bytes([0xa3]) * 20, bytes([0xc3]) * 20)]


def request(kind):
    if kind == 'withdrawal':
        return abi([('string', b'requestWithdrawal'), ('address', USER),
                    ('address', DEST), ('u64', USD), ('u64', NONCE)])
    rows = sorted(MEMBERS, reverse=True)
    return abi([('string', b'updateValidatorSet'), ('u64', EPOCH),
                ('address[]', [m[1] for m in rows]), ('address[]', [m[2] for m in rows]),
                ('u64[]', [m[0] for m in rows])])


def domain(name, chain_id):
    t = keccak(b'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)')
    return keccak(t + keccak(name) + keccak(b'1') + word(chain_id) + bytes(32))


def digest(kind, chain, domain_kind):
    connection = keccak(bytes(12) + CONTRACT[chain] + keccak(request(kind)))
    agent = keccak(keccak(b'Agent(string source,bytes32 connectionId)') + keccak(b'a') + connection)
    sep = {'correct': domain(b'Exchange', ARB[chain]),
           'l1-1337': domain(b'Exchange', 1337),
           'other-arb': domain(b'Exchange', ARB[5 - chain]),
           'sign-transaction': domain(b'HyperliquidSignTransaction', ARB[chain])}[domain_kind]
    return keccak(b'\x19\x01' + sep + agent)


# (case, r, s, v) with r and s as integers.
SIGNATURES = [
    ('v27', 1, 1, 27), ('v28', 1, 1, 28), ('v0', 1, 1, 0), ('v1', 1, 1, 1),
    ('v35', 1, 1, 35), ('v36', 1, 1, 36), ('v255', 1, 1, 255),
    ('v2', 1, 1, 2), ('v26', 1, 1, 26), ('v29', 1, 1, 29), ('v34', 1, 1, 34),
    ('r0', 0, 1, 27), ('s0', 1, 0, 27), ('r_n', N, 1, 27), ('s_n', 1, N, 27),
    ('r_n+1', N + 1, 1, 27),
    ('high_s', 1, N - 1, 27), ('r2', 2, 1, 27), ('r3', 3, 1, 27), ('r4', 4, 1, 27),
    ('r5_no_point', 5, 1, 27), ('r_max', 2**256 - 1, 1, 27),
]


def vectors():
    if keccak(b'').hex() != 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470':
        raise ValueError('Keccak')
    lines = ['case\tkind\tchain\tdomain\tr\ts\tv\tdigest\tresult']
    for kind in ('withdrawal', 'valset'):
        for chain in (2, 3):
            for domain_kind in ('correct', 'l1-1337', 'other-arb', 'sign-transaction'):
                d = digest(kind, chain, domain_kind)
                for case, r, s, v in SIGNATURES:
                    if r >= 2**256 or s >= 2**256:
                        raise ValueError(case)
                    if domain_kind != 'correct' and case not in ('v27', 'v28', 'r2'):
                        continue
                    found = recover(r, s, v, d)
                    result = found.hex() if isinstance(found, bytes) else f'error{found}'
                    lines.append('\t'.join([case, kind, str(chain), domain_kind,
                                            f'{r:064x}', f'{s:064x}', str(v), d.hex(), result]))
    return '\n'.join(lines) + '\n'


if __name__ == '__main__':
    data = vectors()
    path = HERE / 'vectors.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(data)
    if path.read_text() != data:
        raise SystemExit('vectors.tsv differs from the re-derived vectors')
    rows = data.splitlines()[1:]
    print(f'{len(rows)} recovery vectors re-derived '
          f'({sum("error" not in r for r in rows)} addresses, {sum("error" in r for r in rows)} errors)')
