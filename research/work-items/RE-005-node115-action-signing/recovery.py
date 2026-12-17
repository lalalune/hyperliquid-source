"""Independent affine public-key recovery control for the three synthetic digests.

The two compact scalars are from secp256k1 0.29.0 src/ecdsa/recovery.rs.
Reuse the public pair with different messages. No key material or signing.
"""
import csv
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from action_wire_signing_digest_115 import keccak256

P = 2**256 - 2**32 - 977
N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
G = (0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
     0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)
R = 0x6673ffad2147741f04772b6f921f0ba6af0c1e77fc439e65c36dedf4092e8898
S = 0x4c1a971652e0ada880120ef8025e709fff2080c4a39aae068d12eed009b68c89


def add(a, b):
    if a is None or b is None:
        return a or b
    x, y = a
    u, v = b
    if x == u and (v + y) % P == 0:
        return None
    numerator, denominator = (3*x*x, 2*y) if a == b else (v-y, u-x)
    slope = numerator * pow(denominator, -1, P) % P
    z = (slope*slope - x - u) % P
    return z, (slope*(x-z) - y) % P


def multiply(k, point):
    result = None
    while k:
        if k & 1:
            result = add(result, point)
        k >>= 1
        point = add(point, point)
    return result


def address(digest):
    y = pow((R**3 + 7) % P, (P+1)//4, P)
    assert (y*y - R**3 - 7) % P == 0
    point = R, y if y & 1 else P-y  # v = 28
    inv = pow(R, -1, N)
    key = add(multiply(S*inv % N, point), multiply(-int(digest, 16)*inv % N, G))
    return keccak256(b"".join(axis.to_bytes(32, "big") for axis in key))[12:].hex()


def row(file, **columns):
    with (HERE / file).open() as f:
        selected, = [r for r in csv.DictReader(f, delimiter="\t")
                     if all(r[k] == v for k, v in columns.items())]
        return selected


if __name__ == "__main__":
    print("RE-005-node115-action-signing", "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert address("1") == "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
    print("native signature", (R.to_bytes(32, "little") + S.to_bytes(32, "little") + bytes([28])).hex())
    typed = row("actions.tsv", index="62", case="3")
    noop = row("noop.tsv", chain="3", vault="1", expiry="1")
    for digest in [typed["standalone"], typed["payload"], noop["digest"]]:
        print(digest, address(digest))
