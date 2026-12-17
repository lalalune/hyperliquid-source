"""Independent logical examples from #115 field loads. No keys or signing."""
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
oracle = runpy.run_path(str(HERE.parent / "RE-005-node115-vault-address-derivation/gen_oracle.py"))

keccak = oracle["keccak256"]


def varint(n):
    if n < 251:
        return bytes([n])
    width = 2 if n < 2**16 else 4 if n < 2**32 else 8
    return bytes([{2: 251, 4: 252, 8: 253}[width]]) + n.to_bytes(width, 'little')


def fixtures():
    a = b"\x11" * 20
    b = b"\x22" * 20
    top = (1 << 64) - 1
    v = lambda *values: b"".join(map(varint, values))
    qc = v(7, 250, 250, 250, 250) + bytes(32) + b"\0"
    yield "block", b"\0" + a + v(1) + b"\xab" * 32 + v(3, 251, 0) + qc
    yield "vote", b"\1" + a + v(7, 250, 65536, 251, 250) + b"\xab" * 32
    yield "timeout", b"\2" + a + v(7, 250, 65536, 250)
    yield "timeout_b", b"\2" + b + v(7, 250, 65536, 249)
    prefix = b"\3" + a + v(251, 2**32 - 1, top, 2**32)
    yield "absent", prefix + b"\0"
    yield "empty", prefix + b"\1\0\0\0"
    for pair in (0, 1):
        for addrs in (0, 1):
            first = v(1, 2) + a + v(250) + b + v(65536, 2) + a + b if pair else v(0)
            second = v(1, 1) + b if addrs else v(0)
            yield f"status{pair}{addrs}", prefix + v(1) + first + second + v(2) + a + v(251) + b + v(top)
    yield "peer", b"\4" + a + b + v(65536, top)


def transcript():
    lines = ["case\twire_hex\tkeccak256"]
    for name, encoded in fixtures():
        digest = keccak(b"Hyperliquid Consensus Payload" + encoded)
        lines.append(f"{name}\t{encoded.hex()}\t{digest.hex()}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(transcript(), end="")
