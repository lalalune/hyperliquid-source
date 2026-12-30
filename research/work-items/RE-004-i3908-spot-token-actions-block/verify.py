#!/usr/bin/env python3
"""Check the #115 instructions this packet names, and its manifest. Nothing is executed."""
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# .text: file offset = address - 0x1000
CODE = {
    0x2C550BE: ("4c8b6c0860", "mov r13, [rax + rcx + 0x60]: the number of listed pairs of the token row"),
    0x2C55182: ("ba01000000", "mov edx, 1: trigger orders of the user too"),
    0x2C5518D: ("41b910000000", "mov r9d, 0x10: the reason of the cancel"),
    0x2C551AB: ("ba01000000", "mov edx, 1: one spot book"),
    0x2BE2408: ("41b80f000000", "mov r8d, 0xf: the reason of a due scheduleCancel, for contrast"),
}
CALLS = {
    0x2C55193: (0x23E3680, "orders of one user in one spot book"),
    0x2C551C3: (0x2D34A60, "TWAPs of that user and book"),
    0x2C551E8: (0x241A3C0, "what the cancels report"),
}


def check(blob):
    at = lambda va, size: blob[va - 0x1000 : va - 0x1000 + size]
    bad = [hex(va) for va, (code, _) in CODE.items() if at(va, len(code) // 2).hex() != code]
    for va, (to, _) in CALLS.items():
        op, rel = struct.unpack("<Bi", at(va, 5))
        if op != 0xE8 or va + 5 + rel != to:
            bad.append(hex(va))
    return bad


def main():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA, "not node #115"
    bad = check(blob)
    # Control: each named instruction, with one byte changed, is noticed.
    for va in [*CODE, *CALLS]:
        copy = bytearray(blob[: va + 0x100])
        copy.extend(blob[va + 0x100 : 0x2D00000])
        copy[va - 0x1000 + 1] ^= 1
        if check(bytes(copy)) != [hex(va)]:
            bad.append("control " + hex(va))
    assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (HERE / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'mutations.sh', 'offline.log', 'verify.py']
    for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
        digest, rel = line.split(None, 1)
        if hashlib.sha256((HERE / rel).read_bytes()).hexdigest() != digest:
            bad.append(rel)
    print("verify:", "ok, %d instructions" % len([*CODE, *CALLS]) if not bad else bad)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
