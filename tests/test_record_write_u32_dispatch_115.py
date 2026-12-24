#!/usr/bin/env python3
"""32-bit register-width tests for dispatch code (%eax) and reported_len (-0x17c(%rbp)) in tools/record_write_115.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import record_write_115 as m

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError("check failed: %s" % label)


def make_found(payload=b"ab", value=b"xyz", tbyte=1):
    trailer = ((7 << 8) | tbyte).to_bytes(8, "little")
    return m.encode_varint32(len(payload) + 8) + payload + trailer + m.encode_varint32(len(value)) + value


def run_case(dispatch_code, reported_len=3, out_string=b""):
    bucket = {"rc": 0, "locked": False}
    out = bytearray(b"\xAA" * 16)
    virt = {
        "find_a50": lambda _b: make_found(),
        "check_a10": lambda _p, _s: True,
        "bucket_for": lambda _s: bucket,
        "dispatch": lambda _v, _rl, _o, _d: (dispatch_code, reported_len, out_string),
        "insert": lambda _a: bytes(16),
        "once": lambda: None,
        "release_a50": lambda: None,
    }
    return m.record_write(out, {"width": 8, "a10_capacity": 2}, b"ab", 5, b"opt", None, virt, hash64=lambda _d, _s: 0)


def main():
    # 0x5f0fc34..0x5f0fc44: cmp $1/%eax, cmp $2/%eax, test %eax,%eax
    st0, ev0 = run_case(1 << 32)
    check(st0 == "ok" and "dispatch:0" in ev0 and "once" in ev0, "code 2^32 masks to %eax == 0 -> arm 0 ok")

    st1, ev1 = run_case((1 << 32) | 1, reported_len=3)
    check(st1 == "ok" and "dispatch:1" in ev1 and "resolve:fold" in ev1, "code (2^32 | 1) masks to %eax == 1 -> arm 1")

    st2, ev2 = run_case((1 << 32) | 2, out_string=b"zz")
    check(st2 == "ok" and "dispatch:2" in ev2 and "insert" in ev2, "code (2^32 | 2) masks to %eax == 2 -> arm 2")

    st_neg, ev_neg = run_case(-1)
    check(st_neg == "not_found" and "dispatch:4294967295" in ev_neg, "code -1 masks to 0xffffffff -> not_found")

    # 0x5f0fcb0..0x5f0fcbe: mov -0x17c(%rbp), %esi; cmp %eax, %esi; jb 5f0ffc5
    st_rl, ev_rl = run_case(1, reported_len=(1 << 32) | 1)
    check(st_rl == "ok" and "grow" in ev_rl, "reported_len (2^32 | 1) masks to u32 1 < vlen 3 -> takes jb grow path")

    print("all %d u32 dispatch checks passed" % CHECKS)


if __name__ == "__main__":
    main()
