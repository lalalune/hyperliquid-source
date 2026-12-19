"""Native qword width checks for pow10_divisibility_gate_da30_115.

Value/index/count/bound/elements are u64 and the class byte is one
byte, so wide spellings read modulo 2**64 (class byte modulo 256),
but non-exact ints and subclass containers must be refused: an int
subclass can lie through an overridden __and__ about the qword.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from pow10_divisibility_gate_da30_115 import (
    GateContext,
    divisor_for,
    pow10_divisibility_gate,
)

CHECKS = [0]


def check(cond, label):
    assert cond, label
    CHECKS[0] += 1


def raises(fn, label):
    try:
        fn()
    except (ValueError, TypeError):
        CHECKS[0] += 1
    else:
        raise AssertionError(label)


def ctx(class_byte=8):
    area = bytearray(0x158)
    area[0x48] = class_byte
    return GateContext(1, [0], 1, bytes(area))


def main():
    # In-width behaviour unchanged: T=8 -> divisor 1, 10 divisible.
    out = bytearray(16)
    r = pow10_divisibility_gate(out, 10, 0, ctx())
    check(r.tag == 0x1A2 and r.quotient == 10, "in-width divisible")
    check(divisor_for(0) == 10 ** 8, "class 0 divisor")
    check(divisor_for(9) is None, "class 9 no divisor")

    # Wide spellings read at native width.
    out = bytearray(16)
    r = pow10_divisibility_gate(out, (1 << 64) + 10, 1 << 64, ctx())
    check(r.tag == 0x1A2 and r.quotient == 10, "wide value/index wrap")
    check(divisor_for(0x108) == 1, "wide class byte reads as 8")
    check(divisor_for(0x109) is None, "wide class byte reads as 9")

    # Non-exact ints refused.
    class EvilInt(int):
        def __and__(self, other):
            return 10

    raises(lambda: pow10_divisibility_gate(bytearray(16), EvilInt(7), 0, ctx()),
           "int subclass value refused")
    raises(lambda: pow10_divisibility_gate(bytearray(16), 10, EvilInt(0), ctx()),
           "int subclass index refused")
    raises(lambda: divisor_for(EvilInt(8)), "int subclass class refused")
    raises(lambda: divisor_for(True), "bool class refused")
    raises(lambda: divisor_for(8.0), "float class refused")
    raises(lambda: GateContext(EvilInt(1), [0], 1, bytes(0x158)),
           "int subclass count refused")
    raises(lambda: GateContext(1, [EvilInt(0)], 1, bytes(0x158)),
           "int subclass element refused")

    # Subclass containers refused.
    class EvilList(list):
        pass

    class EvilBytes(bytes):
        pass

    class EvilBytearray(bytearray):
        pass

    class EvilContext(GateContext):
        pass

    raises(lambda: GateContext(1, EvilList([0]), 1, bytes(0x158)),
           "list subclass refused")
    raises(lambda: GateContext(1, [0], 1, EvilBytes(bytes(0x158))),
           "bytes subclass refused")
    raises(lambda: pow10_divisibility_gate(EvilBytearray(16), 10, 0, ctx()),
           "bytearray subclass out refused")
    evil_ctx = EvilContext(1, [0], 1, bytes(0x158))
    raises(lambda: pow10_divisibility_gate(bytearray(16), 10, 0, evil_ctx),
           "context subclass refused")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
