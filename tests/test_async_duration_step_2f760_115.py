"""Tests for tools/async_duration_step_2f760_115.py, the model of
node #115 routine 0x5a2f760.

The conversion oracle is exact rational arithmetic: for a
non-negative finite f64 the result is the split of
round-to-nearest-even(value * 1e9) into (secs, nanos); the panic
arms are checked against their error kinds and message strings.
The step tests pin the tag transitions and the ordered callee
effects for every arm of the routine.
"""

import math
import random
import struct
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from async_duration_step_2f760_115 import (
    CONVERSION_MESSAGES,
    GUARD_MESSAGES,
    ConversionPanic,
    CleanupPanic,
    GuardPanic,
    StepObject,
    convert_f64_seconds,
    step,
    unwind_poisons_tag,
)

CHECKS = [0]
NANOS = 1_000_000_000


def check(condition, label):
    CHECKS[0] += 1
    if not condition:
        raise AssertionError(label)


def expect_raises(kind, fn, label):
    CHECKS[0] += 1
    try:
        fn()
    except kind as exc:
        return exc
    except Exception as exc:  # noqa: BLE001 - any other error is a failure
        raise AssertionError("%s: wrong exception %r" % (label, exc))
    raise AssertionError("%s: no exception" % label)


def bits_of(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def oracle(bits):
    """Exact spec: ("ok", (secs, nanos)) or ("panic", kind)."""
    value = struct.unpack("<d", struct.pack("<Q", bits))[0]
    if value < 0:
        return ("panic", 0)
    if not math.isfinite(value):
        return ("panic", 1)
    total = Fraction(value) * NANOS
    whole = total.numerator // total.denominator
    rem = total - whole
    if rem > Fraction(1, 2) or (rem == Fraction(1, 2) and whole % 2 == 1):
        whole += 1
    if whole >= (1 << 64) * NANOS:
        return ("panic", 1)
    return ("ok", divmod(whole, NANOS))


def model_outcome(bits):
    try:
        return ("ok", convert_f64_seconds(bits))
    except ConversionPanic as panic:
        return ("panic", panic.kind)


def test_conversion_against_oracle():
    cases = []
    # Every band boundary with a spread of mantissas.
    for exponent in range(0x3D0, 0x450):
        for frac in (0, 1, 2, 3, 0x8000000000000, 0xFFFFFFFFFFFFF,
                     0xFFFFFFFFFFFFE, 0x5555555555555, 0xAAAAAAAAAAAAA,
                     0x123456789ABCD, 0x0000000000001):
            cases.append((exponent << 52) | frac)
    # Directed exact ties in the 1 <= x < 2**52 band: odd mantissa
    # with exponent 1065 makes value * 1e9 an exact half integer.
    for extra in (0, 2, 4, 6, 100, 2 ** 20, 2 ** 40):
        cases.append((1065 << 52) | (1 + extra))
        cases.append((1065 << 52) | (3 + extra))
    # Random patterns per band and overall.
    rng = random.Random(0x2F760)
    for lo, hi in ((0, 0x3E0), (0x3E0, 0x3FF), (0x3FF, 0x433),
                   (0x433, 0x43F)):
        for _ in range(4000):
            cases.append((rng.randrange(lo, hi) << 52)
                         | rng.getrandbits(52))
    for _ in range(8000):
        bits = rng.getrandbits(64)
        value = struct.unpack("<d", struct.pack("<Q", bits))[0]
        if math.isnan(value) or math.isinf(value) or value < 0:
            continue
        cases.append(bits)
    # Named scalars.
    for value in (0.0, -0.0, 5e-324, 2 ** -31, 0.1, 0.3, 0.5, 1.5,
                  2.5, 5.0, 123456789.25, 2.0 ** 52, 2.0 ** 60,
                  2.0 ** 63, 18446744073709549568.0):
        cases.append(bits_of(value))
    for bits in cases:
        check(model_outcome(bits) == oracle(bits),
              "conversion mismatch for bits %#x" % bits)


def test_conversion_panics():
    for value in (-1.0, -0.5, -5e-324, float("-inf")):
        panic = expect_raises(
            ConversionPanic,
            lambda v=value: convert_f64_seconds(bits_of(v)),
            "negative %r must panic" % value)
        check(panic.kind == 0, "negative kind for %r" % value)
        check(panic.message
              == "cannot convert float seconds to Duration: "
                 "value is negative",
              "negative message")
    for bits in (0x7FF8000000000000, 0x7FF0000000000001,
                 0xFFF8000000000000):
        panic = expect_raises(
            ConversionPanic, lambda b=bits: convert_f64_seconds(b),
            "NaN %#x must panic" % bits)
        check(panic.kind == 1, "NaN reaches the exponent overflow arm")
    for value in (float("inf"), 2.0 ** 64, 1e300):
        panic = expect_raises(
            ConversionPanic,
            lambda v=value: convert_f64_seconds(bits_of(v)),
            "too-big %r must panic" % value)
        check(panic.kind == 1, "too-big kind for %r" % value)
        check(panic.message
              == "cannot convert float seconds to Duration: "
                 "value is either too big or NaN",
              "too-big message")
    check(convert_f64_seconds(0x8000000000000000) == (0, 0),
          "-0.0 converts to (0, 0)")
    check(CONVERSION_MESSAGES[0].endswith("value is negative"),
          "kind 0 message recorded")
    check(CONVERSION_MESSAGES[1].endswith("or NaN"),
          "kind 1 message recorded")


def test_conversion_rejects_non_bits():
    expect_raises(TypeError, lambda: convert_f64_seconds(1.5),
                  "float input rejected")
    expect_raises(TypeError, lambda: convert_f64_seconds(True),
                  "bool input rejected")
    # Bits are the f64 qword at +0x00: read at native width, so
    # 2**64+bits(1.5) converts as 1.5 and -1 is the all-ones
    # (NaN) pattern taking the overflow/NaN panic arm.
    check(convert_f64_seconds(bits_of(1.5) + (1 << 64)) == (1, 500000000),
          "wide bits read at qword width")
    panic = expect_raises(ConversionPanic,
                          lambda: convert_f64_seconds(-1),
                          "all-ones bits are NaN pattern")
    check(panic.kind == 1, "all-ones bits panic kind 1")


def test_step_tag0_true():
    obj = StepObject(0, f64_bits=bits_of(2.5))
    returned, effects = step(obj, predicate_result=True)
    check(returned is True, "tag0 true returns True")
    check(obj.tag == 3, "tag0 true stores tag 3")
    check(effects == [("construct", 0x5CF2150, 2, 500000000),
                      ("predicate", 0x5CF2D30)],
          "tag0 true effects: %r" % (effects,))


def test_step_tag0_false_paths():
    # flag 0 + counter reaches zero -> destructor 0x5ce86d0
    obj = StepObject(0, f64_bits=bits_of(0.25))
    returned, effects = step(obj, predicate_result=False,
                             counter_reaches_zero=True,
                             constructed_flag=0)
    check(returned is False and obj.tag == 1, "tag0 false -> tag 1")
    check(effects == [("construct", 0x5CF2150, 0, 250000000),
                      ("predicate", 0x5CF2D30),
                      ("decq",),
                      ("destroy", 0x5CE86D0),
                      ("release", 0x5A52490)],
          "tag0 false flag0 effects: %r" % (effects,))
    # flag 1 -> destructor 0x5ce8da0
    obj = StepObject(0, f64_bits=bits_of(0.25))
    _, effects = step(obj, predicate_result=False,
                      counter_reaches_zero=True, constructed_flag=1)
    check(("destroy", 0x5CE8DA0) in effects,
          "flag 1 selects destructor 0x5ce8da0")
    # counter does not reach zero -> no destructor call, release
    # still runs, tag still becomes 1
    obj = StepObject(0, f64_bits=bits_of(0.25))
    returned, effects = step(obj, predicate_result=False,
                             counter_reaches_zero=False,
                             constructed_flag=0)
    check(returned is False and obj.tag == 1, "no-zero -> tag 1")
    check(all(effect[0] != "destroy" for effect in effects),
          "no destructor when the counter survives")
    check(effects[-1] == ("release", 0x5A52490),
          "release still runs")


def test_step_tag0_conversion_panic_precedes_effects():
    obj = StepObject(0, f64_bits=bits_of(-1.0))
    panic = expect_raises(ConversionPanic,
                          lambda: step(obj, predicate_result=True),
                          "negative input panics inside step")
    check(panic.kind == 0 and obj.tag == 2,
          "conversion panic enters the poison pad")


def test_step_tag3():
    obj = StepObject(3, value_flag=1)
    returned, effects = step(obj, predicate_result=True)
    check(returned is True and obj.tag == 3, "tag3 true keeps tag 3")
    check(effects == [("predicate", 0x5CF2D30)],
          "tag3 performs no construction")
    obj = StepObject(3, value_flag=1)
    returned, effects = step(obj, predicate_result=False,
                             counter_reaches_zero=True)
    check(returned is False and obj.tag == 1, "tag3 false -> tag 1")
    check(effects == [("predicate", 0x5CF2D30), ("decq",),
                      ("destroy", 0x5CE8DA0), ("release", 0x5A52490)],
          "tag3 false effects use the stored flag: %r" % (effects,))


def test_step_guards():
    panic = expect_raises(GuardPanic,
                          lambda: step(StepObject(1), True),
                          "tag 1 guard panics")
    check(panic.message == "`async fn` resumed after completion",
          "tag 1 guard message")
    panic = expect_raises(GuardPanic,
                          lambda: step(StepObject(2), True),
                          "tag 2 guard panics")
    check(panic.message == "`async fn` resumed after panicking",
          "tag 2 guard message")
    check(GUARD_MESSAGES[1].endswith("completion"), "guard 1 text")
    check(GUARD_MESSAGES[2].endswith("panicking"), "guard 2 text")


def test_step_value_flag_any_nonzero_byte():
    # The destructor selector is the value's first byte: byte 0
    # selects 0x5ce86d0, any nonzero byte selects 0x5ce8da0. A
    # stored flag of 0x80 is a byte the binary can hold, so the
    # model must accept it and take the nonzero arm.
    obj = StepObject(3, value_flag=0x80)
    returned, effects = step(obj, predicate_result=False,
                             counter_reaches_zero=True)
    check(returned is False and obj.tag == 1,
          "tag3 flag 0x80 false -> tag 1")
    check(effects == [("predicate", 0x5CF2D30), ("decq",),
                      ("destroy", 0x5CE8DA0), ("release", 0x5A52490)],
          "tag3 flag 0x80 selects the nonzero destructor: %r"
          % (effects,))
    obj = StepObject(0, f64_bits=bits_of(1.5))
    returned, effects = step(obj, predicate_result=False,
                             counter_reaches_zero=True,
                             constructed_flag=0xFF)
    check(("destroy", 0x5CE8DA0) in effects,
          "constructed flag 0xff selects the nonzero destructor: %r"
          % (effects,))
    # Tag/value/constructed flags are single bytes: read at
    # native byte width (256 -> 0, -1 -> 0xff nonzero arm).
    check(StepObject(256).tag == 0, "tag 256 reads as byte 0")
    check(StepObject(3, value_flag=256).value_flag == 0,
          "value_flag 256 reads as byte 0")
    obj = StepObject(0, f64_bits=bits_of(1.5))
    _, effects = step(obj, predicate_result=False,
                      counter_reaches_zero=True, constructed_flag=-1)
    check(("destroy", 0x5CE8DA0) in effects,
          "constructed_flag -1 reads as byte 0xff nonzero arm")
    expect_raises(ValueError, lambda: StepObject(4),
                  "tag byte 4 outside modelled range")


def test_unwind_poisons_tag():
    obj = StepObject(3)
    check(unwind_poisons_tag(obj) == 2 and obj.tag == 2,
          "unwind writes tag 2")


def test_live_bytes_and_landing_pads():
    # Read the tag anew. Neither guard validates the unused constructor result.
    for tag in (1, 2):
        obj = StepObject(0)
        obj.tag = tag + 256
        panic = expect_raises(GuardPanic, lambda: step(obj, False, constructed_flag=None),
                              "guard precedes construction")
        check(panic.tag == tag and obj.tag == tag + 256, "unprotected guard")
    obj = StepObject(3)
    obj.value_flag = 256
    returned, events = step(obj, False, constructed_flag=None)
    check(not returned and ("destroy", 0x5CE86D0) in events, "current selector byte")
    obj = StepObject(0, 0xFFF0000000000001)
    panic = expect_raises(ConversionPanic, lambda: step(obj, False, constructed_flag=None),
                          "NaN does not reach the constructor")
    check(panic.kind == 1 and obj.tag == 2, "unordered conversion poisons the tag")
    expect_raises(GuardPanic, lambda: step(obj, True), "resume after conversion panic")

    for tag in (0, 3):
        for flag in (0, 1):
            destroy = 0x5CE8DA0 if flag else 0x5CE86D0
            stages = [] if tag else [("construct", 0x5CF2150, 0, 0)]
            stages.extend([("predicate", 0x5CF2D30), ("destroy", destroy), ("release", 0x5A52490)])
            for index, failing in enumerate(stages):
                obj = StepObject(tag, value_flag=flag)
                seen = []

                def fail(event):
                    seen.append(event)
                    if event == failing:
                        raise RuntimeError("first")

                expect_raises(RuntimeError, lambda: step(obj, False, constructed_flag=flag,
                                                         on_call=fail), "protected call")
                cleanup = {"predicate": [("drop", 0x5A423A0)],
                           "destroy": [("release", 0x5A52490)]}.get(failing[0], [])
                check(seen == stages[:index+1] + cleanup, "call-site-specific cleanup")
                check(obj.tag == 2, "unwind poison store")
                if cleanup:
                    obj = StepObject(tag, value_flag=flag)

                    def twice(event):
                        if event == failing or event in cleanup:
                            raise RuntimeError(event[0])

                    panic = expect_raises(CleanupPanic,
                                          lambda: step(obj, False, constructed_flag=flag,
                                                       on_call=twice), "second cleanup failure")
                    check(panic.args == (0x1680CAB,) and obj.tag == tag,
                          "double panic before poison store")


def test_int_fields_use_base_integer_values():
    # An int subclass __and__ must not invent the f64 bit pattern or
    # tag/flag byte, but transparent subclasses remain valid spellings.
    class _Bits(int):
        def __and__(self, other):
            return 0x3FF0000000000000
    check(convert_f64_seconds(_Bits(0)) == (0, 0),
          "f64 bits use the subclass's stored integer value")
    class _Transparent(int):
        pass
    check(convert_f64_seconds(_Transparent(bits_of(1.5) + (1 << 64)))
          == (1, 500000000), "transparent wide f64 bits read as a qword")
    class _Byte(int):
        def __and__(self, other):
            return 3
    obj = StepObject(_Byte(0), f64_bits=_Bits(bits_of(1.5)),
                     value_flag=_Byte(0))
    check((obj.tag, obj.f64_bits, obj.value_flag)
          == (0, bits_of(1.5), 0), "object fields use base integer values")
    check(all(type(value) is int
              for value in (obj.tag, obj.f64_bits, obj.value_flag)),
          "native fields normalize to exact integers")
    obj = StepObject(_Transparent(3), value_flag=_Transparent(256))
    check((obj.tag, obj.value_flag) == (3, 0),
          "transparent tag and flag subclasses accepted")
    _, effects = step(StepObject(0), False, counter_reaches_zero=True,
                      constructed_flag=_Byte(0))
    check(("destroy", 0x5CE86D0) in effects,
          "constructed flag bypasses subclass __and__")
    expect_raises(ValueError, lambda: StepObject(True),
                  "bool tag remains rejected")
    expect_raises(ValueError, lambda: StepObject(3, value_flag=True),
                  "bool value flag remains rejected")


def main():
    test_conversion_against_oracle()
    test_conversion_panics()
    test_conversion_rejects_non_bits()
    test_step_tag0_true()
    test_step_tag0_false_paths()
    test_step_tag0_conversion_panic_precedes_effects()
    test_step_tag3()
    test_step_guards()
    test_step_value_flag_any_nonzero_byte()
    test_unwind_poisons_tag()
    test_live_bytes_and_landing_pads()
    test_int_fields_use_base_integer_values()
    # A non-callable on_call refuses before any effect and
    # leaves the tag alone, instead of masquerading as a
    # callee failure that runs cleanup and poisons the tag.
    obj = StepObject(3)
    expect_raises(ValueError,
                  lambda: step(obj, True, on_call=123),
                  "non-callable on_call refused")
    check(obj.tag == 3, "non-callable on_call leaves tag ready")
    seen = []
    _, effects = step(StepObject(3), True,
                      on_call=lambda event: seen.append(event))
    check(seen == effects and len(seen) == 1,
          "callable on_call still observes effects")
    print("%d checks pass" % CHECKS[0])


def compare_reference():
    seen = set()
    mismatches = 0
    for line in sys.stdin:
        pattern, expected = line.rstrip().split(" ", 1)
        bits = int(pattern, 16)
        if bits in seen:
            raise AssertionError("duplicate input " + pattern)
        seen.add(bits)
        try:
            actual = "%s %s" % convert_f64_seconds(bits)
        except ConversionPanic as exc:
            actual = exc.message
        if actual != expected:
            if mismatches < 5:
                print(pattern, actual, expected)
            mismatches += 1
    print("Rust Duration inputs", len(seen), "mismatches", mismatches)
    if len(seen) != 24576 or mismatches:
        raise AssertionError("duration comparison failed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--reference"]:
        compare_reference()
    else:
        main()
