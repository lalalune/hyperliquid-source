#!/usr/bin/env python3
"""The edx flag of 0x5a00fc0 is an exact integer.

Bool/float spellings and int subclasses (whose __and__ could
alias the 32-bit front mask / byte retest mask) must refuse at
every flag-consuming entry point, while exact flags keep the
pinned widths: 0x100 negates at the front but takes the plain
quotient at the byte retest.

Run: python3 tests/test_spot_scale_roundup_fc0_flag_exact_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import spot_scale_roundup_fc0_115 as M  # noqa: E402

CHECKS = 0


def eq(got, want, label):
    global CHECKS
    CHECKS += 1
    if got != want:
        raise AssertionError("%s: got %r, want %r" % (label, got, want))


def raises_type(fn, label):
    global CHECKS
    CHECKS += 1
    try:
        fn()
    except TypeError:
        return
    raise AssertionError("%s: expected TypeError" % label)


class EvilFlag(int):
    def __and__(self, other):
        return 0


for bad in (True, False, 1.0, 0.0, "1", None, EvilFlag(1), EvilFlag(0)):
    raises_type(lambda b=bad: M.reference(b, 0.1, 100), "reference %r" % (bad,))
    raises_type(lambda b=bad: M.reference_closed(b, 0.1, 100),
                "reference_closed %r" % (bad,))
    raises_type(lambda b=bad: M.round_to_scale(95, 10, b),
                "round_to_scale %r" % (bad,))
    raises_type(lambda b=bad: M.round_to_scale_spec(95, 10, b),
                "round_to_scale_spec %r" % (bad,))
    raises_type(lambda b=bad: M.wrapper(0.1, 100, b, 10), "wrapper %r" % (bad,))
    raises_type(lambda b=bad: M.wrapper_closed(0.1, 100, b, 10),
                "wrapper_closed %r" % (bad,))

# Exact flags unchanged, including the width split at 0x100.
eq(M.wrapper(0.1, 100, 0, 10), 110, "flag 0")
eq(M.wrapper(0.1, 100, 1, 10), 100, "flag 1")
eq(M.wrapper(0.1, 100, 0x100, 10), M.wrapper_closed(0.1, 100, 0x100, 10),
   "flag 0x100 closed")
eq(M.reference(0x100, 0.1, 100), M.reference(1, 0.1, 100),
   "0x100 negates at front")
eq(M.round_to_scale(95, 10, 0x100), M.round_to_scale(95, 10, 0),
   "0x100 plain quotient at byte retest")
eq(M.round_to_scale(95, 10, 1), 100, "flag 1 quotient plus one")

print("PASS %d checks" % CHECKS)
