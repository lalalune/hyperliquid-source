"""Tests for the Decimal96 scalar relation (tools/decimal96.py).

Pytest-style, with a plain-python __main__ runner, matching the
neighbouring test_decimal_*_115.py files.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from decimal96 import limb_relation, string_spec


def _raises_value_error(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_zero_and_scale_zero_arms():
    assert limb_relation(0, 0, 0, 0x80000000, None) == (0, 0, 0, 0)
    assert limb_relation(10, 0, 0, 0, None) == (0, 0, 10, 0)
    assert string_spec(10, 0, 0, 0) == (0, 0, 10, 0)
    # Trailing-zero removal: 1000 at scale 2 becomes 10 at scale 0.
    assert string_spec(1000, 0, 0, 2 << 16) == (0, 0, 10, 0)


def test_exact_fields_refuse_bool_and_float():
    params = (0, 0, 0)
    # Bool limbs/flags alias the u32 fields and leak into the result.
    _raises_value_error(lambda: limb_relation(True, 0, 0, 0, params))
    _raises_value_error(lambda: limb_relation(1, 0, 0, True, params))
    _raises_value_error(lambda: string_spec(True, 0, 0, 0))
    _raises_value_error(lambda: string_spec(1, 0, 0, True))
    # Float spellings raised TypeError from |, << and >>, not ValueError.
    _raises_value_error(lambda: limb_relation(1.0, 0, 0, 0, params))
    _raises_value_error(lambda: limb_relation(1, 0, 0, 0.0, params))
    _raises_value_error(lambda: string_spec(1.0, 0, 0, 0))
    _raises_value_error(lambda: string_spec(1, 0, 0, 0.0))
    # Parameters are read only on the scale arm; bool/float there alias
    # the 4/8/8-byte constants parameters() reads.
    _raises_value_error(lambda: limb_relation(10, 0, 0, 1 << 16, (True, 0, 0)))
    _raises_value_error(lambda: limb_relation(10, 0, 0, 1 << 16, (0, 0, 0.0)))
    _raises_value_error(lambda: limb_relation(10, 0, 0, 1 << 16, None))


def test_unread_arms_stay_unread():
    # The zero-limb arm returns before flags (or params) are read.
    assert limb_relation(0, 0, 0, True, None) == (0, 0, 0, 0)
    assert string_spec(0, 0, 0, True) == (0, 0, 0, 0)
    # The scale-zero arm returns before params are read.
    assert limb_relation(10, 0, 0, 0, (True, True, True)) == (0, 0, 10, 0)


if __name__ == "__main__":
    test_zero_and_scale_zero_arms()
    test_exact_fields_refuse_bool_and_float()
    test_unread_arms_stay_unread()
    print("ok")
