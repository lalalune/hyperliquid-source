"""Tests for the node #115 scaled pair total 0x5f09a50 model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_scaled_pair_total_115.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "tools"))

from scaled_pair_total_115 import (
    SENTINEL,
    Subobject,
    pair_total,
    scaled_total,
)

OTHER = 0x5F05000


def test_both_default_returns_zero():
    first = Subobject(None)
    second = Subobject(SENTINEL)
    assert pair_total(first, second, 1, 2) == 0
    assert scaled_total(first, second, 100, 30, 1, 2) == (0, 0)


def test_first_call_only():
    first = Subobject(OTHER, 20)
    second = Subobject(SENTINEL)
    assert pair_total(first, second, 1, 2) == 20
    # cap 30 does not clamp 20; scale 100 // 30 == 3.
    assert scaled_total(first, second, 100, 30, 1, 2) == (60, 20)


def test_second_call_adds_to_first():
    first = Subobject(OTHER, 20)
    second = Subobject(OTHER + 8, 15)
    assert pair_total(first, second, 1, 2) == 35
    # clamped to cap 30; scale 100 // 30 == 3.
    assert scaled_total(first, second, 100, 30, 1, 2) == (90, 30)


def test_zero_returning_call_counts_as_zero_total():
    first = Subobject(OTHER, 0)
    second = Subobject(SENTINEL)
    assert scaled_total(first, second, 100, 30, 1, 2) == (0, 0)


def test_zero_cap_returns_zero():
    first = Subobject(OTHER, 20)
    second = Subobject(SENTINEL)
    assert scaled_total(first, second, 100, 0, 1, 2) == (0, 0)


def test_exact_cap_boundary():
    first = Subobject(OTHER, 30)
    second = Subobject(SENTINEL)
    # total == cap: min is the total itself; scale 100 // 30 == 3.
    assert scaled_total(first, second, 100, 30, 1, 2) == (90, 30)


def test_scale_uses_quotient_not_field():
    first = Subobject(OTHER, 10)
    second = Subobject(SENTINEL)
    # field_a68 95, cap 30: quotient 3, not 95.
    assert scaled_total(first, second, 95, 30, 1, 2) == (30, 10)
    # field_a68 below cap: quotient 0, scaled value 0, clamped kept.
    assert scaled_total(first, second, 20, 30, 1, 2) == (0, 10)


def test_wrapping_addition():
    big = (1 << 64) - 5
    first = Subobject(OTHER, big)
    second = Subobject(OTHER + 8, 10)
    assert pair_total(first, second, 1, 2) == 5


def test_second_default_after_nonzero_first():
    first = Subobject(OTHER, 7)
    second = Subobject(None)
    assert pair_total(first, second, 1, 2) == 7
    assert scaled_total(first, second, 70, 7, 1, 2) == (70, 7)


def test_sentinel_slot_read_at_qword_width():
    # The +0x68 slot is a qword function pointer compared in full
    # (cmp %r12,%rax at 0x5f09a74, cmp %r12,%rcx at 0x5f09ac5), so a
    # slot value one wrap above/below the sentinel is the sentinel
    # itself and its call is skipped; a wrapped non-sentinel slot
    # still calls.
    wrap = 1 << 64
    first = Subobject(SENTINEL + wrap, 20)
    second = Subobject(SENTINEL - wrap, 15)
    assert pair_total(first, second, 1, 2) == 0
    assert scaled_total(first, second, 100, 30, 1, 2) == (0, 0)
    wrapped_other = Subobject(OTHER + wrap, 20)
    assert pair_total(wrapped_other, second, 1, 2) == 20


def test_packet_records_present():
    import json

    here = os.path.dirname(os.path.abspath(__file__))
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-scaled-pair-total-115")
    with open(os.path.join(packet, "records.json")) as fh:
        records = json.load(fh)
    assert records["window"] == "0x5f09a50"
    assert records["sentinel"] == "0x5f04d70"
    with open(os.path.join(packet, "main-5f09a50.objdump.txt")) as fh:
        excerpt = fh.read()
    assert "5f09a50" in excerpt and "5f09b05" in excerpt



def test_fields_read_exactly_on_the_arm_that_reads_them():
    # Contribution unread on the sentinel arm; a68/a70 unread
    # when the total is zero.
    first = Subobject(SENTINEL, True)
    second = Subobject(None, True)
    assert scaled_total(first, second, True, True, 1, 2) == (0, 0)
    # Zero cap: field_a68 unread.
    first = Subobject(OTHER, 20)
    assert scaled_total(first, second, True, 1 << 64, 1, 2) == (0, 0)
    # Bool contribution / cap / field refuse on their arms.
    for make in (lambda: scaled_total(Subobject(OTHER, True), second,
                                      100, 30, 1, 2),
                 lambda: scaled_total(first, second, 100, True, 1, 2),
                 lambda: scaled_total(first, second, True, 30, 1, 2),
                 lambda: pair_total(Subobject(True, 1), second, 1, 2)):
        try:
            make()
            raise AssertionError("bool field did not raise")
        except ValueError:
            pass

def test_exact_subobject_types_refuse():
    # A non-subobject raised a raw AttributeError on is_default,
    # and an object merely spelling is_default/call fed its own
    # return value into the total unchecked: a float call result
    # made pair_total return 20.0 and a bool one made
    # scaled_total return (3, True).
    second = Subobject(None)
    for bad in (None, 5, "x"):
        try:
            pair_total(bad, second, 1, 2)
            raise AssertionError("malformed subobject did not raise")
        except ValueError:
            pass

    class FakeSub:
        is_default = False

        def __init__(self, result):
            self.result = result

        def call(self, _arg1, _arg2):
            return self.result

    for result in (20.0, True):
        try:
            scaled_total(FakeSub(result), second, 100, 30, 1, 2)
            raise AssertionError("fake subobject did not raise")
        except ValueError:
            pass
    assert scaled_total(Subobject(OTHER, 20), second, 100, 30, 1, 2) == (60, 20)


def test_pass_through_arguments_exact_qwords():
    # rsi/rdx pass through unchanged to the gated calls, so a
    # bool/string/None spelling is not an argument either call
    # receives; it refuses before any contribution is taken.
    live, idle = Subobject(OTHER, 20), Subobject(None)
    for bad_args in (("x", 2), (1, True), (None, 2), (1, 2.0)):
        for fn in (lambda a=bad_args: pair_total(live, idle, *a),
                   lambda a=bad_args: pair_total(idle, live, *a),
                   lambda a=bad_args: scaled_total(live, idle, 100, 30, *a),
                   lambda a=bad_args: live.call(*a)):
            try:
                fn()
            except ValueError:
                pass
            else:
                raise AssertionError("malformed argument accepted")
    # Both slots sentinel: no call fires, arguments unread.
    assert pair_total(Subobject(None), Subobject(SENTINEL),
                      object(), "x") == 0
    assert idle.call(object(), None) == 0
    assert pair_total(live, idle, -1, 1 << 64) == 20


def test_deleted_modelled_fields_refuse():
    live, idle = Subobject(OTHER, 20), Subobject(None)
    broken = Subobject(OTHER, 20)
    del broken.slot_fn
    for fn in (lambda: broken.is_default,
               lambda: broken.call(1, 2),
               lambda: pair_total(broken, idle, 1, 2),
               lambda: pair_total(live, broken, 1, 2)):
        try:
            fn()
            raise AssertionError("deleted slot_fn did not raise")
        except ValueError:
            pass
    broken = Subobject(OTHER, 20)
    del broken.contribution
    for fn in (lambda: broken.call(1, 2),
               lambda: pair_total(live, broken, 1, 2),
               lambda: scaled_total(broken, idle, 100, 30, 1, 2)):
        try:
            fn()
            raise AssertionError("deleted contribution did not raise")
        except ValueError:
            pass
    # A sentinel slot's contribution stays unread, deleted or not.
    idle = Subobject(None, 99)
    del idle.contribution
    assert pair_total(Subobject(OTHER, 20), idle, 1, 2) == 20
    assert idle.call(object(), None) == 0


def test_respelled_subobject_field_keys_refuse_and_unread_arm_stays_unread():
    class Resp(str):
        pass

    def respell(sub, name):
        sub.__dict__[Resp(name)] = sub.__dict__.pop(name)
        return sub

    def refused(fn, what):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(what)

    for name in ("slot_fn", "contribution"):
        bad = respell(Subobject(OTHER, 20), name)
        refused(lambda bad=bad: pair_total(bad, Subobject(SENTINEL), 1, 2),
                "respelled %s accepted" % name)
    # A sentinel slot's contribution stays unread, respelled or not.
    idle = respell(Subobject(None, 99), "contribution")
    assert pair_total(Subobject(OTHER, 20), idle, 1, 2) == 20
    assert idle.call(object(), None) == 0
    # Exact stored fields still total as before.
    assert pair_total(Subobject(OTHER, 20), Subobject(OTHER + 8, 15),
                      1, 2) == 35


def test_exact_qword_refusal_never_renders_refused_value():
    # A refused operand whose __repr__ raises must still refuse
    # with the documented ValueError, on every _exact_qword arm.
    class Boom:
        def __repr__(self):
            raise RuntimeError("repr exploded")

    cases = (
        lambda: pair_total(Subobject(OTHER, Boom()),
                           Subobject(SENTINEL), 1, 2),
        lambda: pair_total(Subobject(OTHER, 20),
                           Subobject(SENTINEL), Boom(), 2),
        lambda: scaled_total(Subobject(OTHER, 20),
                             Subobject(SENTINEL), 100, Boom(), 1, 2),
        lambda: pair_total(Subobject(Boom(), 20),
                           Subobject(SENTINEL), 1, 2),
    )
    for case in cases:
        try:
            case()
            raise AssertionError("exploding-repr operand did not raise")
        except ValueError:
            pass
    assert pair_total(Subobject(OTHER, 20), Subobject(SENTINEL),
                      1, 2) == 20


def _run():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
        print("ok", test.__name__)
    print("all", len(tests), "tests passed")




import unittest as _unittest_1515
def _pinned_constants_refused_1515():
    # MASK rebound moved the qword width of slot, contribution, cap and
    # wrap, SENTINEL rebound moved which slot is skipped; either name
    # deleted crashed raw.
    import scaled_pair_total_115 as mod
    names = ('MASK', 'SENTINEL')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.pair_total(mod.Subobject(0x5F05000, 20), mod.Subobject(0x5F04D70), 1, 2)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.MASK = 0
        try:
            refused()
        finally:
            mod.MASK = saved['MASK']
        del mod.MASK
        try:
            refused()
        finally:
            mod.MASK = saved['MASK']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    first = mod.Subobject(0x5F05000, 20)
    second = mod.Subobject(0x5F05008, 15)
    assert mod.pair_total(first, second, 1, 2) == 35
    assert mod.scaled_total(first, second, 100, 30,
                            1, 2) == (90, 30)
    assert mod.pair_total(mod.Subobject(None),
                          mod.Subobject(mod.SENTINEL),
                          1, 2) == 0


class PinnedConstantsRefused1515(_unittest_1515.TestCase):
    def test_pinned_constants_refused_1515(self):
        _pinned_constants_refused_1515()

if __name__ == "__main__":
    _run()
