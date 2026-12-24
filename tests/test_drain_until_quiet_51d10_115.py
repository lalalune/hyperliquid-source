"""Tests for the node #115 drain-until-quiet model
(tools/drain_until_quiet_51d10_115.py, RE-001 work item
RE-001-drain-until-quiet-51d10-115). Each check counts; the run
prints "<n> checks pass" on success.

Expectations are target-grounded: the loop returns at once when
both pending fields are already zero; it calls the worker with
the object field at +0xa10 once per pending iteration; each
iteration reads the +0x1430 qword first and reads the +0x143c
dword only when that qword is zero; and it returns only after
an iteration that reads a zero qword and then a zero dword --
all read from the whole-function excerpt in the packet. What the
worker does and what the fields denote are not claimed, so the
worker here is a test double that clears the fields.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from drain_until_quiet_51d10_115 import (
    CALLEE_ARG_OFFSET,
    DrainObject,
    DrainTrace,
    drain_until_quiet,
)

CHECKS = [0]


def check(condition, label):
    assert condition, label
    CHECKS[0] += 1


def expect_raises(fn, label):
    try:
        fn()
    except (ValueError, TypeError):
        CHECKS[0] += 1
    else:
        raise AssertionError(label)


def test_pinned_constants_refused_0845():
    # UINT32_MAX/UINT64_MAX rebound narrower masked pending bits to
    # zero, so the loop returned quiet while work was pending;
    # CALLEE_ARG_OFFSET rebound handed the worker another field address;
    # the routine/worker/offset records rebound named other routines and
    # fields; any name deleted crashed raw or passed silently. The names
    # could be rebound or deleted unchecked.
    import drain_until_quiet_51d10_115 as mod
    _obj = mod.DrainObject(0, 0)
    names = ('ROUTINE_ADDRESS', 'ROUTINE_FDE', 'ROUTINE_SIZE_BYTES',
             'WORKER_ADDRESS', 'CALLEE_ARG_OFFSET', 'PENDING_QWORD_OFFSET',
             'PENDING_DWORD_OFFSET', 'UINT64_MAX', 'UINT32_MAX')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.drain_until_quiet(_obj, lambda arg: None)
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
        mod.UINT32_MAX = 0xff
        try:
            refused()
        finally:
            mod.UINT32_MAX = saved['UINT32_MAX']
        del mod.CALLEE_ARG_OFFSET
        try:
            refused()
        finally:
            mod.CALLEE_ARG_OFFSET = saved['CALLEE_ARG_OFFSET']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.CALLEE_ARG_OFFSET == 0xa10
    assert mod.PENDING_QWORD_OFFSET == 0x1430
    assert mod.PENDING_DWORD_OFFSET == 0x143c
    _trace = mod.drain_until_quiet(_obj, lambda arg: None)
    assert _trace.calls == 0


def main():
    check(CALLEE_ARG_OFFSET == 0xA10, "worker argument is object +0xa10")

    # Already quiet: zero calls, one qword read, one dword read.
    trace = drain_until_quiet(DrainObject(0, 0), lambda arg: None)
    check(trace.calls == 0, "already quiet makes no worker call")
    check(trace.qword_reads == 1, "already quiet reads the qword once")
    check(trace.dword_reads == 1, "already quiet reads the dword once")

    # Qword-only pending, cleared on the first call.
    obj = DrainObject(5, 0)

    def clear_qword(arg):
        assert arg == 0xA10
        obj.pending_qword = 0

    trace = drain_until_quiet(obj, clear_qword)
    check(trace.calls == 1, "qword pending calls the worker once")
    check(trace.qword_reads == 2, "qword cleared after one call: 2 reads")
    check(trace.dword_reads == 1, "dword read only on the quiet iteration")

    # Dword-only pending, cleared on the second call.
    obj = DrainObject(0, 3)
    calls = [0]

    def clear_dword_second(arg):
        calls[0] += 1
        if calls[0] == 2:
            obj.pending_dword = 0

    trace = drain_until_quiet(obj, clear_dword_second)
    check(trace.calls == 2, "dword pending calls until cleared")
    check(trace.qword_reads == 3, "qword read once per iteration")
    check(trace.dword_reads == 3, "dword read once per iteration here")

    # Check order: a non-zero qword suppresses the dword read.
    # The worker leaves the qword non-zero for two calls, then
    # clears both fields on the third call.
    obj = DrainObject(9, 7)
    calls = [0]

    def clear_both_third(arg):
        calls[0] += 1
        if calls[0] == 3:
            obj.pending_qword = 0
            obj.pending_dword = 0

    trace = drain_until_quiet(obj, clear_both_third)
    check(trace.calls == 3, "qword-gated loop calls three times")
    check(trace.qword_reads == 4, "qword read once per iteration")
    check(trace.dword_reads == 1,
          "dword read only on the final quiet iteration, "
          "never while the qword was non-zero")

    # Qword precedence: both pending, worker clears the qword
    # first, then the dword -- two calls, not one.
    obj = DrainObject(1, 1)
    calls = [0]

    def clear_in_order(arg):
        calls[0] += 1
        if calls[0] == 1:
            obj.pending_qword = 0
        else:
            obj.pending_dword = 0

    trace = drain_until_quiet(obj, clear_in_order)
    check(trace.calls == 2, "clearing qword first still needs a dword call")
    check(trace.qword_reads == 3, "three iterations to quiet")
    check(trace.dword_reads == 2, "dword read on the last two iterations")

    # The worker always receives the same +0xa10 argument.
    seen = []
    obj = DrainObject(2, 0)

    def record_and_clear(arg):
        seen.append(arg)
        obj.pending_qword = 0

    drain_until_quiet(obj, record_and_clear)
    check(seen == [0xA10], "worker argument is always object +0xa10")

    # Large pending values are plain integers, not booleans.
    obj = DrainObject(2 ** 64 - 1, 2 ** 32 - 1)

    def clear_all(arg):
        obj.pending_qword = 0
        obj.pending_dword = 0

    trace = drain_until_quiet(obj, clear_all)
    check(trace.calls == 1, "max pending values still drain in one call")

    # Input guards (model safety, not binary claims).
    expect_raises(lambda: drain_until_quiet(None, lambda a: None),
                  "null object raises")
    expect_raises(lambda: drain_until_quiet(DrainObject(0, 0), None),
                  "non-callable worker raises")
    # Native width: -1 is all-ones, 2**64 is qword 0, 2**32 dword 0.
    check(DrainObject(-1, -1).pending_qword == 2 ** 64 - 1,
          "raw -1 qword reads as u64 max")
    check(DrainObject(-1, -1).pending_dword == 2 ** 32 - 1,
          "raw -1 dword reads as u32 max")
    obj = DrainObject(2 ** 64, 2 ** 32)
    trace = drain_until_quiet(obj, lambda a: None)
    check(trace.calls == 0, "wrapped-to-zero pending fields are quiet")
    expect_raises(lambda: DrainObject(True, 0), "bool qword raises")
    expect_raises(lambda: DrainObject(0, True), "bool dword raises")

    # Post-construction / worker mutation to bool refuses on
    # the arm that reads the field; the dword stays unread
    # while the qword is pending.
    obj = DrainObject(0, 0)
    obj.pending_qword = True
    expect_raises(lambda: drain_until_quiet(obj, lambda a: None),
                  "mutated bool qword raises")
    obj = DrainObject(1, 0)
    obj.pending_dword = True

    def clear_qword_only(arg):
        obj.pending_qword = 0
        obj.pending_dword = 0

    trace = drain_until_quiet(obj, clear_qword_only)
    check(trace.calls == 1 and trace.dword_reads == 1,
          "bool dword unread while qword pending")

    # Exact object: a subclass spelling both pending fields as
    # zero through properties must not read as quiet.
    class LyingObject(DrainObject):
        def __init__(self):
            pass

        @property
        def pending_qword(self):
            return 0

        @property
        def pending_dword(self):
            return 0

    expect_raises(lambda: drain_until_quiet(LyingObject(),
                                           lambda a: None),
                  "lying DrainObject subclass raises")

    test_missing_pending_fields_and_trace_counts_refused()

    print("%d checks pass" % CHECKS[0])



def test_missing_pending_fields_and_trace_counts_refused():
    # A worker that deletes a pending field must refuse with
    # ValueError on the next read, not crash raw mid-loop.
    obj = DrainObject(1, 0)

    def delete_qword(arg):
        del obj.pending_qword

    expect_raises(lambda: drain_until_quiet(obj, delete_qword),
                  "deleted pending_qword did not raise")
    obj = DrainObject(0, 1)

    def delete_dword(arg):
        del obj.pending_dword

    expect_raises(lambda: drain_until_quiet(obj, delete_dword),
                  "deleted pending_dword did not raise")
    for bad in ((True, 1, 1), (0, 1.0, 1), (0, 1, -1)):
        expect_raises(lambda bad=bad: DrainTrace(*bad),
                      "inexact trace count did not raise")
    trace = DrainTrace(0, 1, 1)
    check((trace.calls, trace.qword_reads, trace.dword_reads)
          == (0, 1, 1), "exact trace counts stored")

if __name__ == "__main__":
    main()
