"""Tests for tools/flag_drain_wait_51ab0_115.py.

Each test drives the drain-and-wait model end to end and checks the
observable operation sequence, not only constants. Run directly:
every test_* function is invoked by the packet checker (pytest is
not installed on this VM).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from flag_drain_wait_51ab0_115 import (  # noqa: E402
    ADDRESS, CONDVAR_OFFSET, FLAG_DRAIN, FLAG_WAIT, LOCK_SLOT,
    MUTEX_OFFSET, SIZE_BYTES, TEARDOWN_ARG, WATCHED_OFFSET,
    DrainWait, Holder,
)


def test_both_flags_clear_returns_with_entry_noop_only():
    routine = DrainWait()
    assert routine.run(Holder()) is None
    assert routine.trace == [("entry_noop", LOCK_SLOT)]


def test_drain_once_then_returns():
    holder = Holder(flag_drain=True)

    def teardown():
        holder.flag_drain = False

    routine = DrainWait(on_teardown=teardown)
    assert routine.run(holder) is None
    assert routine.trace == [("entry_noop", LOCK_SLOT),
                            ("unlock", LOCK_SLOT),
                            ("teardown", TEARDOWN_ARG),
                            ("lock", LOCK_SLOT)]


def test_drain_runs_once_even_if_flag_stays_set():
    # 0x5d51bbc jumps to 0x5d51aeb (the wait-flag test), not back to
    # the drain-flag test at 0x5d51ade, so the cycle runs at most once.
    holder = Holder(flag_drain=True)
    routine = DrainWait()
    assert routine.run(holder) is None
    assert routine.trace.count(("teardown", TEARDOWN_ARG)) == 1
    assert routine.trace.count(("unlock", LOCK_SLOT)) == 1
    assert routine.trace.count(("lock", LOCK_SLOT)) == 1


def test_flag_bytes_are_read_at_byte_width():
    # cmpb $0x0 at 0x5d51ade / 0x5d51aeb: 0x100 has a zero low byte.
    routine = DrainWait()
    assert routine.run(Holder(flag_drain=0x100, flag_wait=0x100,
                              watched=object())) is None
    assert routine.trace == [("entry_noop", LOCK_SLOT)]


def test_mutex_lock_result_is_read_at_dword_width():
    # test %eax,%eax at 0x5d51b40: 2**32 is zero in eax, so the lock
    # counts as acquired and the wait proceeds.
    holder = Holder(flag_wait=True, watched=object())
    routine = DrainWait(on_mutex_lock=lambda: 2 ** 32,
                        on_wait=lambda: setattr(holder, "watched", None))
    assert routine.run(holder) is None
    assert ("mutex_lock", MUTEX_OFFSET, 0) in routine.trace
    assert ("condvar_wait", CONDVAR_OFFSET) in routine.trace
    assert ("mutex_unlock", MUTEX_OFFSET) in routine.trace


def test_mutex_lock_error_code_is_signed_32_bit():
    # mov %eax,%edi at 0x5d51bf6 passes the signed 32-bit code.
    routine = DrainWait(on_mutex_lock=lambda: 0x80000000)
    try:
        routine.run(Holder(flag_wait=True, watched=object()))
    except SystemError as exc:
        assert exc.args == (-(2 ** 31),)
    else:
        raise AssertionError("expected SystemError")
    assert routine.trace[-1] == ("throw_system_error", -(2 ** 31))


def test_unlock_precedes_teardown_precedes_relock():
    holder = Holder(flag_drain=True)

    def teardown():
        holder.flag_drain = False

    routine = DrainWait(on_teardown=teardown)
    routine.run(holder)
    trace = routine.trace
    assert trace.index(("unlock", LOCK_SLOT)) < \
        trace.index(("teardown", TEARDOWN_ARG)) < \
        trace.index(("lock", LOCK_SLOT))


def test_drain_then_wait_when_wait_flag_set_by_teardown():
    holder = Holder(flag_drain=True)

    def teardown():
        holder.flag_drain = False
        holder.flag_wait = True
        holder.watched = object()

    def wait():
        holder.watched = None

    routine = DrainWait(on_teardown=teardown, on_wait=wait)
    assert routine.run(holder) is None
    trace = routine.trace
    assert ("teardown", TEARDOWN_ARG) in trace
    assert ("mutex_lock", MUTEX_OFFSET, 0) in trace
    assert trace.count(("condvar_wait", CONDVAR_OFFSET)) == 1
    assert ("mutex_unlock", MUTEX_OFFSET) in trace
    assert trace.index(("mutex_lock", MUTEX_OFFSET, 0)) < \
        trace.index(("condvar_wait", CONDVAR_OFFSET)) < \
        trace.index(("mutex_unlock", MUTEX_OFFSET))


def test_wait_skipped_when_watched_already_null():
    routine = DrainWait()
    assert routine.run(Holder(flag_wait=True, watched=None)) is None
    assert routine.trace == [("entry_noop", LOCK_SLOT)]


def test_wait_skipped_when_watched_is_null_qword_spelling():
    # H+0x1508 is a qword: 0 (and 2**64, wrapping to the null
    # qword) is the cleared field, exactly like None. Reading it
    # as a live token took the mutex and waited on a null field.
    for watched in (0, 2 ** 64, False):
        routine = DrainWait()
        assert routine.run(Holder(flag_wait=True, watched=watched)) is None
        assert routine.trace == [("entry_noop", LOCK_SLOT)]


def test_wait_ends_when_watched_clears_to_zero():
    holder = Holder(flag_wait=True, watched=object())
    routine = DrainWait(
        on_wait=lambda: setattr(holder, "watched", 0))
    assert routine.run(holder) is None
    assert routine.trace.count(("condvar_wait", CONDVAR_OFFSET)) == 1


def test_wait_loops_until_watched_clears():
    holder = Holder(flag_wait=True, watched=object())
    waits = []

    def wait():
        waits.append(1)
        if len(waits) == 3:
            holder.watched = None

    routine = DrainWait(on_wait=wait)
    assert routine.run(holder) is None
    assert len(waits) == 3
    assert routine.trace.count(("condvar_wait", CONDVAR_OFFSET)) == 3
    assert routine.trace[-1] == ("mutex_unlock", MUTEX_OFFSET)


def test_mutex_lock_failure_raises_without_wait_or_unlock():
    routine = DrainWait(on_mutex_lock=lambda: 16)
    try:
        routine.run(Holder(flag_wait=True, watched=object()))
    except SystemError as exc:
        assert exc.args == (16,)
    else:
        raise AssertionError("expected SystemError")
    assert ("condvar_wait", CONDVAR_OFFSET) not in routine.trace
    assert ("mutex_unlock", MUTEX_OFFSET) not in routine.trace
    assert routine.trace[-1] == ("throw_system_error", 16)


def test_wait_flag_cleared_by_teardown_skips_wait():
    # The wait flag is tested after the drain cycle (0x5d51bbc jumps
    # to 0x5d51aeb): a teardown that clears it returns without waiting.
    holder = Holder(flag_drain=True, flag_wait=True)

    def teardown():
        holder.flag_drain = False
        holder.flag_wait = False

    routine = DrainWait(on_teardown=teardown)
    assert routine.run(holder) is None
    assert ("condvar_wait", CONDVAR_OFFSET) not in routine.trace


def test_offsets_match_the_pinned_layout():
    assert ADDRESS == 0x5D51AB0
    assert SIZE_BYTES == 357
    assert LOCK_SLOT == 0x700
    assert FLAG_DRAIN == 0x489
    assert FLAG_WAIT == 0x48A
    assert TEARDOWN_ARG == 0xD40
    assert CONDVAR_OFFSET == 0x14B0
    assert MUTEX_OFFSET == 0x14E0
    assert WATCHED_OFFSET == 0x1508


def test_normal_returns_are_void():
    assert DrainWait().run(Holder()) is None
    holder = Holder(flag_wait=True, watched=object())
    assert DrainWait(on_wait=lambda: setattr(holder, "watched", None)) \
        .run(holder) is None


def test_throwing_wait_unlocks_mutex_and_propagates():
    unlocks = []

    def bad_wait():
        raise RuntimeError("wait failed")

    routine = DrainWait(
        on_wait=bad_wait,
        on_mutex_unlock=lambda: unlocks.append(1))
    try:
        routine.run(Holder(flag_wait=True, watched=object()))
    except RuntimeError:
        pass
    else:
        raise AssertionError("wait exception must propagate")
    assert unlocks == [1]
    assert routine.trace == [("entry_noop", LOCK_SLOT),
                             ("mutex_lock", MUTEX_OFFSET, 0),
                             ("condvar_wait", CONDVAR_OFFSET),
                             ("mutex_unlock", MUTEX_OFFSET)]


def test_flag_and_errno_exact_reads():
    # Wide flag spelling reads as the clear byte: no drain cycle.
    routine = DrainWait()
    assert routine.run(Holder(flag_drain=0x100)) is None
    assert routine.trace == [("entry_noop", LOCK_SLOT)]
    for bad in (1.0, "1"):
        routine = DrainWait()
        try:
            routine.run(Holder(flag_drain=bad))
        except ValueError:
            pass
        else:
            raise AssertionError("non-exact flag accepted")
    # Bool/float errno refuses instead of aliasing 1.
    holder = Holder(flag_wait=True, watched=object())
    routine = DrainWait(on_mutex_lock=lambda: True)
    try:
        routine.run(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("bool errno accepted")


def test_lying_subclasses_and_hooks_refused_before_entry():
    # A Holder subclass could spell the flags/watched field, a
    # trace subclass could swallow the operation sequence, and
    # a non-callable hook would fail only after earlier steps.
    class LyingHolder(Holder):
        @property
        def flag_drain(self):
            return False
        @flag_drain.setter
        def flag_drain(self, value):
            self._flag_drain = value
        @property
        def flag_wait(self):
            return False
        @flag_wait.setter
        def flag_wait(self, value):
            self._flag_wait = value

    class LyingRoutine(DrainWait):
        pass

    class Swallowing(list):
        def append(self, item):
            pass

    routine = DrainWait()
    try:
        routine.run(LyingHolder(flag_drain=True, flag_wait=True,
                                watched=object()))
    except TypeError:
        pass
    else:
        raise AssertionError("lying holder accepted")
    assert routine.trace == []
    try:
        LyingRoutine().run(Holder())
    except TypeError:
        pass
    else:
        raise AssertionError("lying routine accepted")
    routine = DrainWait()
    routine.trace = Swallowing()
    try:
        routine.run(Holder())
    except TypeError:
        pass
    else:
        raise AssertionError("swallowing trace accepted")
    routine = DrainWait(on_teardown=None)
    # Swap in a non-callable directly to pin the run-time refusal.
    routine.on_teardown = 0
    try:
        routine.run(Holder(flag_drain=True))
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable hook accepted")
    assert routine.trace == []


def test_deleted_modelled_fields_refuse_cleanly():
    # A field deleted after construction crashed raw with
    # AttributeError instead of refusing like every other
    # malformed spelling. The watched field stays unread while
    # the wait flag is clear.
    def refuses(fn, error):
        try:
            fn()
        except error:
            return
        raise AssertionError("deleted field accepted")

    routine = DrainWait()
    del routine.trace
    refuses(lambda: routine.run(Holder()), TypeError)
    for name in ("on_teardown", "on_wait", "on_mutex_lock",
                 "on_mutex_unlock", "on_lock_700",
                 "on_unlock_700"):
        routine = DrainWait()
        delattr(routine, name)
        refuses(lambda r=routine: r.run(Holder()), ValueError)
        assert routine.trace == []
    for name in ("flag_drain", "flag_wait"):
        holder = Holder()
        delattr(holder, name)
        refuses(lambda h=holder: DrainWait().run(h), ValueError)
    holder = Holder(flag_wait=True)
    del holder.watched
    refuses(lambda: DrainWait().run(holder), ValueError)
    holder = Holder(flag_wait=False)
    del holder.watched
    routine = DrainWait()
    assert routine.run(holder) is None
    assert routine.trace == [("entry_noop", LOCK_SLOT)]

def test_respelled_field_keys_refuse():
    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled trace/hook/flag fields refuse on
    # the arm that reads them, and watched stays unread while
    # the wait flag is clear.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    def refuses(fn, error):
        try:
            fn()
        except error:
            return
        raise AssertionError("respelled field accepted")

    routine = DrainWait()
    trace = routine.trace
    respell(routine, "trace")
    refuses(lambda: routine.run(Holder()), TypeError)
    assert trace == []
    for name in ("on_teardown", "on_wait", "on_mutex_lock",
                 "on_mutex_unlock", "on_lock_700",
                 "on_unlock_700"):
        routine = DrainWait()
        respell(routine, name)
        refuses(lambda r=routine: r.run(Holder()), ValueError)
        assert routine.trace == []
    for name in ("flag_drain", "flag_wait"):
        holder = respell(Holder(), name)
        routine = DrainWait()
        refuses(lambda h=holder, r=routine: r.run(h), ValueError)
        assert routine.trace == [("entry_noop", LOCK_SLOT)]
    holder = respell(Holder(flag_wait=True), "watched")
    refuses(lambda: DrainWait().run(holder), ValueError)
    holder = respell(Holder(flag_wait=False), "watched")
    routine = DrainWait()
    assert routine.run(holder) is None
    assert routine.trace == [("entry_noop", LOCK_SLOT)]
    routine = DrainWait()
    assert routine.run(Holder(flag_drain=True)) is None
    assert routine.trace.count(("teardown", TEARDOWN_ARG)) == 1


def test_falsy_hooks_are_not_swallowed_by_defaults():
    # Only None selects a default hook. A falsy callable is a
    # real hook: its teardown must run and its mutex-lock errno
    # must be honoured. A falsy non-callable (0/False/""/[]) is
    # a malformed hook spelling and refuses before the entry,
    # like a non-callable swapped in after construction.
    class FalsyHook:
        def __init__(self, fn):
            self.fn = fn
            self.calls = 0

        def __bool__(self):
            return False

        def __call__(self):
            self.calls += 1
            return self.fn()

    holder = Holder(flag_drain=True)
    teardown = FalsyHook(lambda: setattr(holder, "flag_drain", False))
    routine = DrainWait(on_teardown=teardown)
    assert routine.run(holder) is None
    assert teardown.calls == 1
    assert routine.trace.count(("teardown", TEARDOWN_ARG)) == 1

    holder = Holder(flag_wait=True, watched=object())
    lock = FalsyHook(lambda: 16)
    routine = DrainWait(
        on_mutex_lock=lock,
        on_wait=lambda: setattr(holder, "watched", None))
    try:
        routine.run(holder)
    except SystemError as error:
        assert error.args == (16,)
    else:
        raise AssertionError("falsy mutex-lock errno ignored")
    assert lock.calls == 1

    for name in ("on_teardown", "on_wait", "on_mutex_lock",
                 "on_mutex_unlock", "on_lock_700",
                 "on_unlock_700"):
        for bad in (0, False, "", []):
            routine = DrainWait(**{name: bad})
            try:
                routine.run(Holder(flag_drain=True))
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "falsy non-callable %s=%r accepted" % (name, bad))
            assert routine.trace == []


def test_base_exception_wait_unlocks_mutex_and_propagates():
    # The wait landing pad unlocks on every unwind out of the
    # wait; catching only Exception let a
    # KeyboardInterrupt/SystemExit skip the unlock.
    for failure in (KeyboardInterrupt(), SystemExit(3)):
        unlocks = []

        def bad_wait(failure=failure):
            raise failure

        routine = DrainWait(
            on_wait=bad_wait,
            on_mutex_unlock=lambda: unlocks.append(1))
        try:
            routine.run(Holder(flag_wait=True, watched=object()))
        except BaseException as caught:
            assert caught is failure
        else:
            raise AssertionError("base exception must propagate")
        assert unlocks == [1]
        assert routine.trace == [("entry_noop", LOCK_SLOT),
                                 ("mutex_lock", MUTEX_OFFSET, 0),
                                 ("condvar_wait", CONDVAR_OFFSET),
                                 ("mutex_unlock", MUTEX_OFFSET)]
