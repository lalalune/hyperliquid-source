"""Tests for the node #115 arena allocate model (window 0x605d930).

Run under pytest when available, or plain python3 (the __main__
runner below) — pytest is not installed on the author's VM.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from arena_allocate_605d930_115 import (  # noqa: E402
    MASK64,
    Arena,
    arena_allocate,
)


class Slow:
    """Records the tail-jump contract and returns a sentinel."""

    def __init__(self, result=0x5E17DE1):
        self.result = result
        self.calls = []

    def __call__(self, size, third):
        self.calls.append((size, third))
        return self.result


def test_fast_partial_carve():
    a = Arena(end=0x5000, remaining=0x800)
    slow = Slow()
    out = arena_allocate(a, 0x100, slow)
    assert out == 0x4F00  # returns the post-decrement end field
    assert a.end == 0x4F00
    assert a.remaining == 0x700
    assert slow.calls == []


def test_fast_exact_fit():
    a = Arena(end=0x5000, remaining=0x800)
    out = arena_allocate(a, 0x800, Slow())
    assert out == 0x4800
    assert a.end == 0x4800
    assert a.remaining == 0


def test_fast_zero_size_zero_remaining():
    # 0 >= 0 takes the fast path: nothing changes, end returned.
    a = Arena(end=0x5000, remaining=0)
    slow = Slow()
    assert arena_allocate(a, 0, slow) == 0x5000
    assert (a.end, a.remaining) == (0x5000, 0)
    assert slow.calls == []


def test_fast_zero_size_with_remaining():
    a = Arena(end=0x5000, remaining=0x800)
    assert arena_allocate(a, 0, Slow()) == 0x5000
    assert (a.end, a.remaining) == (0x5000, 0x800)


def test_slow_when_short_by_one():
    a = Arena(end=0x5000, remaining=0x800)
    slow = Slow()
    out = arena_allocate(a, 0x801, slow)
    assert out == slow.result  # slow return passes through
    assert slow.calls == [(0x801, 0)]  # rdx forced to 0
    assert (a.end, a.remaining) == (0x5000, 0x800)  # untouched


def test_slow_on_empty():
    a = Arena(end=0x5000, remaining=0)
    slow = Slow()
    arena_allocate(a, 1, slow)
    assert slow.calls == [(1, 0)]
    assert (a.end, a.remaining) == (0x5000, 0)


def test_end_wraps_when_state_inconsistent():
    # remaining >= size is the only guard: an end field smaller
    # than the size wraps in 64-bit arithmetic, literally.
    a = Arena(end=8, remaining=100)
    out = arena_allocate(a, 16, Slow())
    assert a.remaining == 84
    assert a.end == (8 - 16) & MASK64
    assert out == a.end


def test_max_values():
    a = Arena(end=MASK64, remaining=MASK64)
    out = arena_allocate(a, MASK64, Slow())
    assert out == 0
    assert (a.end, a.remaining) == (0, 0)


def test_huge_size_goes_slow():
    a = Arena(end=0x5000, remaining=0x800)
    slow = Slow()
    arena_allocate(a, MASK64, slow)
    assert slow.calls == [(MASK64, 0)]
    assert (a.end, a.remaining) == (0x5000, 0x800)


def test_return_is_stored_end_on_fast_path():
    for end, remaining, size in (
        (0x1000, 0x1000, 0x1000),
        (0xDEADBEEF, 0x1234, 0x1234),
        (0, 5, 5),
        (7, 7, 0),
    ):
        a = Arena(end=end, remaining=remaining)
        out = arena_allocate(a, size, Slow())
        assert out == a.end == (end - size) & MASK64
        assert a.remaining == remaining - size


def test_fields_read_at_qword_width_after_construction():
    # mov 0x8d0(%rdi),%rax / cmp %rsi,%rax / jb (0x605d934):
    # remaining stored as 2**64 + 0x10 reads back as 0x10, which
    # is short of 0x100, so the slow window runs and neither
    # field is written.
    a = Arena(end=0x5000, remaining=0x800)
    a.remaining = (1 << 64) + 0x10
    slow = Slow()
    assert arena_allocate(a, 0x100, slow) == slow.result
    assert slow.calls == [(0x100, 0)]
    assert a.end == 0x5000
    # remaining -1 reads back as MASK64: fast path, and the end
    # field (mov 0x8c0(%rdi),%rdx at 0x605d940) likewise wraps.
    a = Arena(end=0x5000, remaining=0)
    a.remaining = -1
    a.end = (1 << 64) + 0x5000
    slow = Slow()
    assert arena_allocate(a, 0x100, slow) == 0x4F00
    assert (a.end, a.remaining) == (0x4F00, MASK64 - 0x100)
    assert slow.calls == []



def test_bool_and_float_operands_refuse():
    # Bool/float size or fields (incl. post-construction
    # mutation) refuse before either arm: no field written,
    # slow window never called.
    for bad in (True, 1.5):
        for make in (lambda: Arena(end=bad),
                     lambda: Arena(remaining=bad)):
            try:
                make()
                raise AssertionError("malformed field did not raise")
            except ValueError:
                pass
        a = Arena(end=0x5000, remaining=0x800)
        slow = Slow()
        try:
            arena_allocate(a, bad, slow)
            raise AssertionError("malformed size did not raise")
        except ValueError:
            pass
        assert (a.end, a.remaining) == (0x5000, 0x800)
        assert slow.calls == []
        a.remaining = bad
        try:
            arena_allocate(a, 0x100, slow)
            raise AssertionError("mutated field did not raise")
        except ValueError:
            pass
        assert slow.calls == []

def test_slow_arm_never_reads_end_field():
    # cmp/jb at 0x605d93b branches to the slow window before
    # the end load at 0x605d940: a malformed end spelling
    # (bool, str, int subclass) mutated in after construction
    # must stay unread on the slow arm, with neither field
    # written; the fast arm still refuses it.
    class SubInt(int):
        pass

    for bad_end in (True, "0x5000", SubInt(0x5000)):
        a = Arena(end=0x5000, remaining=0x10)
        a.end = bad_end
        slow = Slow()
        assert arena_allocate(a, 0x100, slow) == slow.result
        assert slow.calls == [(0x100, 0)]
        assert a.remaining == 0x10
        assert a.end is bad_end
        a.remaining = 0x800
        try:
            arena_allocate(a, 0x100, Slow())
            raise AssertionError("fast arm accepted malformed end")
        except ValueError:
            pass


def test_exact_arena_and_callable_slow():
    # A subclass spelling remaining through a property and
    # swallowing the field stores must not carve: the window
    # would report the new end while the fields never moved.
    class LyingArena(Arena):
        def __init__(self):
            self.end = 0x5000

        @property
        def remaining(self):
            return 0x800

        @remaining.setter
        def remaining(self, value):
            pass

    slow = Slow()
    try:
        arena_allocate(LyingArena(), 0x100, slow)
        raise AssertionError("lying arena subclass accepted")
    except ValueError:
        pass
    assert slow.calls == []
    # The slow window must be callable on the arm that tail-jumps
    # to it, and stays unread on the fast arm.
    a = Arena(end=0x5000, remaining=0x800)
    assert arena_allocate(a, 0x100, None) == 0x4F00
    a = Arena(end=0x5000, remaining=0x10)
    try:
        arena_allocate(a, 0x100, None)
        raise AssertionError("non-callable slow window accepted")
    except ValueError:
        pass
    assert (a.end, a.remaining) == (0x5000, 0x10)


def test_deleted_modelled_fields_refuse():
    # A field deleted after construction refuses with ValueError
    # like every other malformed spelling, not a raw AttributeError.
    # The end field stays unread on the slow arm, as before.
    a = Arena(end=0x5000, remaining=0x800)
    del a.remaining
    try:
        arena_allocate(a, 0x100, lambda size, zero: 1)
        raise AssertionError("deleted remaining did not raise")
    except ValueError:
        pass
    a = Arena(end=0x5000, remaining=0x800)
    del a.end
    try:
        arena_allocate(a, 0x100, lambda size, zero: 1)
        raise AssertionError("deleted end did not raise")
    except ValueError:
        pass
    assert a.remaining == 0x800
    a = Arena(end=0x5000, remaining=0x10)
    del a.end
    assert arena_allocate(a, 0x100, lambda size, zero: 7) == 7
    a = Arena(end=0x5000, remaining=0x800)
    assert arena_allocate(a, 0x100, None) == 0x4F00


def test_respelled_arena_field_keys_refuse_and_slow_arm_unread():
    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled remaining/end refuse on the arm
    # that reads them, and end stays unread on the slow arm.
    class Resp(str):
        pass

    def respell(arena, name):
        arena.__dict__[Resp(name)] = arena.__dict__.pop(name)
        return arena

    for field in ("remaining", "end"):
        a = respell(Arena(end=0x5000, remaining=0x800), field)
        slow = Slow()
        try:
            arena_allocate(a, 0x100, slow)
            raise AssertionError("respelled %s did not raise" % field)
        except ValueError:
            pass
        assert slow.calls == []
        assert (a.end, a.remaining) == (0x5000, 0x800)
    a = respell(Arena(end=0x5000, remaining=0x10), "end")
    assert arena_allocate(a, 0x100, lambda size, zero: 7) == 7
    a = Arena(end=0x5000, remaining=0x800)
    assert arena_allocate(a, 0x100, None) == 0x4F00


def test_refusal_does_not_render_rejected_qword():
    # The exact-int refusal must be static: rendering the rejected
    # value lets a lying __repr__ replace the ValueError with its
    # own exception (or smuggle a lone surrogate into the message),
    # so a malformed qword spelling crashes raw instead of refusing.
    class ExplodingRepr:
        def __repr__(self):
            raise RuntimeError("repr boom")

    class SurrogateRepr(int):
        def __repr__(self):
            return "\ud800"

    for bad in (ExplodingRepr(), SurrogateRepr(1)):
        for make in (lambda: Arena(end=bad),
                     lambda: Arena(remaining=bad),
                     lambda: arena_allocate(Arena(end=0x5000,
                                                  remaining=0x800),
                                            bad, Slow())):
            try:
                make()
                raise AssertionError("malformed qword accepted")
            except ValueError as exc:
                str(exc).encode("utf-8")  # no lone surrogate smuggled
    a = Arena(end=0x5000, remaining=0x800)
    a.remaining = ExplodingRepr()
    try:
        arena_allocate(a, 0x100, Slow())
        raise AssertionError("malformed remaining accepted")
    except ValueError:
        pass
    assert arena_allocate(Arena(end=0x5000, remaining=0x800),
                          0x100, Slow()) == 0x4F00


def _run():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS", fn.__name__)
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("FAIL", fn.__name__, exc)
    print("%d passed, %d failed" % (len(fns) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_run())
