"""Tests for the node #115 three-buffer teardown model 0x5d55870.

Run directly (pytest is not installed on this VM):
    python3 -c "import tests.test_three_buffer_teardown_55870_115 as t; ..."
or via the packet verify.py, which runs every test_* function here.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from three_buffer_teardown_55870_115 import teardown as run_teardown


def test_all_null_no_frees():
    assert run_teardown((None, 0), (None, 0), (None, 0), None) == []


def test_full_order_a_b_c_then_release():
    assert run_teardown((100, 140), (200, 215), (300, 300 + 64), 0x48) == [
        ("sized_delete", "A", 100, 40),
        ("sized_delete", "B", 200, 15),
        ("sized_delete", "C", 300, 64),
        ("release", 0x48),
    ]


def test_null_buffer_skips_only_itself():
    assert run_teardown((None, 0), (200, 210), (None, 0), 0x48) == [
        ("sized_delete", "B", 200, 10),
        ("release", 0x48),
    ]


def test_empty_nonnull_buffer_still_frees_size_zero():
    assert run_teardown((100, 100), (None, 0), (None, 0), None) == [
        ("sized_delete", "A", 100, 0),
    ]


def test_null_ref_skips_release_only():
    assert run_teardown((100, 105), (None, 0), (None, 0), None) == [
        ("sized_delete", "A", 100, 5),
    ]


def test_size_is_end_minus_begin_not_capacity():
    # A buffer whose end is below begin in the model input is not a
    # target-grounded shape; the honest check is arithmetic only:
    assert run_teardown((1000, 1000 + 7), (None, 0), (None, 0), None) == [
        ("sized_delete", "A", 1000, 7),
    ]


def test_invalid_buffers_rejected():
    bad = [
        ((True, 10), (None, 0), (None, 0), None),   # bool begin
        ((100, True), (None, 0), (None, 0), None),  # bool end
        ((100.5, 200), (None, 0), (None, 0), None),  # fractional
        # A valid A must not mask an invalid later buffer.
        ((100, 140), (300, True), (None, 0), 0x48),
    ]
    for args in bad:
        try:
            run_teardown(*args)
        except ValueError:
            continue
        raise AssertionError("expected ValueError for %r" % (args,))


def test_zero_pointer_skips_end_and_reference():
    # Each TEST %rdi precedes the corresponding end load. Null buffers
    # never inspect the end field and a zero +0x48 skips the release.
    assert run_teardown((0, None), (100, 110), (0, object()), 0) == [
        ("sized_delete", "B", 100, 10),
    ]


def test_pointer_width_and_null_distinct_from_empty():
    maximum = (1 << 64) - 1
    assert run_teardown((1, maximum), (0, -1), (maximum, maximum), maximum) == [
        ("sized_delete", "A", 1, maximum - 1),
        ("sized_delete", "C", maximum, 0),
        ("release", maximum),
    ]


def test_pointers_read_at_qword_width():
    # Wide/negative pointers read as low qwords and the size
    # subtraction wraps; a begin reading as null skips its end.
    assert run_teardown(((1 << 64) + 100, (1 << 64) + 140),
                    (200, 100), (1 << 64, True), (1 << 64) + 7) == [
        ("sized_delete", "A", 100, 40),
        ("sized_delete", "B", 200, (1 << 64) - 100),
        ("release", 7),
    ]
    assert run_teardown((-8, 100), (None, 0), (None, 0), 1 << 64) == [
        ("sized_delete", "A", (1 << 64) - 8, 108),
    ]

def test_ref48_read_through_pointer_helper():
    # ref48 is null-checked and released by the routine, so it
    # reads as an exact qword like every buffer pointer.
    for bad in (True, 1.5, "x", 0.0):
        try:
            run_teardown((None, 0), (None, 0), (None, 0), bad)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed ref48 accepted: %r" % (bad,))
    assert run_teardown((None, 0), (None, 0), (None, 0), 1 << 64) == []


def test_pointers_must_be_exact_ints_not_subclasses():
    # Begin/end/ref48 are qword pointers: an int subclass overriding
    # __and__ must not mask a null pointer to a live address or
    # invent the sized-delete length, as in the buffer-inner sibling
    # model (0x5d58ed0).
    class LyingPtr(int):
        def __and__(self, other):
            return 0x1000

    bad = [
        ((LyingPtr(0), 0x1010), (None, 0), (None, 0), None),
        ((100, LyingPtr(100)), (None, 0), (None, 0), None),
        ((None, 0), (None, 0), (None, 0), LyingPtr(0)),
    ]
    for args in bad:
        try:
            run_teardown(*args)
        except ValueError:
            continue
        raise AssertionError("non-exact pointer accepted: %r" % (args,))


def test_exact_buffer_pair_shapes():
    class LyingPair(tuple):
        pass

    bad = [
        ([100, 140], (None, 0), (None, 0), None),
        ({100: 140, 200: 210}, (None, 0), (None, 0), None),
        ("ab", (None, 0), (None, 0), None),
        (bytes([100, 140]), (None, 0), (None, 0), None),
        (LyingPair((100, 140)), (None, 0), (None, 0), None),
        (None, (None, 0), (None, 0), None),
        ((100,), (None, 0), (None, 0), None),
        ((100, 140, 180), (None, 0), (None, 0), None),
    ]
    for args in bad:
        try:
            run_teardown(*args)
        except ValueError:
            continue
        raise AssertionError("malformed buffer pair accepted: %r" % (args,))
    # A null begin still skips its end load, exactly as pinned.
    assert run_teardown((None, "unread"), (0, object()), (None, 0),
                        None) == []
