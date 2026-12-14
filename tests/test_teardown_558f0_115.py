"""Tests for the node #115 guarded teardown model 0x5d558f0.

Run directly (pytest is not installed on this VM):
    python3 -c "import tests.test_teardown_558f0_115 as t; ..."
or via the packet verify.py, which runs every test_* function here.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from teardown_558f0_115 import teardown


def test_all_null_still_destroys_condvar():
    # The +0x40 destroy is unconditional: even a fully null object
    # reaches the wrapper.
    assert teardown(None, None, 0, None, None, None) == [
        ("cond_destroy", 0),
    ]


def test_full_order():
    assert teardown("r", 0, 0, "a38", "a28", "a18") == [
        ("release", "r"),
        ("sized_delete", "cell98", 8),
        ("cond_destroy", 0),
        ("delete_array", "38"),
        ("delete_array", "28"),
        ("delete_array", "18"),
    ]


def test_null_ref_skips_release_only():
    assert teardown(None, 0, 16, "a38", None, None) == [
        ("sized_delete", "cell98", 8),
        ("cond_destroy", 16),
        ("delete_array", "38"),
    ]


def test_null_cell_skips_cell_only():
    assert teardown("r", None, 110, None, "a28", None) == [
        ("release", "r"),
        ("cond_destroy", 110),
        ("delete_array", "28"),
    ]


def test_nonzero_cell_terminates_and_stops():
    # A nonzero first qword ends the process: no condvar destroy and
    # no array frees run after it.
    assert teardown("r", 7, 0, "a38", "a28", "a18") == [
        ("release", "r"),
        ("terminate",),
    ]


def test_condvar_tolerated_codes():
    for code in (0, 16, 110):
        assert teardown(None, None, code, None, None, "a18") == [
            ("cond_destroy", code),
            ("delete_array", "18"),
        ]


def test_condvar_other_code_aborts_and_stops():
    assert teardown("r", 0, 22, "a38", "a28", "a18") == [
        ("release", "r"),
        ("sized_delete", "cell98", 8),
        ("cond_destroy_abort", 22),
    ]


def test_null_arrays_skip_individually():
    assert teardown(None, None, 0, None, "a28", None) == [
        ("cond_destroy", 0),
        ("delete_array", "28"),
    ]


def test_tail_array_present():
    assert teardown(None, None, 0, None, None, "a18") == [
        ("cond_destroy", 0),
        ("delete_array", "18"),
    ]


def test_cell_and_cond_code_read_at_native_width():
    # cell_first is the cell's first qword: 2**64 reads as zero, so
    # the cell is freed instead of terminating; 2**64 + 7 is nonzero.
    assert teardown(None, 2 ** 64, 0, None, None, "a18") == [
        ("sized_delete", "cell98", 8),
        ("cond_destroy", 0),
        ("delete_array", "18"),
    ]
    assert teardown(None, 2 ** 64 + 7, 0, None, None, None) == [
        ("terminate",),
    ]
    # cond_code is pthread_cond_destroy's int return: read as a
    # signed 32-bit code, so 2**32 is code 0 and 2**32 + 16 is 16.
    assert teardown(None, None, 2 ** 32, None, None, "a18") == [
        ("cond_destroy", 0),
        ("delete_array", "18"),
    ]
    assert teardown(None, None, 2 ** 32 + 16, None, None, None) == [
        ("cond_destroy", 16),
    ]
    assert teardown(None, None, 2 ** 32 + 22, None, None, "a18") == [
        ("cond_destroy_abort", 22),
    ]


def test_pointer_fields_read_at_qword_width():
    # Wide-zero pointer spellings are null and skip their phase.
    assert teardown(1 << 64, None, 0, 1 << 64, (1 << 64) + 0x9000,
                    1 << 64) == [("cond_destroy", 0),
                                  ("delete_array", "28")]
    assert teardown((1 << 64) + 0x7000, None, 0, None, None,
                    None)[0] == ("release", 0x7000)
    # Bool cell/cond values refuse; arrays stay unread on the
    # cond-abort arm.
    for args in ((None, True, 0, None, None, None),
                 (None, None, True, None, None, None)):
        try:
            teardown(*args)
            raise AssertionError("bool field did not raise")
        except ValueError:
            pass
    assert teardown(None, None, 22, True, True, True) == [
        ("cond_destroy_abort", 22)]


def test_pointer_fields_read_exactly():
    # A float spelling is not a pointer: 0.0 must not release as a
    # non-null ref, and 4096.0 must not alias address 0x1000.
    # Int/str subclasses can lie between reads, and unhashable
    # containers are not opaque tokens. Every pointer field
    # (ref_c0 and the three arrays) refuses them with ValueError.
    class LyingInt(int):
        def __and__(self, other):
            return 0

    class Token(str):
        pass

    bad = (0.0, 4096.0, True, LyingInt(0x1000), Token("r"), [], {},
           b"r", bytearray(b"r"))
    for value in bad:
        for args in ((value, None, 0, None, None, None),
                     (None, None, 0, value, None, None),
                     (None, None, 0, None, value, None),
                     (None, None, 0, None, None, value)):
            try:
                teardown(*args)
                raise AssertionError("malformed pointer did not raise: %r"
                                     % (value,))
            except ValueError:
                pass
    # Exact spellings still work, and fields past a terminating /
    # aborting phase stay unread (lazy arms).
    assert teardown("r", None, 0, "a38", 0x9000, None) == [
        ("release", "r"), ("cond_destroy", 0),
        ("delete_array", "38"), ("delete_array", "28")]
    assert teardown(None, 7, 0, 4096.0, [], {}) == [("terminate",)]
    assert teardown(None, None, 22, 4096.0, [], {}) == [
        ("cond_destroy_abort", 22)]
