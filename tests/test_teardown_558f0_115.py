"""Tests for the node #115 guarded teardown model 0x5d558f0.

Run directly (pytest is not installed on this VM):
    python3 -c "import tests.test_teardown_558f0_115 as t; ..."
or via the packet verify.py, which runs every test_* function here.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from teardown_558f0_115 import teardown as run_teardown


def test_all_null_still_destroys_condvar():
    # The +0x40 destroy is unconditional: even a fully null object
    # reaches the wrapper.
    assert run_teardown(None, None, 0, None, None, None) == [
        ("cond_destroy", 0),
    ]


def test_full_order():
    assert run_teardown("r", 0, 0, "a38", "a28", "a18") == [
        ("release", "r"),
        ("sized_delete", "cell98", 8),
        ("cond_destroy", 0),
        ("delete_array", "38"),
        ("delete_array", "28"),
        ("delete_array", "18"),
    ]


def test_null_ref_skips_release_only():
    assert run_teardown(None, 0, 16, "a38", None, None) == [
        ("sized_delete", "cell98", 8),
        ("cond_destroy", 16),
        ("delete_array", "38"),
    ]


def test_null_cell_skips_cell_only():
    assert run_teardown("r", None, 110, None, "a28", None) == [
        ("release", "r"),
        ("cond_destroy", 110),
        ("delete_array", "28"),
    ]


def test_nonzero_cell_terminates_and_stops():
    # A nonzero first qword ends the process: no condvar destroy and
    # no array frees run after it.
    assert run_teardown("r", 7, 0, "a38", "a28", "a18") == [
        ("release", "r"),
        ("terminate",),
    ]


def test_condvar_tolerated_codes():
    for code in (0, 16, 110):
        assert run_teardown(None, None, code, None, None, "a18") == [
            ("cond_destroy", code),
            ("delete_array", "18"),
        ]


def test_condvar_other_code_aborts_and_stops():
    assert run_teardown("r", 0, 22, "a38", "a28", "a18") == [
        ("release", "r"),
        ("sized_delete", "cell98", 8),
        ("cond_destroy_abort", 22),
    ]


def test_null_arrays_skip_individually():
    assert run_teardown(None, None, 0, None, "a28", None) == [
        ("cond_destroy", 0),
        ("delete_array", "28"),
    ]


def test_tail_array_present():
    assert run_teardown(None, None, 0, None, None, "a18") == [
        ("cond_destroy", 0),
        ("delete_array", "18"),
    ]


def test_cell_and_cond_code_read_at_native_width():
    # cell_first is the cell's first qword: 2**64 reads as zero, so
    # the cell is freed instead of terminating; 2**64 + 7 is nonzero.
    assert run_teardown(None, 2 ** 64, 0, None, None, "a18") == [
        ("sized_delete", "cell98", 8),
        ("cond_destroy", 0),
        ("delete_array", "18"),
    ]
    assert run_teardown(None, 2 ** 64 + 7, 0, None, None, None) == [
        ("terminate",),
    ]
    # cond_code is pthread_cond_destroy's int return: read as a
    # signed 32-bit code, so 2**32 is code 0 and 2**32 + 16 is 16.
    assert run_teardown(None, None, 2 ** 32, None, None, "a18") == [
        ("cond_destroy", 0),
        ("delete_array", "18"),
    ]
    assert run_teardown(None, None, 2 ** 32 + 16, None, None, None) == [
        ("cond_destroy", 16),
    ]
    assert run_teardown(None, None, 2 ** 32 + 22, None, None, "a18") == [
        ("cond_destroy_abort", 22),
    ]


def test_pointer_fields_read_at_qword_width():
    # Wide-zero pointer spellings are null and skip their phase.
    assert run_teardown(1 << 64, None, 0, 1 << 64, (1 << 64) + 0x9000,
                    1 << 64) == [("cond_destroy", 0),
                                  ("delete_array", "28")]
    assert run_teardown((1 << 64) + 0x7000, None, 0, None, None,
                    None)[0] == ("release", 0x7000)
    # Bool cell/cond values refuse; arrays stay unread on the
    # cond-abort arm.
    for args in ((None, True, 0, None, None, None),
                 (None, None, True, None, None, None)):
        try:
            run_teardown(*args)
            raise AssertionError("bool field did not raise")
        except ValueError:
            pass
    assert run_teardown(None, None, 22, True, True, True) == [
        ("cond_destroy_abort", 22)]


def test_pointer_fields_refuse_inexact_spellings():
    # Only None, an exact int (read at qword width), or an exact
    # string token spells a pointer field. An int subclass or float
    # spelling of zero is not the null that skips its phase, and a
    # str subclass is not the opaque token it equals.
    class P(int):
        pass

    class S(str):
        pass

    for bad in (P(0), P(1 << 64), P(0x7000), 0.0, S("r"), [], True):
        for args in ((bad, None, 0, None, None, None),
                     (None, None, 0, bad, None, None),
                     (None, None, 0, None, bad, None),
                     (None, None, 0, None, None, bad)):
            try:
                run_teardown(*args)
                raise AssertionError("inexact pointer %r did not raise"
                                     % (bad,))
            except ValueError:
                pass
    # Exact spellings are unchanged, and array fields stay unread
    # on the cond-abort arm even when spelled inexactly.
    assert run_teardown("r", None, 0, 1 << 64, None, None) == [
        ("release", "r"), ("cond_destroy", 0)]
    assert run_teardown(None, None, 22, P(0), 0.0, S("a18")) == [
        ("cond_destroy_abort", 22)]


import unittest as _unittest_2045
def _pinned_constants_refused_2045():
    # MASK64 rebound to the 32-bit mask masked a nonzero cell qword to
    # zero and skipped terminate; MASK64 deleted was never read on the
    # all-null arm.
    import teardown_558f0_115 as mod
    names = ('MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.teardown(None, 1 << 32, 0, None, None, None)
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
        mod.MASK64 = 0xffffffff
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.teardown(None, 1 << 32, 0,
                        None, None, None) == [
        ('terminate',)]
    assert mod.teardown(None, None, 0,
                        None, None, None) == [
        ('cond_destroy', 0)]
    assert mod.teardown('r', 0, 0, 'a38', 'a28',
                        'a18') == [
        ('release', 'r'),
        ('sized_delete', 'cell98', 8),
        ('cond_destroy', 0), ('delete_array', '38'),
        ('delete_array', '28'), ('delete_array', '18')]



class PinnedConstantsRefused2045(_unittest_2045.TestCase):
    def test_pinned_constants_refused_2045(self):
        _pinned_constants_refused_2045()
