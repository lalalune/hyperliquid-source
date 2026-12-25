"""Qword-width regression tests for memtable_iterator_seek_gate_115 (#115).

probe_len/chain_slice_lens/timer elapsed are 64-bit register
arithmetic (sub/lea on %rax); they must wrap, never go negative
or keep bits past 2**64. Non-exact ints stay refused.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from memtable_iterator_seek_gate_115 import (  # noqa: E402
    chain_slice_lens,
    probe_len,
    seek_gate,
)

M = 1 << 64


def test_probe_len_wraps_qword():
    assert probe_len(100, 12) == 80
    assert probe_len(5, 0) == M - 3
    assert probe_len(0, 1) == M - 9
    assert probe_len(M + 100, 12) == 80
    assert probe_len(100, M + 12) == 80
    assert probe_len(-1, 0) == M - 9


def test_chain_slice_lens_wrap_qword():
    assert chain_slice_lens(80) == [80, 72, 64, 56]
    assert chain_slice_lens(0) == [0, M - 8, M - 16, M - 24]
    assert chain_slice_lens(M) == [0, M - 8, M - 16, M - 24]
    assert chain_slice_lens(8) == [8, 0, M - 8, M - 16]


def test_timer_qword():
    # 2**64 spells the zero start: no timer add.
    out = seek_gate(None, 0, 100, [], {}, 0, 0, 0, 3, M, 10, True)
    assert out[3] is None
    # Elapsed wraps at 64 bits instead of going negative.
    out = seek_gate(None, 0, 100, [], {}, 0, 0, 0, 3, 5, 3, True)
    assert out[3] == M - 2
    out = seek_gate(None, 0, 100, [], {}, 0, 0, 0, 3, 5, M + 9, True)
    assert out[3] == 4


def test_non_exact_refused():
    for fn in (lambda: probe_len(True, 0),
               lambda: probe_len(100, 1.0),
               lambda: chain_slice_lens(True),
               lambda: seek_gate(None, 0, 100, [], {}, 0, 0, 0,
                                 3, True, 9, True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("non-exact int not refused")


TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_")]

if __name__ == "__main__":
    for fn in TESTS:
        fn()
    # 0x5f08d01: cmpq $0x0,0x28(%rbx) treats zero table qword (0, 1<<64) as null.
    for _np in (0, 1 << 64):
        _r = seek_gate(_np, 0, 16, None, None, 0, 0, 0, 0, 0, 0, True)
        assert _r == ('inner', True, {}, None), f'null table {_np:#x} failed: {_r}'
    print("all %d qword tests passed" % len(TESTS))
