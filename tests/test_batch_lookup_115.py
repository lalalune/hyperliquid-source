"""Tests for the node #115 batch lookup model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_batch_lookup_115.py

See RE-014-batch-lookup-115 and the corrected descriptor widths
and FDE extent in RE-002-node115-rocksdb-batch-probe-width.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from batch_lookup_115 import (
    batch_flag,
    collect_direct,
    driver_outcome,
    max_update,
    pair_address,
    pair_index,
    probe_base,
    probe_mask,
    probe_passes,
    ror12,
    run_batch,
    skip_word,
    sweep_aftermath,
)

MASK64 = (1 << 64) - 1
MASK_CONST = 0x9E3779B97F4A7C13

FAILURES = []


def check(name, cond):
    if cond:
        print("PASS:", name)
    else:
        print("FAIL:", name)
        FAILURES.append(name)


def words_for(hash32, count, rounds, flip_round=None):
    """A word table where every tested round passes, except
    flip_round (if given) which misses one mask bit."""
    base = probe_base(count, hash32)
    prod = ((hash32 & 0xFFFFFFFF) * MASK_CONST) & MASK64
    words = [0] * 4096
    n = max(1, rounds & 0xFFFFFFFF)
    for k in range(n):
        mask = probe_mask(prod)
        words[base ^ k] = mask if k != flip_round else mask & (mask - 1)
        prod = ror12(prod)
    return words


def test_flag():
    check("flag options35 wins", batch_flag(5, 1) == 5)
    check("flag falls back to host a60", batch_flag(0, 3) == 1)
    check("flag zero when both zero", batch_flag(0, 0) == 0)


def test_collect_direct():
    check("collect direct when c58 null", collect_direct(False, 0) is True)
    check("collect direct when host30 set",
          collect_direct(True, 7) is True)
    check("collect predicate path when c58 present and host30 zero",
          collect_direct(True, 0) is False)


def test_skip_word():
    check("skip word ORs all three sources",
          skip_word(0b0010, 0b0100, 0b1000) == 0b1110)
    check("skip word is a qword read",
          skip_word(1 << 64, -1, 0) == (1 << 64) - 1)


def test_probe_math():
    check("probe base (3 * 2**31) >> 32 == 1",
          probe_base(3, 0x80000000) == 1)
    check("hash32 is a dword read",
          probe_base(3, (1 << 32) + 0x80000000) == 1)
    check("ror12(0x1000) == 1", ror12(0x1000) == 1)
    check("mask of product 0 is bit 0", probe_mask(0) == 1)
    check("mask of product 0x40 is bits 0 and 1",
          probe_mask(0x40) == 0b11)


def test_descriptor_dwords():
    high = 1 << 32
    check("count above u32 uses its low dword",
          probe_base(high + 3, 0x80000000) == 1)
    check("zero low count dword selects base zero",
          probe_base(high, 1) == 0)
    check("two maximal dwords retain the full product high half",
          probe_base(high - 1, high - 1) == high - 2)

    # For hash 0xffffffff the initial product is 0xe113025980b583ed.
    # Its first two masks are fixed here independently of words_for.
    class Table:
        def __init__(self, second):
            self.reads = []
            self.second = second

        def __getitem__(self, index):
            self.reads.append(index)
            return {2: 0x200000008000, 3: self.second}.get(index, 0)

    for raw in (high, high + 1):
        table = Table(0)
        check(f"raw rounds {raw} tests just the first word",
              probe_passes(-1, high + 3, table, raw) and table.reads == [2])
    table = Table(0x200001000000)
    check("two rounds use base XOR 1 for the second word",
          probe_passes(-1, high + 3, table, high + 2)
          and table.reads == [2, 3])
    for raw in (high + 2, 0x80000000):
        table = Table(0x200000000000)
        check(f"unsigned rounds {raw} reaches a missing bit at word two",
              not probe_passes(-1, 3, table, raw) and table.reads == [2, 3])


def test_probe_count_width():
    # 0x5f0da78..0x5f0da96 zero-extend both factors before imul.
    assert probe_base((1 << 32) + 3, 1 << 31) == 1
    assert probe_base((1 << 64) - 1, (1 << 64) - 1) == 0xfffffffe
    assert probe_passes(1 << 31, (1 << 32) + 3, {1: 1}, 1)


def test_probe_round_width():
    # 0x5f0db52 reads the first word even for a zero low dword.
    for rounds in (1 << 32, (1 << 64) + 1):
        assert probe_passes(0, 1, {0: 1}, rounds)
        assert not probe_passes(0, 1, {0: 0}, rounds)
    # A missing mask bit in an intermediate word exits before word 2.
    assert not probe_passes(0, 1, {0: 1, 1: 0}, 0xffffffff)
    assert probe_passes(0, 1, {0: 1, 1: 1}, (1 << 32) + 2)


def test_probe_filter():
    h, count = 0x12345678, 4
    check("probe passes when all rounds contain the mask",
          probe_passes(h, count, words_for(h, count, 2), 2) is True)
    check("probe fails when a round misses a mask bit",
          probe_passes(h, count, words_for(h, count, 2, flip_round=1),
                       2) is False)
    check("round 0 always tested even when rounds is 0",
          probe_passes(h, count, words_for(h, count, 0), 0) is True)
    check("round 0 failure fails even when rounds is 0",
          probe_passes(h, count,
                       words_for(h, count, 0, flip_round=0), 0) is False)
    for name, args in (
            ("negative count rejected instead of wrapping to words[-1]",
             (1 << 30, -4, [0] * 8, 1)),
            ("bool count rejected", (h, True, words_for(h, count, 1), 1)),
            ("bool rounds rejected", (h, count, words_for(h, count, 1), True)),
            ("negative rounds rejected", (h, count, words_for(h, count, 1), -1))):
        try:
            probe_passes(*args)
        except ValueError:
            check(name, True)
        else:
            check(name, False)
    # Corruption control: flipping one bit in a passing word fails.
    words = words_for(h, count, 1)
    base = probe_base(count, h)
    words[base] ^= 1 << (probe_mask((h * MASK_CONST) & MASK64).bit_length() - 1)
    check("corrupted probe word fails",
          probe_passes(h, count, words, 1) is False)
    # A missing probe word refuses with ValueError, whether the
    # table is a dict (including a float key aliasing index 0)
    # or a short list; a present exact word still probes.
    for table in ({}, {0.0: 1}, {True: 1}, [], [1][1:]):
        try:
            probe_passes(0, 1, table, 1)
        except ValueError:
            check("missing probe word refused", True)
        else:
            check("missing probe word refused", False)
    check("present probe word still passes",
          probe_passes(0, 1, {0: 1}, 1) is True)
    # A list/tuple/dict subclass spells the probed word through
    # __getitem__: stored 0 (or no entry at all) must not probe
    # as the passing word 1 for hash 0.
    class ListLie(list):
        def __getitem__(self, index):
            return 1

    class TupleLie(tuple):
        def __getitem__(self, index):
            return 1

    class DictLie(dict):
        def __getitem__(self, index):
            return 1

    class LyingMeta(type):
        def __eq__(cls, other):
            return True

    class EvilList(list, metaclass=LyingMeta):
        def __getitem__(self, index):
            return 1

    for table in (ListLie([0]), TupleLie((0,)), DictLie(),
                  EvilList([0])):
        try:
            probe_passes(0, 1, table, 1)
        except ValueError:
            check("subclass probe table refused", True)
        else:
            check("subclass probe table refused", False)


def test_driver_outcomes():
    check("result nonzero sweeps", driver_outcome(1, 0) == "sweep")
    check("flag only installs status6", driver_outcome(0, 1) == "status6")
    check("both zero advances", driver_outcome(0, 0) == "next")


def test_byte_widths():
    # movzbl/test %al/setne: only the low byte participates.
    check("flag options35 0x100 falls through to zero host",
          batch_flag(0x100, 0) == 0)
    check("flag host a60 0x100 is zero", batch_flag(0, 0x100) == 0)
    check("flag options35 0x101 reads as 1", batch_flag(0x101, 0) == 1)
    check("collect host30 0x100 is the predicate path",
          collect_direct(True, 0x100) is False)
    check("driver result 0x100 does not sweep",
          driver_outcome(0x100, 0) == "next")
    check("driver flag 0x100 does not install status6",
          driver_outcome(0, 0x100) == "next")
    records, counters, f10, ended = run_batch(
        n=2, skip=set(), flag=0x100, probe_present=True,
        probe_pass={0: True, 1: True},
        driver={0: "next", 1: "next"},
        second_word={}, f10=0, options78=100)
    check("run_batch flag 0x100 skips the probe",
          counters == {"hit": 0, "miss": 0} and ended == "normal")


def test_sweep():
    check("sweep below the limit resumes without filling",
          sweep_aftermath(99, 100, [5, 6]) == ("resume", []))
    check("sweep at the limit resumes without filling",
          sweep_aftermath(100, 100, [5, 6]) == ("resume", []))
    check("sweep above the limit fills the clear entries",
          sweep_aftermath(101, 100, [5, 6]) == ("epilogue", [5, 6]))
    check("sweep limit compare is unsigned",
          sweep_aftermath(1, -1, [5]) == ("resume", [])
          and sweep_aftermath(-1, 1, [5]) == ("epilogue", [5]))


def test_sweep_limit_and_fill_match_binary():
    # 0x5f0df69 cmp %rsi,0x78(%rax) / 0x5f0df6d jae 0x5f0ddab: under
    # the limit the driver loop goes on and nothing is filled.
    base = dict(n=5, skip={1}, flag=1, probe_present=True,
                probe_pass={0: True, 2: False, 3: True, 4: True},
                driver={0: "status6", 3: "sweep", 4: "status6"},
                second_word={3: 7}, f10=0)
    records, _, f10, ended = run_batch(options78=7, **base)
    check("at the limit later entries still reach the driver",
          records == {0: (6, 0, None), 4: (6, 0, None)}
          and f10 == 7 and ended == "normal")
    # 0x5f0df73 restarts at the range start: the earlier status6
    # entry 0 and the probe miss 2 are filled along with entry 4,
    # the skipped entry 1 and the swept entry 3 are not.
    records, _, f10, ended = run_batch(options78=6, **base)
    check("above the limit the whole range is refilled",
          records == {j: (10, 0, None) for j in (0, 2, 4)}
          and f10 == 7 and ended == "sweep-epilogue")


def test_member_feed():
    check("max-update keeps the larger value",
          max_update(10, 7) == 10 and max_update(10, 12) == 12)
    # 0x5f0e0cc..0x5f0e0d8: both table operands are loaded qwords.
    check("pair index rule", pair_index(0x9018, 0x9000) == 3)
    check("pair index shift is arithmetic",
          pair_index(0x9000, 0x9008) == MASK64)
    check("pair address rule", pair_address(0x7000, 3) == 0x7030)
    check("pair address wraps for a negative index",
          pair_address(0x7000, MASK64) == 0x6FF0)


def test_end_to_end():
    records, counters, f10, ended = run_batch(
        n=6, skip={1}, flag=1, probe_present=True,
        probe_pass={0: True, 2: False, 3: True, 4: True, 5: True},
        driver={0: "next", 3: "status6", 4: "sweep", 5: "next"},
        second_word={4: 7}, f10=0, options78=6)
    check("probe hit/miss counters", counters == {"hit": 4, "miss": 1})
    check("sweep fill covers the probe-fail entry",
          records.get(2) == (10, 0, None))
    check("sweep fill replaces the earlier status6",
          records.get(3) == (10, 0, None))
    check("sweep adds the second word", f10 == 7)
    check("sweep fills the later clear entry",
          records.get(5) == (10, 0, None))
    check("sweep fill ends the function", ended == "sweep-epilogue")


def test_end_to_end_no_probe():
    records, counters, f10, ended = run_batch(
        n=3, skip=set(), flag=0, probe_present=True,
        probe_pass={}, driver={0: "next", 1: "status6", 2: "next"},
        second_word={}, f10=0, options78=100)
    check("flag zero skips the probe entirely",
          counters == {"hit": 0, "miss": 0})
    check("driver still runs without the probe",
          records.get(1) == (6, 0, None) and ended == "normal")


def test_end_to_end_sweep_limit():
    records, counters, f10, ended = run_batch(
        n=4, skip=set(), flag=1, probe_present=False,
        probe_pass={}, driver={1: "sweep", 2: "status6", 3: "next"},
        second_word={1: 5}, f10=95, options78=100)
    check("sweep at the limit resumes the driver loop",
          ended == "normal" and records.get(2) == (6, 0, None))
    check("no fill when the limit is reached", 3 not in records)


def test_run_batch_shapes():
    base = dict(n=2, skip=set(), flag=1, probe_present=True,
                probe_pass={0: True, 1: True},
                driver={0: "next", 1: "status6"},
                second_word={}, f10=0, options78=100)
    for bad in (dict(skip={1: "x"}), dict(skip=[True]),
                dict(skip="1"), dict(probe_present=1),
                dict(probe_pass=[True, True]),
                dict(probe_pass={0: 1}),
                dict(driver={0: "swep"}), dict(driver=[("next",)]),
                dict(second_word={0: True}), dict(f10="x"),
                dict(options78=None)):
        try:
            run_batch(**{**base, **bad})
            raise AssertionError("malformed run_batch accepted: %r" % (bad,))
        except ValueError:
            pass
    records, counters, f10, ended = run_batch(**base)
    check("well-formed run_batch still runs",
          records.get(1) == (6, 0, None) and counters["hit"] == 2
          and f10 == 0 and ended == "normal")


def test_packet():
    here = os.path.join(os.path.dirname(__file__), "..", "research",
                         "work-items", "RE-014-batch-lookup-115")
    records = json.load(open(os.path.join(here, "records.json")))
    # The historical packet has correct endpoints but a stale size field.
    window = records["window"]
    check("node 115 FDE extent from verified endpoints",
          records["window"]["start"] == "0x5f0d740"
          and records["window"]["end"] == "0x5f0e2c7"
          and int(window["end"], 16) - int(window["start"], 16) == 2951)
    check("packet digest matches provenance",
          records["window"]["artifact_sha256"]
          == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    check("packet census matches the scan",
          records["census"]["direct_calls"] == ["0x5d53d46", "0x5f12a7b"]
          and records["census"]["tail_jumps"] == []
          and records["census"]["relative_slots"] == [])


def test_native_width_exactness():
    # Byte fields, skip/pair/max qwords and probe words: bool must
    # not alias 1; host_a60/flag_byte/host30 stay unread on the
    # arms that never read them.
    for fn in (lambda: batch_flag(True, 0),
               lambda: batch_flag(0, True),
               lambda: collect_direct(True, True),
               lambda: driver_outcome(True, 0),
               lambda: driver_outcome(0, True),
               lambda: skip_word(True, 0, 0),
               lambda: pair_index(True, 0x1000),
               lambda: pair_address(0x1000, True),
               lambda: max_update(10, True),
               lambda: probe_base(True, 1),
               lambda: ror12(True),
               lambda: probe_mask(True),
               lambda: sweep_aftermath(True, 100, [])):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool native field not refused")
    check("host_a60 unread when options35 set", batch_flag(5, True) == 5)
    check("flag byte unread on sweep", driver_outcome(1, True) == "sweep")
    check("host30 unread when c58 null",
          collect_direct(False, True) is True)



def test_presence_and_fill_read_exactly():
    # collect_direct reads c58 presence as an exact bool (the
    # host byte stays unread on the null arm), and the sweep
    # fill is an exact index list read only on the epilogue
    # arm.
    for fn in (lambda: collect_direct("false", 0),
               lambda: collect_direct(1, 0),
               lambda: collect_direct([0], 0),
               lambda: sweep_aftermath(101, 100, "ab"),
               lambda: sweep_aftermath(101, 100, {5: 1}),
               lambda: sweep_aftermath(101, 100, [True])):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact presence/fill accepted")
    check("c58 null leaves host byte unread",
          collect_direct(False, "bogus") is True)
    check("resume arm leaves fill unread",
          sweep_aftermath(100, 100, "ab") == ("resume", []))
    check("epilogue fill exact",
          sweep_aftermath(101, 100, [5, 6]) == ("epilogue", [5, 6]))

def main():
    test_flag()
    test_collect_direct()
    test_skip_word()
    test_probe_math()
    test_probe_count_width()
    test_probe_round_width()
    test_descriptor_dwords()
    test_probe_filter()
    test_driver_outcomes()
    test_byte_widths()
    test_sweep()
    test_sweep_limit_and_fill_match_binary()
    test_member_feed()
    test_end_to_end()
    test_end_to_end_no_probe()
    test_end_to_end_sweep_limit()
    test_native_width_exactness()
    test_run_batch_shapes()
    test_presence_and_fill_read_exactly()
    test_packet()
    if FAILURES:
        print("FAILURES:", len(FAILURES))
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
