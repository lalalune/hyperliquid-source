"""Tests for the node #115 memtable iterator seek loop model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_memtable_iterator_seek_loop_115.py

Native steps are traced in RE-014-memtable-iterator-seek-loop-115/.
The prefix input guards apply only to this Python model.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from memtable_iterator_seek_loop_115 import (
    MemtableIteratorSeekLoop,
    mask_bits,
    parse_length_prefix,
    probe_base,
    probe_passes,
    ror12,
)

MASK64 = (1 << 64) - 1
MASK_CONST = 0x9E3779B97F4A7C13


def entry(user_key, trailer):
    """One inner entry buffer: 1-byte length prefix + key + trailer."""
    body = user_key + trailer.to_bytes(8, "little")
    assert len(body) < 0x80
    return bytes([len(body)]) + body


def target(user_key, trailer):
    return user_key + trailer.to_bytes(8, "little")


def check(name, cond):
    if not cond:
        raise AssertionError(name)
    print("ok:", name)


def test_probe_math():
    # Base index: (count * hash32) >> 32.
    check("probe base", probe_base(100, 0x12345678) == (100 * 0x12345678) >> 32)
    # Mask bits of a value and of its ror12 rotation.
    h = 0x1122334455667788
    check("mask bits", mask_bits(h) == (h & 63, (h >> 6) & 63))
    check("ror12", ror12(h) == ((h >> 12) | ((h << 52) & MASK64)) & MASK64)
    # All-ones table always hits; a word missing one mask bit misses.
    h32 = 0xAABBCCDD
    hh = (h32 * MASK_CONST) & MASK64
    b0, b1 = mask_bits(hh)
    words = [(1 << 64) - 1] * 8
    check("probe all-ones hit", probe_passes(words, 8, 3, h32))
    bad = list(words)
    bad[probe_base(8, h32) & 7] &= ~(1 << b0)
    check("probe missing bit miss", not probe_passes(bad, 8, 3, h32))
    # Round 0 is always tested even when rounds is 0.
    check("probe rounds-0 hit", probe_passes(words, 8, 0, h32))
    check("probe rounds-0 miss", not probe_passes(bad, 8, 0, h32))
    # Rotation across rounds: round-0 word passes, round-1 word must
    # carry the rotated mask bits or the probe misses.
    h1 = ror12(hh)
    c0, c1 = mask_bits(h1)
    base = probe_base(8, h32)
    words2 = [0] * 8
    words2[base] = (1 << b0) | (1 << b1)
    words2[base ^ 1] = (1 << c0) | (1 << c1)
    check("probe rotation hit", probe_passes(words2, 8, 2, h32))
    words2[base ^ 1] &= ~(1 << c1)
    check("probe rotation miss", not probe_passes(words2, 8, 2, h32))
    # Corruption control: clearing one mask bit from the round-0 word
    # flips a hit to a miss.
    words3 = [0] * 8
    words3[base] = (1 << b0) | (1 << b1)
    corrupted = list(words3)
    corrupted[base] &= ~(1 << b0)
    check("probe corruption control",
          probe_passes(words3, 8, 1, h32)
          and not probe_passes(corrupted, 8, 1, h32))
    # count/hash32/rounds are dwords: values past 2**32 wrap before
    # the imul, the mask multiply and the unsigned rounds compare.
    check("probe base count dword",
          probe_base(8 + (1 << 32), h32) == probe_base(8, h32))
    check("probe base hash dword",
          probe_base(8, h32 + (1 << 32)) == probe_base(8, h32))
    check("probe base negative count dword",
          probe_base(-1, 0x12345678) == 305419895)
    check("probe hash dword miss",
          not probe_passes(corrupted, 8, 1, h32 + (1 << 32)))
    words4 = list(words)
    words4[base ^ 1] = 0
    check("probe rounds dword",
          probe_passes(words4, 8, (1 << 32) + 1, h32)
          and not probe_passes(words4, 8, 2, h32))

    # Exact native-width types: bool/int-subclass scalars and words
    # (and a non-list/tuple table) refuse instead of aliasing 1,
    # while genuine dword/qword wrapping above stays unchanged.
    class _IntSubclass(int):
        pass

    class _ListSubclass(list):
        pass

    def _refuses(fn):
        try:
            fn()
        except ValueError:
            return True
        return False

    check("probe exact types refuse", all([
        _refuses(lambda: ror12(True)),
        _refuses(lambda: ror12(_IntSubclass(1))),
        _refuses(lambda: mask_bits(True)),
        _refuses(lambda: probe_base(True, h32)),
        _refuses(lambda: probe_base(8, _IntSubclass(h32))),
        _refuses(lambda: probe_passes(words, 8, True, h32)),
        _refuses(lambda: probe_passes(words, 8, 1, True)),
        _refuses(lambda: probe_passes(
            [_IntSubclass(MASK64)] * 8, 8, 1, h32)),
        _refuses(lambda: probe_passes(_ListSubclass(words), 8, 1, h32)),
        _refuses(lambda: probe_passes("x" * 8, 8, 1, h32)),
    ]))


def test_length_prefix():
    check("prefix 1-byte", parse_length_prefix(bytes([5]) + b"abcde") == (5, 1))
    # Varint: 0x80 0x01 decodes to 128, slice starts at offset 2.
    check("prefix varint", parse_length_prefix(bytes([0x80, 0x01]) + b"x" * 128)
          == (128, 2))
    # Fifth-byte bits above bit 31 wrap out of the dword result.
    check("prefix varint dword wrap",
          parse_length_prefix(bytes([0xFF, 0xFF, 0xFF, 0xFF, 0x7F]))
          == (0xFFFFFFFF, 5))
    check("prefix varint dword wrap high bits only",
          parse_length_prefix(bytes([0x80, 0x80, 0x80, 0x80, 0x10]))
          == (0, 5))
    # The fifth shift is 28 at 0x61bd529. Exercise all terminating bytes.
    prefix = bytes([0x89, 0x80, 0x80, 0x80])
    check("all 128 terminating fifth bytes preserve only bits 28..31",
          all(parse_length_prefix(prefix + bytes([last])) == (9 | ((last & 15) << 28), 5)
              for last in range(128)))


def test_wrapped_prefix_reaches_trailer_compare():
    # 2**32 + 9 becomes a one-byte key plus an eight-byte trailer.
    # An unbounded length would include the trailer in the key and stop early.
    raw = bytes([0x89, 0x80, 0x80, 0x80, 0x10]) + target(b"a", 4)
    entries = [raw, entry(b"a", 7)]
    result = MemtableIteratorSeekLoop(entries, target(b"a", 5)).run()
    check("wrapped length advances past the lower trailer", result.entry == 1)


def test_prefix_model_guards():
    # Empty or short Python input has no native buffer-length counterpart.
    # A sixth byte cannot terminate a prefix within the native five-byte limit.
    for buf in (b"", b"\x80", b"\x80" * 4, b"\x80" * 5, b"\x80" * 5 + b"\x01", b"\x80" * 6):
        try:
            parse_length_prefix(buf)
        except ValueError:
            continue
        raise AssertionError(f"expected Python input guard for {buf!r}")
    print("ok: Python prefix input guards")


def test_stop_on_equal_entry():
    entries = [entry(b"ccc", 1), entry(b"bbb", 1), entry(b"aaa", 1)]
    it = MemtableIteratorSeekLoop(entries, target(b"bbb", 1))
    res = it.run()
    check("stop at equal user key, equal trailer", res.entry == 1)
    check("ready after stop", res.ready is True)


def test_trailer_check():
    # Equal user key: entry trailer below target advances, else stops.
    entries = [entry(b"bbb", 1), entry(b"bbb", 9)]
    it = MemtableIteratorSeekLoop(entries, target(b"bbb", 5))
    res = it.run()
    check("trailer below advances", res.entry == 1)
    it = MemtableIteratorSeekLoop(entries, target(b"bbb", 0))
    res = it.run()
    check("trailer above stops", res.entry == 0)


def test_compare_operand_order_and_width():
    # 0x5f09420 passes the target slice in rsi and 0x5f09424 the
    # current slice in rdx; 0x5f09436/0x5f09490 advance only when
    # that compare is negative, i.e. the target is below the entry.
    entries = [entry(b"ddd", 1), entry(b"bbb", 1), entry(b"aaa", 1)]
    res = MemtableIteratorSeekLoop(entries, target(b"ccc", 1)).run()
    check("advance past greater, stop on smaller", res.entry == 1)
    seen = []

    def compare(a, b):
        seen.append((a, b))
        return -1 if a < b else int(a > b)

    res = MemtableIteratorSeekLoop(entries, target(b"ccc", 1),
                                   comparator=compare).run()
    check("comparator gets (target, current)",
          seen == [(b"ccc", b"ddd"), (b"ccc", b"bbb")] and res.entry == 1)
    # The result is read as a signed dword (test %eax,%eax; jns).
    one = [entry(b"aaa", 9), entry(b"aaa", 9)]
    for raw, want, label in (
            (0xFFFFFFFF, None, "eax all-ones advances"),
            (0x80000000, None, "eax sign bit advances"),
            (1 << 32, 0, "bits above eax read as equal"),
            (0x7FFFFFFF, 0, "eax positive stops")):
        res = MemtableIteratorSeekLoop(
            one, target(b"aaa", 1), comparator=lambda a, b: raw).run()
        check(label, res.entry == want)


def test_probe_miss_and_skip():
    entries = [entry(b"aaa", 1)]
    words = [0] * 8
    it = MemtableIteratorSeekLoop(entries, target(b"aaa", 1),
                                  table=(words, 8, 2), perf_level=2,
                                  hash_fn=lambda n: 0x12345678)
    res = it.run()
    check("probe miss ready False", res.ready is False)
    check("probe miss no inner seek", "inner-seek" not in res.calls)
    check("probe miss perf", 0x208 in res.perf_events)
    # Null table skips the probe entirely.
    it = MemtableIteratorSeekLoop(entries, target(b"aaa", 1))
    res = it.run()
    check("probe skipped, inner seek runs", "inner-seek" in res.calls)


def test_reader_report_and_initial_quirk():
    # Advance path with a failing reader: installs code, reports, and
    # the fill gate then returns (known predicate, code still set).
    entries = [entry(b"ccc", 1), entry(b"bbb", 1)]
    it = MemtableIteratorSeekLoop(
        entries, target(b"bbb", 1), width=16,
        reader=lambda buf, w: 7)
    res = it.run()
    check("reader fail reports", res.reports == [(3, "check-detail")])
    check("reader fail stops at entry", res.entry == 1)
    # Reader success on the advance path: no report, seek continues.
    it = MemtableIteratorSeekLoop(
        entries, target(b"bbb", 1), width=16,
        reader=lambda buf, w: 0)
    res = it.run()
    check("reader ok no report", res.reports == [])
    check("reader ok stops at entry", res.entry == 1)
    # The code is tested through its low byte (0x5f09581, 0x5f09383).
    res = MemtableIteratorSeekLoop(
        entries, target(b"bbb", 1), width=16,
        reader=lambda buf, w: 0x100).run()
    check("zero low code byte is ok", res.reports == [] and res.entry == 1)


def test_status_copy_detail_and_reposition():
    entries = [entry(b"aaa", 1)]

    def install(code, detail):
        def refresh(state):
            state.code, state.detail = code, detail
        return refresh

    # The copied detail is freed exactly when non-null, on both arms.
    for code, detail in ((7, None), (7, "d"), (0, None), (0, "d")):
        res = MemtableIteratorSeekLoop(
            entries, target(b"aaa", 1), inner_start=1,
            refresh=install(code, detail)).run()
        check("copy detail free code=%d detail=%r" % (code, detail),
              ("free-copy-detail" in res.calls) == (detail is not None))
    # A code with a zero low byte is ok (cmpb at 0x5f09316).
    res = MemtableIteratorSeekLoop(
        entries, target(b"aaa", 1), refresh=install(0x100, None)).run()
    check("zero low byte needs no status copy",
          "status-copy" not in res.calls and res.entry == 0)

    # 0x5f09353 stores the inner valid result after the +0x50 virtual.
    def reposition(state):
        state.pos = 0

    res = MemtableIteratorSeekLoop(
        entries, target(b"aaa", 1), inner_start=1,
        reposition=reposition).run()
    check("reposition reloads ready", res.ready is True and res.entry == 0)


def test_unknown_predicate_polarity():
    # Unknown predicate False on the first gate -> status copy runs,
    # then the fill gate calls it a second time (True -> fill).
    calls = {"n": 0}

    def pred():
        calls["n"] += 1
        return calls["n"] >= 2

    entries = [entry(b"aaa", 1)]
    it = MemtableIteratorSeekLoop(entries, target(b"aaa", 1),
                                  known_predicate=False, predicate=pred)
    res = it.run()
    check("unknown False -> status copy", "status-copy" in res.calls)
    check("unknown predicate called twice", calls["n"] == 2)
    check("unknown polarity stops at entry", res.entry == 0)
    # Unknown predicate True on the first gate -> no status copy.
    it = MemtableIteratorSeekLoop(entries, target(b"aaa", 1),
                                  known_predicate=False,
                                  predicate=lambda: True)
    res = it.run()
    check("unknown True -> no status copy", "status-copy" not in res.calls)


def test_perf_events():
    entries = [entry(b"aaa", 1)]
    it = MemtableIteratorSeekLoop(entries, target(b"aaa", 1), perf_level=3,
                                  acquire=lambda t: "timer")
    res = it.run()
    check("perf entry + fill counters",
          0x140 in res.perf_events and 0x0 in res.perf_events)
    check("perf timer destroyed", "timer-destroy" in res.calls)
    # A zero start is unset (cmpq $0x0 at 0x5f0944b and 0x5f09753), and
    # a zero +0x28 table pointer skips the probe (0x5f0911b).
    for null in (None, 0, 1 << 64):
        for start in (0, 1):
            res = MemtableIteratorSeekLoop(
                entries, target(b"aaa", 1), perf_level=3,
                inner_start=start, table=null,
                acquire=lambda t: null).run()
            check("zero timer start is not destroyed",
                  "timer-destroy" not in res.calls
                  and "inner-seek" in res.calls)
        res = MemtableIteratorSeekLoop(
            entries, target(b"aaa", 1), perf_level=3,
            table=([0] * 8, 8, 1), acquire=lambda t: null).run()
        check("zero timer start on a probe miss",
              res.ready is False and "timer-destroy" not in res.calls)


def test_packet_checks():
    here = os.path.join(os.path.dirname(__file__), "..", "research",
                        "work-items", "RE-014-memtable-iterator-seek-loop-115")
    import json
    records = json.load(open(os.path.join(here, "records.json")))
    check("records window start", records["window"]["start"] == "0x5f09050")
    check("records window end", records["window"]["end"] == "0x5f09850")
    check("records window size", records["window"]["size_bytes"] == 2048)
    check("records digest",
          records["window"]["artifact_sha256"]
          == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    excerpt = open(os.path.join(here, "window-5f09050.objdump.txt")).read()
    lines = excerpt.splitlines()
    check("excerpt window entry",
          any("5f09050" in ln and "endbr64" in ln for ln in lines))
    check("excerpt has report call", "5fceda0" in excerpt)
    check("excerpt has reader call", "5f07670" in excerpt)
    check("records no mnemonic list",
          "mnemonics" not in json.dumps(records)
          and "instructions" not in records)



def test_tampered_pinned_constants_2015():
    # MASK64=0 zeroed ror12; MASK32=0 zeroed the probe base; a
    # rebound MASK_CONST moved every probe position; a deleted
    # MASK64 crashed raw. The short length-prefix arm reads no
    # mask and stays unread.
    import memtable_iterator_seek_loop_115 as subject
    saved = (subject.MASK64, subject.MASK32, subject.MASK_CONST)

    def refused(call, label):
        try:
            call()
        except ValueError:
            return
        raise AssertionError(label)

    try:
        subject.MASK64 = 0
        refused(lambda: ror12(1), "tampered MASK64 accepted")
        subject.MASK64 = saved[0]
        subject.MASK32 = 0
        refused(lambda: probe_base(0xFFFFFFFF, 0xFFFFFFFF),
                "tampered MASK32 accepted")
        check("short prefix unread mask",
              parse_length_prefix(bytes([3, 1, 2, 3])) == (3, 1))
        subject.MASK32 = saved[1]
        subject.MASK_CONST = 1
        refused(lambda: probe_passes([~0], 8, 1, 1),
                "tampered MASK_CONST accepted")
        subject.MASK_CONST = saved[2]
        del subject.MASK64
        refused(lambda: mask_bits(1), "deleted MASK64 accepted")
    finally:
        subject.MASK64, subject.MASK32, subject.MASK_CONST = saved
    check("ror12 intact", ror12(1) == (1 << 52))
    check("probe_base intact",
          probe_base(0xFFFFFFFF, 0xFFFFFFFF) == 0xFFFFFFFE)


def main():
    test_probe_math()
    test_length_prefix()
    test_wrapped_prefix_reaches_trailer_compare()
    test_prefix_model_guards()
    test_stop_on_equal_entry()
    test_trailer_check()
    test_compare_operand_order_and_width()
    test_probe_miss_and_skip()
    test_reader_report_and_initial_quirk()
    test_status_copy_detail_and_reposition()
    test_unknown_predicate_polarity()
    test_perf_events()
    test_packet_checks()
    test_tampered_pinned_constants_2015()
    print("ALL MODEL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
