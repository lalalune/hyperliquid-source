"""Tests for the node #115 memtable iterator seek gate model.

pytest-style file; pytest is not installed on this VM, so it runs
under plain python3 via the __main__ runner below.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from memtable_iterator_seek_gate_115 import (  # noqa: E402
    KNOWN_FN,
    chain_gate,
    chain_slice_lens,
    mask_bits,
    probe,
    probe_base,
    probe_len,
    ror12,
    seek_gate,
)

HERE = os.path.dirname(os.path.abspath(__file__))
PACKET = os.path.join(
    HERE, "..", "research", "work-items",
    "RE-014-memtable-iterator-seek-gate-115")
OTHER = 0x5F00000


def test_probe_len_and_chain_slices():
    assert probe_len(100, 12) == 80
    assert chain_slice_lens(80) == [80, 72, 64, 56]


def test_probe_base_and_mask():
    assert probe_base(7, 0x12345678) == (7 * 0x12345678) >> 32
    # count/hash32 are dwords: values past 2**32 wrap before the imul.
    assert probe_base(7 + (1 << 32), 0x12345678) == probe_base(7, 0x12345678)
    assert probe_base(7, 0x12345678 + (1 << 32)) == probe_base(7, 0x12345678)
    assert probe_base(-1, 0x12345678) == 305419895
    assert mask_bits(0xC0FFEE) == (0xC0FFEE & 63, (0xC0FFEE >> 6) & 63)
    assert ror12(0x1000) == 1
    h = 0xABCDEF1234567890
    assert ror12(h) == ((h >> 12) | ((h << 52) & ((1 << 64) - 1)))


def test_probe_round_zero_always():
    # rounds=0 still tests round 0: a word missing a mask bit misses.
    h32 = 0x12345678
    h = (h32 * 0x9E3779B97F4A7C13) & ((1 << 64) - 1)
    b0, b1 = mask_bits(h)
    words = {0: 0}
    assert probe(words, 0, 0, h32) is False
    words[0] = (1 << b0) | (1 << b1)
    assert probe(words, 0, 0, h32) is True
    # rounds is a dword: 2**32+1 runs one round, so the failing
    # round-1 word is never tested; hash32 wraps the same way.
    words[1] = 0
    assert probe(words, 0, (1 << 32) + 1, h32) is True
    assert probe(words, 0, 2, h32) is False
    assert probe(words, 0, 1, h32 + (1 << 32)) is True


def test_probe_base_reads_at_dword_width():
    # base is the dword index probe_base returns, XORed with the
    # dword round counter: a wide spelling wraps to index 0 and
    # -1 reads index 0xffffffff instead of aliasing words[-1].
    h32 = 0x12345678
    h = (h32 * 0x9E3779B97F4A7C13) & ((1 << 64) - 1)
    b0, b1 = mask_bits(h)
    word = (1 << b0) | (1 << b1)
    assert probe({0: word}, 1 << 32, 1, h32) is True
    try:
        probe({-1: word}, -1, 1, h32)
    except KeyError:
        pass
    else:
        raise AssertionError("base -1 aliased words[-1]")


def test_probe_words_must_be_exact_dict():
    # words is the sparse index->qword map: a list/tuple indexes by
    # position, and a dict subclass can spell a hit through
    # __getitem__ for an index it does not hold.
    h32 = 0x12345678
    h = (h32 * 0x9E3779B97F4A7C13) & ((1 << 64) - 1)
    b0, b1 = mask_bits(h)
    word = (1 << b0) | (1 << b1)

    class LyingDict(dict):
        def __getitem__(self, index):
            return word

    for bad in (LyingDict(), [word], (word,)):
        try:
            probe(bad, 0, 1, h32)
        except ValueError:
            pass
        else:
            raise AssertionError("non-exact words not refused: %r"
                                 % (bad,))
    assert probe({0: word}, 0, 1, h32) is True


def test_probe_rotation_across_rounds():
    # Round 0 passes but round 1 fails only after the ror-12 rotation.
    h32 = 0x0BADF00D
    h0 = (h32 * 0x9E3779B97F4A7C13) & ((1 << 64) - 1)
    h1 = ror12(h0)
    b0, b1 = mask_bits(h0)
    c0, c1 = mask_bits(h1)
    words = {0: (1 << b0) | (1 << b1), 1: (1 << c0)}  # round 1 lacks c1
    assert probe(words, 0, 2, h32) is False
    words[1] = (1 << c0) | (1 << c1)
    assert probe(words, 0, 2, h32) is True


def test_chain_gate_known_skip_and_call():
    levels = [(KNOWN_FN, None), (KNOWN_FN, None),
              (KNOWN_FN, None), (OTHER, True)]
    assert chain_gate(levels) == "probe"
    levels = [(KNOWN_FN, None), (OTHER, False),
              (KNOWN_FN, None), (OTHER, True)]
    assert chain_gate(levels) == "inner"
    levels = [(OTHER, True), (KNOWN_FN, None),
              (KNOWN_FN, None), (OTHER, True)]
    assert chain_gate(levels) == "probe"


def test_chain_gate_levels_and_predicate_are_exact():
    # A truthy "false" predicate took the probe arm, a float
    # spelling of KNOWN_FN skipped its level, and a short
    # all-known chain fell off the end into AssertionError.
    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)

    known = (KNOWN_FN, None)
    expect_raises(lambda: chain_gate([(OTHER, "false")] + [known] * 3),
                  "truthy predicate did not raise")
    expect_raises(lambda: chain_gate([(OTHER, 1)] + [known] * 3),
                  "int predicate did not raise")
    expect_raises(lambda: chain_gate([(float(KNOWN_FN), True),
                                      (OTHER, False)] + [known] * 2),
                  "float virtual did not raise")
    expect_raises(lambda: chain_gate([known] * 3),
                  "short chain did not raise")
    expect_raises(lambda: chain_gate([known] * 5),
                  "long chain did not raise")
    expect_raises(lambda: chain_gate((level for level in [known] * 4)),
                  "generator levels did not raise")
    expect_raises(lambda: chain_gate(["ab"] * 4),
                  "string levels did not raise")
    # Skipped predicates stay unread and genuine chains are
    # unchanged, tuple levels included.
    assert chain_gate((known, known, known, (OTHER, True))) == "probe"
    assert chain_gate([(OTHER, False)] + [known] * 3) == "inner"


def test_seek_gate_null_table_and_predicate_false():
    out = seek_gate(None, 0, 100, [], {}, 0, 0, 0, 0, 0, 0, True)
    assert out[0] == "inner" and out[1] is True and out[2] == {}
    levels = [(KNOWN_FN, None), (OTHER, False),
              (KNOWN_FN, None), (OTHER, True)]
    out = seek_gate(object(), 0, 100, levels, {}, 0, 0, 0, 2, 0, 0, False)
    assert out[0] == "inner" and out[1] is False
    assert out[2] == {0x140: 1}


def test_seek_gate_probe_hit_and_miss_counters():
    h32 = 0x12345678
    h = (h32 * 0x9E3779B97F4A7C13) & ((1 << 64) - 1)
    b0, b1 = mask_bits(h)
    base = probe_base(5, h32)
    levels = [(KNOWN_FN, None), (KNOWN_FN, None),
              (KNOWN_FN, None), (OTHER, True)]
    words = {base: (1 << b0) | (1 << b1)}
    out = seek_gate(object(), 0, 100, levels, words, 5, 1, h32,
                    2, 0, 0, True)
    assert out[0] == "inner" and out[2] == {0x140: 1, 0x200: 1}
    words = {base: 0}
    out = seek_gate(object(), 0, 100, levels, words, 5, 1, h32,
                    2, 0, 0, True)
    assert out[0] == "miss" and out[1] is False
    assert out[2] == {0x140: 1, 0x208: 1}


def test_seek_gate_perf_gating_and_timer():
    levels = [(KNOWN_FN, None), (KNOWN_FN, None),
              (KNOWN_FN, None), (OTHER, True)]
    # perf byte 1: no counters, no timer even with a start value.
    out = seek_gate(None, 0, 100, levels, {}, 0, 0, 0, 1, 500, 900, True)
    assert out[2] == {} and out[3] is None
    # perf byte 3 with a start value: timer elapsed added.
    out = seek_gate(None, 0, 100, levels, {}, 0, 0, 0, 3, 500, 900, True)
    assert out[2] == {0x140: 1} and out[3] == 400
    # perf byte 3 with a zero start value: no timer add.
    out = seek_gate(None, 0, 100, levels, {}, 0, 0, 0, 3, 0, 900, True)
    assert out[3] is None


def test_seek_gate_perf_byte_read_at_native_width():
    # Native gates are unsigned byte compares (cmpb $0x1 / cmpb $0x2
    # with ja/jbe in the packet window), so only the low byte of
    # perf_byte may decide the counters and the timer.
    levels = [(KNOWN_FN, None), (KNOWN_FN, None),
              (KNOWN_FN, None), (OTHER, True)]
    # 0x100 / 0x101 read as bytes 0 / 1: no counters, no timer.
    for perf in (0x100, 0x101, -256):
        out = seek_gate(None, 0, 100, levels, {}, 0, 0, 0,
                        perf, 500, 900, True)
        assert out[2] == {} and out[3] is None, hex(perf)
    # 0x102 reads as byte 2: entry counter, still no timer.
    out = seek_gate(None, 0, 100, levels, {}, 0, 0, 0,
                    0x102, 500, 900, True)
    assert out[2] == {0x140: 1} and out[3] is None
    # 0x103 and -1 (byte 0xff) read above 2: counter and timer.
    for perf in (0x103, -1):
        out = seek_gate(None, 0, 100, levels, {}, 0, 0, 0,
                        perf, 500, 900, True)
        assert out[2] == {0x140: 1} and out[3] == 400, hex(perf)
    # The miss counter gate reads the same byte: 0x100 adds nothing,
    # 0x102 adds the entry and miss counters.
    h32 = 0x12345678
    base = probe_base(5, h32)
    out = seek_gate(object(), 0, 100, levels, {base: 0}, 5, 1, h32,
                    0x100, 0, 0, True)
    assert out[0] == "miss" and out[2] == {}
    out = seek_gate(object(), 0, 100, levels, {base: 0}, 5, 1, h32,
                    0x102, 0, 0, True)
    assert out[0] == "miss" and out[2] == {0x140: 1, 0x208: 1}


def test_packet_checks():
    records = json.load(open(os.path.join(PACKET, "records.json")))
    assert records["window"]["start"] == "0x5f08c40"
    assert records["window"]["end"] == "0x5f09047"
    assert records["window"]["size_bytes"] == 1031
    assert records["window"]["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["census"]["direct_calls"] == []
    assert records["census"]["tail_jumps"] == []
    assert records["census"]["relative_slots"] == ["0x64cc670"]
    assert records["census"]["qword_hits_file_offsets"] == ["0x10c060"]
    for name in ("window-5f08c40.objdump.txt",
                 "timer-5f05950.objdump.txt"):
        path = os.path.join(PACKET, name)
        assert os.path.getsize(path) > 0
        assert "endbr64" in open(path).read() or "timer" in name



def test_native_width_exactness():
    # Lengths/count/hash/rounds/words/perf/timer are native
    # fields: bool/float spellings must not alias 1.
    for fn in (lambda: probe_len(True, 0),
               lambda: probe_len(100, True),
               lambda: chain_slice_lens(True),
               lambda: probe_base(True, 1),
               lambda: probe_base(1, True),
               lambda: mask_bits(True),
               lambda: ror12(1.0),
               lambda: probe({0: True}, 0, 1, 1),
               lambda: probe({0: 0}, True, 1, 1),
               lambda: probe({0: 0}, 0, True, 1),
               lambda: seek_gate(None, 0, 100, [], {}, 0, 0, 0,
                                 True, 0, 0, True),
               lambda: seek_gate(None, 0, 100, [], {}, 0, 0, 0,
                                 3, True, 900, True),
               lambda: seek_gate(None, 0, 100, [], {}, 0, 0, 0,
                                 3, 500, True, True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("non-exact seek field not refused")
    # Timer values stay unread at/below the perf-byte gate, and
    # probe fields stay unread on the null-table arm.
    out = seek_gate(None, 0, 100, [], {}, True, True, True,
                    1, True, True, True)
    assert out[0] == "inner" and out[3] is None


def test_seek_gate_inner_valid_must_be_bool():
    # inner_valid is the bool the inner seek leaves in the ready
    # flag, like the chain predicate: a truthy "false" must not
    # become the ready result on any inner arm (null table,
    # chain-inner, probe hit). The miss arm runs no inner seek,
    # so its inner_valid stays unread.
    levels = [(KNOWN_FN, None), (KNOWN_FN, None),
              (KNOWN_FN, None), (OTHER, True)]
    h32 = 0x12345678
    h = (h32 * 0x9E3779B97F4A7C13) & ((1 << 64) - 1)
    b0, b1 = mask_bits(h)
    base = probe_base(5, h32)
    hit = {base: (1 << b0) | (1 << b1)}
    for bad in ("false", 1, 0, None, []):
        for fn in (lambda b=bad: seek_gate(
                       None, 0, 100, [], {}, 0, 0, 0, 0, 0, 0, b),
                   lambda b=bad: seek_gate(
                       object(), 0, 100,
                       [(OTHER, False)] + [(KNOWN_FN, None)] * 3,
                       {}, 0, 0, 0, 0, 0, 0, b),
                   lambda b=bad: seek_gate(
                       object(), 0, 100, levels, hit, 5, 1, h32,
                       0, 0, 0, b)):
            try:
                fn()
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "non-bool inner_valid not refused: %r" % (bad,))
    out = seek_gate(object(), 0, 100, levels, {base: 0}, 5, 1, h32,
                    0, 0, 0, "unread")
    assert out[0] == "miss" and out[1] is False
    out = seek_gate(None, 0, 100, [], {}, 0, 0, 0, 0, 0, 0, True)
    assert out[1] is True


TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_")]


if __name__ == "__main__":
    for fn in TESTS:
        fn()
    print("all %d model tests passed" % len(TESTS))
