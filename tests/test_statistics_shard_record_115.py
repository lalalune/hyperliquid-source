"""Tests for the StatisticsImpl shard-record model (node #115).

Run directly: python3 tests/test_statistics_shard_record_115.py
Each check exercises the behaviour end to end: the CPUID picker
and the per-thread seed pick a shard, and the record slots land the
value in that shard (or forward it to the delegate), honouring the
level gates exactly as the excerpts show.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import statistics_shard_record_115 as m  # noqa: E402

CHECKS = []


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    if not cond:
        print("FAIL:", name)


class Delegate:
    """A mock delegate Statistics: records what its slots receive."""

    def __init__(self, level=3, exponent=3):
        self.inner = m.StatisticsImpl(level=level, exponent=exponent)
        self.ticker_forwards = []
        self.histogram_forwards = []

    def record_ticker(self, ticker_id, value, cpu_count, seed):
        self.ticker_forwards.append((ticker_id, value))
        return self.inner.record_ticker(ticker_id, value, cpu_count, seed)

    def record_histogram(self, hist_id, value, cpu_count, seed):
        self.histogram_forwards.append((hist_id, value))
        return self.inner.record_histogram(hist_id, value, cpu_count, seed)


def test_picker():
    check("picker: max leaf 0 -> -1", m.cpuid_logical_count(0, 0) == -1)
    check("picker: leaf1 ebx 0x01000000 -> 1",
          m.cpuid_logical_count(6, 0x01000000) == 1)
    check("picker: leaf1 ebx 0x08000000 -> 8",
          m.cpuid_logical_count(6, 0x08000000) == 8)
    check("picker: leaf1 ebx 0x10000000 -> 16",
          m.cpuid_logical_count(0x80000000, 0x10000000) == 16)
    check("picker: leaf1 ebx low bits ignored",
          m.cpuid_logical_count(6, 0x04FFFFFF) == 4)


def test_shard_pick():
    check("pick: cpu 8 exp 3 -> 0", m.pick_shard(8, 3) == 0)
    check("pick: cpu 9 exp 3 -> 1", m.pick_shard(9, 3) == 1)
    check("pick: cpu 17 exp 4 -> 1", m.pick_shard(17, 4) == 1)
    check("pick: cpu 0x100 exp 3 -> 0", m.pick_shard(0x100, 3) == 0)
    check("pick: seed 0x41a7 exp 3 -> 7",
          m.pick_shard(0x41A7, 3) == 7)


def test_seed():
    check("mersenne: step(1) == 0x41a7", m.mersenne_step(1) == 0x41A7)
    check("mersenne: small seeds are plain products",
          m.mersenne_step(100) == 100 * 0x41A7)
    check("mersenne: step(0x7fffffff) == 0x7fffffff (true 0 is kept "
          "as 0x7fffffff by the fold)",
          m.mersenne_step(0x7FFFFFFF) == 0x7FFFFFFF)
    check("mersenne: result stays in [0, 0x7fffffff]",
          all(0 <= m.mersenne_step(s) <= 0x7FFFFFFF
              for s in (1, 12345, 0x12345678, 0x7FFFFFFE)))
    seed = m.ThreadSeed(b"\x01\x02\x03\x04\x05\x06\x07\x08")
    first = seed.pointer()
    check("seed: cached on repeat", seed.pointer() == first)
    check("seed: nonzero 31-bit", 0 < first <= 0x7FFFFFFF)
    seed2 = m.ThreadSeed(b"\x01\x02\x03\x04\x05\x06\x07\x08")
    check("seed: same thread bytes give the same seed",
          seed2.pointer() == first)
    seed3 = m.ThreadSeed(b"\x08\x07\x06\x05\x04\x03\x02\x01")
    check("seed: different thread bytes differ",
          seed3.pointer() != first)


def test_ticker_record():
    seed = m.ThreadSeed(b"\x11" * 8)
    stats = m.StatisticsImpl(level=3, exponent=3)
    check("ticker: cpu 8 records into shard 0",
          stats.record_ticker(5, 10, 8, seed) is True
          and stats.shards[0].tickers[5] == 10)
    check("ticker: second record accumulates",
          stats.record_ticker(5, 10, 8, seed) is True
          and stats.shards[0].tickers[5] == 20)
    check("ticker: cpu 9 records into shard 1",
          stats.record_ticker(5, 7, 9, seed) is True
          and stats.shards[1].tickers[5] == 7)
    check("ticker: id 0xb1 (177) is the last recorded id",
          stats.record_ticker(0xB1, 3, 8, seed) is True
          and stats.shards[0].tickers[0xB1] == 3)
    check("ticker: id 0xb2 (178) is rejected",
          stats.record_ticker(0xB2, 3, 8, seed) is False
          and stats.shards[0].tickers[0xB1] == 3)
    off = m.StatisticsImpl(level=0, exponent=3)
    check("ticker: level 0 records nothing",
          off.record_ticker(5, 10, 8, seed) is False
          and all(t == 0 for s in off.shards for t in s.tickers))
    check("ticker: level 0 does not forward",
          _ticker_forward_level0(seed) is False)


def _ticker_forward_level0(seed):
    delegate = Delegate()
    off = m.StatisticsImpl(level=0, exponent=3, delegate=delegate)
    off.record_ticker(5, 10, 8, seed)
    return bool(delegate.ticker_forwards)


def test_ticker_delegate():
    seed = m.ThreadSeed(b"\x22" * 8)
    delegate = Delegate()
    stats = m.StatisticsImpl(level=3, exponent=3, delegate=delegate)
    stats.record_ticker(9, 4, 8, seed)
    check("ticker: delegate receives the forward",
          delegate.ticker_forwards == [(9, 4)])
    check("ticker: delegate records it in its own shard 0",
          delegate.inner.shards[0].tickers[9] == 4)
    check("ticker: local shard also has it",
          stats.shards[0].tickers[9] == 4)


def test_histogram_record():
    seed = m.ThreadSeed(b"\x33" * 8)
    stats = m.StatisticsImpl(level=3, exponent=3)
    check("histogram: cpu 8 records into shard 0 record 3",
          stats.record_histogram(3, 100, 8, seed) is True
          and stats.shards[0].records[3].count == 1
          and stats.shards[0].records[3].sum == 100)
    stats.record_histogram(3, 200, 8, seed)
    rec = stats.shards[0].records[3]
    check("histogram: second sample accumulates",
          rec.count == 2 and rec.sum == 300 and rec.min == 100
          and rec.max == 200)
    check("histogram: cpu 10 records into shard 2",
          stats.record_histogram(3, 50, 10, seed) is True
          and stats.shards[2].records[3].count == 1)
    low = m.StatisticsImpl(level=1, exponent=3)
    check("histogram: level 1 records nothing",
          low.record_histogram(3, 100, 8, seed) is False
          and low.shards[0].records[3].count == 0)
    zero = m.StatisticsImpl(level=0, exponent=3)
    check("histogram: level 0 records nothing",
          zero.record_histogram(3, 100, 8, seed) is False)


def test_histogram_delegate():
    seed = m.ThreadSeed(b"\x44" * 8)
    delegate = Delegate()
    stats = m.StatisticsImpl(level=3, exponent=3, delegate=delegate)
    stats.record_histogram(0x33, 10, 8, seed)
    check("histogram: id 0x33 is forwarded",
          delegate.histogram_forwards == [(0x33, 10)])
    stats.record_histogram(0x34, 10, 8, seed)
    check("histogram: id 0x34 is recorded locally but not forwarded",
          delegate.histogram_forwards == [(0x33, 10)]
          and stats.shards[0].records[0x34].count == 1)
    check("histogram: delegate recorded id 0x33 in its own shard",
          delegate.inner.shards[0].records[0x33].count == 1)


def test_histogram_wrapper():
    seed = m.ThreadSeed(b"\x55" * 8)
    stats = m.StatisticsImpl(level=3, exponent=3)
    check("wrapper: canonical slot runs the canonical body",
          stats.record_histogram_entry(3, 100, 8, seed) is True
          and stats.shards[0].records[3].count == 1)

    seen = []

    def override(stats_obj, hist_id, value, cpu_count, seed_obj):
        seen.append((hist_id, value))
        return "override"

    stats2 = m.StatisticsImpl(level=0, exponent=3)
    stats2.slot_d8 = override
    check("wrapper: override is called even at level 0",
          stats2.record_histogram_entry(3, 100, 8, seed) == "override"
          and seen == [(3, 100)])
    check("wrapper: override bypasses the canonical body",
          stats2.shards[0].records[3].count == 0)


def test_seed_fallback():
    # Picker unavailable (returns -1): the seed advances once per
    # record call and picks the shard.
    seed = m.ThreadSeed(b"\x66" * 8)
    before = seed.pointer()
    stats = m.StatisticsImpl(level=3, exponent=3)
    expect = m.mersenne_step(before)
    stats.record_ticker(1, 5, -1, seed)
    check("fallback: seed advanced by one mersenne step",
          seed.pointer() == expect)
    check("fallback: shard is the new seed masked by exp 3",
          stats.shards[expect & 7].tickers[1] == 5)
    expect2 = m.mersenne_step(expect)
    stats.record_histogram(2, 9, -1, seed)
    check("fallback: second call advances the seed again",
          seed.pointer() == expect2)
    check("fallback: histogram lands in the re-picked shard",
          stats.shards[expect2 & 7].records[2].count == 1)
    # The delegate's own pick advances the seed a second time.
    delegate = Delegate()
    stats2 = m.StatisticsImpl(level=3, exponent=3, delegate=delegate)
    seed2 = m.ThreadSeed(b"\x77" * 8)
    s0 = seed2.pointer()
    stats2.record_ticker(1, 5, -1, seed2)
    check("fallback: delegate pick advances the seed twice total",
          seed2.pointer() == m.mersenne_step(m.mersenne_step(s0)))


def test_boundaries():
    check("boundaries: 109 entries", len(m.BOUNDARIES) == 109)
    check("boundaries: first three are 1, 2, 3",
          m.BOUNDARIES[:3] == [1, 2, 3])
    check("boundaries: last is 13000000000000000000",
          m.BOUNDARIES[-1] == 13000000000000000000)
    check("bucket: value 100 lands in the 110 bucket",
          m.bucket_index(100) == m.BOUNDARIES.index(110))
    check("bucket: value 1 lands in bucket 0",
          m.bucket_index(1) == 0)


def test_exactness_hardening():
    seed = m.ThreadSeed(b"\x33" * 8)
    stats = m.StatisticsImpl(level=3, exponent=3)
    for make in (lambda: m.cpuid_logical_count(True, 0),
                 lambda: m.pick_shard(1, True),
                 lambda: m.pick_shard(1, 64),
                 lambda: m.mersenne_step(1.0),
                 lambda: m.ThreadSeed(b"short"),
                 lambda: seed.store(True),
                 lambda: m.Histogram().record(True),
                 lambda: m.Histogram().percentile(float("nan")),
                 lambda: stats.record_ticker(5, True, 8, seed),
                 lambda: stats.record_histogram(53, 1, 8, seed),
                 lambda: stats.record_histogram(-1, 1, 8, seed)):
        try:
            make()
        except ValueError:
            check("non-exact spelling refused", True)
        else:
            check("non-exact spelling refused", False)
    check("negative ticker id wraps past the gate",
          stats.record_ticker(-1, 1, 8, seed) is False)
    check("leaf1 unread when max leaf 0",
          m.cpuid_logical_count(0, "unread") == -1)
    check("negative hist id leaves seed unadvanced",
          seed.pointer() == m.ThreadSeed(b"\x33" * 8).pointer())
    # A bool stored counter/record refuses before the seed moves
    # on the negative-cpu arm; mutated exponent refuses too.
    for corrupt in ("ticker", "record", "exponent"):
        stats2 = m.StatisticsImpl(level=3, exponent=3)
        seed2 = m.ThreadSeed(b"\x33" * 8)
        before = seed2.pointer()
        if corrupt == "ticker":
            for shard in stats2.shards:
                shard.tickers[5] = True
            call = lambda: stats2.record_ticker(5, 1, -1, seed2)
        elif corrupt == "record":
            for shard in stats2.shards:
                shard.records[3].count = True
            call = lambda: stats2.record_histogram(3, 1, -1, seed2)
        else:
            stats2.exponent = True
            call = lambda: stats2.record_ticker(5, 1, -1, seed2)
        try:
            call()
        except ValueError:
            check("stored %s refuses, seed unadvanced" % corrupt,
                  seed2.pointer() == before)
        else:
            check("stored %s refuses, seed unadvanced" % corrupt, False)


def test_percentile_clamps_to_recorded_range():
    # One recorded value: every percentile is that value. The raw
    # bucket interpolation sits below it at p0 (the bucket's lower
    # boundary) and above it at p100 (the upper boundary); the
    # 0x606b260 helper clamps to [min, max].
    h = m.Histogram()
    h.record(100)
    for p in (0, 50, 100):
        check("percentile clamp single %s" % p, h.percentile(p) == 100.0)
    # Past-the-end (bucket total below the threshold through a
    # mutated count) returns max, not the boundary ceiling.
    h.count = 10
    check("percentile past end is max", h.percentile(100) == 100.0)
    # An empty histogram still reads 0.0.
    check("percentile empty", m.Histogram().percentile(50) == 0.0)


def main():
    test_picker()
    test_shard_pick()
    test_seed()
    test_ticker_record()
    test_ticker_delegate()
    test_histogram_record()
    test_histogram_delegate()
    test_histogram_wrapper()
    test_seed_fallback()
    test_boundaries()
    test_exactness_hardening()
    test_percentile_clamps_to_recorded_range()
    failed = [n for n, ok in CHECKS if not ok]
    # A multi-dimensional (or 0-d) C-contiguous memoryview must
    # refuse: cast("B") would flatten it into a byte string
    # nobody supplied flat.
    import statistics_shard_record_115 as _mod
    _flat = bytes(range(64))
    for _view in (memoryview(_flat).cast('B', shape=[8, 8]),
                  memoryview(_flat).cast('B', shape=[64, 1]),
                  memoryview(b'a').cast('B', shape=[])):
        try:
            _mod._bytes(_view, 'buffer')
        except ValueError:
            check('multi-dimensional memoryview refused', True)
        else:
            check('multi-dimensional memoryview refused', False)
    check('plain 1-D memoryview still reads', _mod._bytes(memoryview(_flat), 'buffer') == _flat)
    check('wide-format 1-D memoryview still reads', _mod._bytes(memoryview(b'abcd').cast('H'), 'buffer') == b'abcd')
    class _LyingBytes(bytes):
        def __bytes__(self):
            return b"\x01" + b"\x00" * 15
    class _LyingBytearray(bytearray):
        def __bytes__(self):
            return b"\x01" + b"\x00" * 15
    for _bad in (_LyingBytes(b"\x00" * 16), _LyingBytearray(16)):
        try:
            m.ThreadSeed(_bad)
        except ValueError:
            check('buffer subclass spelling refused', True)
        else:
            check('buffer subclass spelling refused', False)
    check('exact bytearray still reads', m.ThreadSeed(bytearray(8)).pointer() == m.ThreadSeed(bytes(8)).pointer())


    # Histogram shared init 0x606b020 + record 0x606b130 (record.txt 0x606b15b..0x606b16b):
    # min starts at BOUNDARIES[-1] (13000000000000000000), max at 0; unsigned cmp %rax,%rbx; jb updates min.
    h_ceil = m.Histogram()
    check("empty Histogram min initialized to BOUNDARIES[-1] and max to 0",
          h_ceil.min == m.BOUNDARIES[-1] and h_ceil.max == 0)
    h_ceil.record((1 << 64) - 1)
    check("recording above ceiling keeps min at BOUNDARIES[-1] (0x606b15b..0x606b162)",
          h_ceil.min == m.BOUNDARIES[-1] and h_ceil.max == (1 << 64) - 1)
    h_zero = m.Histogram()
    h_zero.record(0)
    check("recording 0 updates min to 0 and keeps max at 0 (0x606b164..0x606b16b)",
          h_zero.min == 0 and h_zero.max == 0)

    # 32-bit shl %cl,%edx; lea -1(%rdx),%eax; and %esi,%eax (0x606fbd2..0x606fbde)
    check("pick_shard exp=32 wraps shift mod 32 -> 0",
          m.pick_shard(0xDEADBEEF, 32) == 0)
    check("pick_shard exp=33 wraps shift mod 32 -> bit 0",
          m.pick_shard(0xDEADBEEF, 33) == 1)
    check("pick_shard exp=31 masks low 31 bits of u32",
          m.pick_shard(0xFFFFFFFF, 31) == 0x7FFFFFFF)

    # 0x606ffd6 / 0x606ffe1 / 0x6070078: override tail-dispatch passes
    # hist_id at 32-bit dword width and value at 64-bit qword width.
    got = []
    seed_ov = m.ThreadSeed(b"\x01" * 8)
    stats_ov = m.StatisticsImpl(level=0, exponent=2)
    stats_ov.slot_d8 = lambda s, h, v, c, sd: got.append((h, v)) or "ov"
    check("override masks hist_id dword and value qword",
          stats_ov.record_histogram_entry((1 << 32) | 7, -1, 8, seed_ov) == "ov"
          and got == [(7, (1 << 64) - 1)])
    for bad_h in (True, 1.5, "7"):
        try:
            stats_ov.record_histogram_entry(bad_h, 10, 8, seed_ov)
            check("override refuses bad hist_id %r" % (bad_h,), False)
        except ValueError:
            check("override refuses bad hist_id %r" % (bad_h,), True)
    for bad_v in (True, 1.5, "10"):
        try:
            stats_ov.record_histogram_entry(3, bad_v, 8, seed_ov)
            check("override refuses bad value %r" % (bad_v,), False)
        except ValueError:
            check("override refuses bad value %r" % (bad_v,), True)

    from statistics_shard_record_115 import StatisticsImpl as _StatisticsImpl
    for _np in (0, 1 << 64):
        _st = _StatisticsImpl(level=3, exponent=3, delegate=_np)
        check("record_ticker treats zero qword delegate as null",
              _st.record_ticker(1, 7, cpu_count=2, seed=0) is True)
        check("record_histogram treats zero qword delegate as null",
              _st.record_histogram(1, 42, cpu_count=2, seed=0) is True)

    # Recount here: the checks above run after the first count.
    failed = [n for n, ok in CHECKS if not ok]
    print("checks: %d passed, %d failed" % (len(CHECKS) - len(failed),
                                            len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
