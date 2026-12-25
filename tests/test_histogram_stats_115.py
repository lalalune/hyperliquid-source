"""Tests for tools/histogram_stats_115.py (node #115 HistogramImpl).

Run directly (pytest is not installed on this VM):
    python3 tests/test_histogram_stats_115.py

Every expected value below is hand-computed from the binary's
constants and control flow (see the RE-001-histogram-stats-
family-115 packet); the only computed inputs are the boundary
list itself, which the generator test pins at spot indices.
"""

import math
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from histogram_stats_115 import (  # noqa: E402
    BOUNDARIES, BUCKET_COUNT, CEILING, FIRST_BOUNDARY, Histogram,
    LengthError, _truncate_boundary, bucket_index, generate_boundaries,
    u64_to_f64,
)

CHECKS = 0
FAILURES = []


def check(name, got, want):
    global CHECKS
    CHECKS += 1
    if got != want:
        FAILURES.append("%s: got %r, want %r" % (name, got, want))


def check_close(name, got, want, tol=1e-12):
    global CHECKS
    CHECKS += 1
    if abs(got - want) > tol:
        FAILURES.append("%s: got %r, want %r" % (name, got, want))


def spread():
    """Histogram with values [1, 2, 6]: buckets 0, 1, 4."""
    hist = Histogram()
    for value in (1, 2, 6):
        hist.add(value)
    return hist


def main():
    # --- boundary generator (0x606bf10) ---
    check("boundary count", BUCKET_COUNT, 109)
    check("buckets end at count field",
          0x28 + BUCKET_COUNT * 8, 0x390)
    check("first boundary", FIRST_BOUNDARY, 1)
    check("last boundary", CEILING, 13000000000000000000)
    check("seed prefix", BOUNDARIES[:12],
          [1, 2, 3, 4, 6, 10, 15, 22, 34, 51, 76, 110])
    check("spot boundaries 12..19", BOUNDARIES[12:20],
          [170, 250, 380, 580, 870, 1300, 1900, 2900])
    check("spot boundary 20", BOUNDARIES[20], 4400)
    check("spot boundary 100", BOUNDARIES[100], 540000000000000000)
    check("boundaries strictly increasing",
          all(b > a for a, b in zip(BOUNDARIES, BOUNDARIES[1:])), True)
    check("generator is deterministic",
          generate_boundaries(), BOUNDARIES)
    # Every generated boundary survives its own rounding step.
    check("rounding is idempotent",
          all(_truncate_boundary(b) == b for b in BOUNDARIES), True)
    check("rounding keeps small values", _truncate_boundary(109), 109)
    check("rounding 115 -> 110", _truncate_boundary(115), 110)
    check("rounding 1099 -> 1090", _truncate_boundary(1099), 1090)
    check("rounding 1234 -> 1200", _truncate_boundary(1234), 1200)
    check("rounding 108000000000000 stays",
          _truncate_boundary(108000000000000), 108000000000000)

    # --- unsigned double conversion (0x606b3c0-style fixup) ---
    check("u64_to_f64(0)", u64_to_f64(0), 0.0)
    check("u64_to_f64(2**63)", u64_to_f64(1 << 63), 9.223372036854776e18)
    check("u64_to_f64(2**64-1)", u64_to_f64((1 << 64) - 1),
          1.8446744073709552e19)

    # --- bucket index (0x606afa0) ---
    for value, want in ((0, 0), (1, 0), (2, 1), (3, 2), (4, 3),
                        (5, 4), (6, 4), (7, 5), (10, 5), (11, 6),
                        (109, 11), (110, 11), (111, 12),
                        (13000000000000000000, 108),
                        ((1 << 64) - 1, 108)):
        check("bucket_index(%d)" % value, bucket_index(value), want)

    # --- empty histogram ---
    empty = Histogram()
    check("empty is_empty", empty.is_empty(), True)
    check("empty min is ceiling", empty.min, CEILING)
    check("empty max", empty.max, 0)
    check("empty count", empty.count, 0)
    check("empty name", empty.name(), "HistogramImpl")
    check("empty average", empty.average(), 0.0)
    check("empty stddev", empty.stddev(), 0.0)
    check("empty median", empty.median(), 0.0)
    check("empty percentile(95)", empty.percentile(95.0), 0.0)
    check("empty render", empty.render(),
          "Count: 0 Average: 0.0000  StdDev: 0.00\n"
          "Min: 0  Median: 0.0000  Max: 0\n"
          "Percentiles: P50: 0.00 P75: 0.00 P99: 0.00 "
          "P99.9: 0.00 P99.99: 0.00\n"
          "------------------------------------------------------\n")

    # --- spread histogram [1, 2, 6] ---
    hist = spread()
    check("spread is_empty", hist.is_empty(), False)
    check("spread min", hist.min, 1)
    check("spread max", hist.max, 6)
    check("spread count", hist.count, 3)
    check("spread sum", hist.sum, 9)
    check("spread sum_sq", hist.sum_sq, 41)
    check("spread buckets", [hist.buckets[i] for i in (0, 1, 4)],
          [1, 1, 1])
    check("spread other buckets zero",
          sum(hist.buckets) - 3, 0)
    check_close("spread average", hist.average(), 3.0)
    check_close("spread stddev", hist.stddev(), 2.160246899469287)
    check("spread median", hist.median(), 1.5)
    check("spread p0 clamps to min", hist.percentile(0.0), 1.0)
    # threshold 0.75 lands in bucket 0 -> 0.75, clamped up to min 1.0.
    check("spread p25 clamps to min", hist.percentile(25.0), 1.0)
    check_close("spread p75", hist.percentile(75.0), 4.5)
    check_close("spread p90", hist.percentile(90.0), 5.4)
    check_close("spread p95", hist.percentile(95.0), 5.7)
    check_close("spread p99", hist.percentile(99.0), 5.94)
    check("spread p100", hist.percentile(100.0), 6.0)
    check("spread p100+ returns max", hist.percentile(150.0), 6.0)
    struct = hist.percentile_struct()
    check("struct p50", struct["p50"], 1.5)
    check_close("struct p95", struct["p95"], 5.7)
    check_close("struct p99", struct["p99"], 5.94)
    check_close("struct average", struct["average"], 3.0)
    check_close("struct stddev", struct["stddev"], 2.160246899469287)
    check("struct p100", struct["p100"], 6.0)
    check("struct count", struct["count"], 3)
    check("struct sum", struct["sum"], 9)
    check("struct min", struct["min"], 1.0)
    check("spread render", hist.render(),
          "Count: 3 Average: 3.0000  StdDev: 2.16\n"
          "Min: 1  Median: 1.5000  Max: 6\n"
          "Percentiles: P50: 1.50 P75: 4.50 P99: 5.94 "
          "P99.9: 5.99 P99.99: 6.00\n"
          "------------------------------------------------------\n"
          "[       0,       1 ]        1  33.333%  33.333% #######\n"
          "(       1,       2 ]        1  33.333%  66.667% #######\n"
          "(       4,       6 ]        1  33.333% 100.000% #######\n")

    # --- single-bucket interpolation (0x606b260) ---
    single = Histogram()
    for _ in range(10):
        single.add(5)
    check("single bucket", single.buckets[4], 10)
    # 4.5 before the clamp, then clamped into [min, max] = [5, 5].
    check("single p25 clamps to min", single.percentile(25.0), 5.0)
    check("single p50", single.percentile(50.0), 5.0)
    check("single p95 clamps to max", single.percentile(95.0), 5.0)
    check("single average", single.average(), 5.0)
    check("single stddev", single.stddev(), 0.0)

    # --- merge (0x606be40 + 0x606b1d0) ---
    other = Histogram()
    for value in (6, 100):
        other.add(value)
    check("merge returns True", hist.merge(other), True)
    check("merged count", hist.count, 5)
    check("merged min", hist.min, 1)
    check("merged max", hist.max, 100)
    check("merged sum", hist.sum, 115)
    check("merged bucket 4", hist.buckets[4], 2)
    check("merged bucket 11", hist.buckets[11], 1)

    class NotAHistogram:
        def name(self):
            return "SomethingElse"

    fresh = spread()
    check("merge rejects other names",
          fresh.merge(NotAHistogram()), False)
    check("rejected merge leaves count", fresh.count, 3)

    # --- corruption controls ---
    corrupt = spread()
    corrupt.count = 0
    check("corrupt count-0 average", corrupt.average(), 0.0)
    check("corrupt count-0 stddev", corrupt.stddev(), 0.0)

    # --- qword field reads after construction ---
    # Every field is u64 storage (inner+0x00..+0x28 buckets), so a
    # value stored post-construction reads back mod 2**64: count
    # 2**64 is the empty histogram the binary's test %rax,%rax
    # sees (0x606b114/0x606b544), not a divisor converting to 0.0.
    wide = spread()
    wide.count = 1 << 64
    check("wide count is_empty", wide.is_empty(), True)
    check("wide count average", wide.average(), 0.0)
    check("wide count stddev", wide.stddev(), 0.0)
    check("wide count struct count", wide.percentile_struct()["count"], 0)
    check("wide count render count line",
          wide.render().splitlines()[0],
          "Count: 0 Average: 0.0000  StdDev: 0.00")
    wide.count = (1 << 64) + 3
    wide.sum = (1 << 64) + 9
    check("wide count+3 average", wide.average(), 3.0)
    check("wide struct count/sum",
          (wide.percentile_struct()["count"],
           wide.percentile_struct()["sum"]), (3, 9))
    wide.min = (1 << 64) + 1
    wide.max = (1 << 64) + 6
    check("wide min/max accessors",
          (wide.min_value(), wide.max_value()), (1, 6))
    check("wide struct min/p100",
          (wide.percentile_struct()["min"],
           wide.percentile_struct()["p100"]), (1.0, 6.0))
    # Record compares against the qword min/max (0x606b15b /
    # 0x606b164): adding 5 must not move a native min of 1 or a
    # native max of 6.
    wide.add(5)
    check("wide add keeps native min/max",
          (wide.min_value(), wide.max_value()), (1, 6))
    # A bucket stored as 2**64 is empty: percentile(0) takes the
    # empty-bucket arm (lower boundary, clamped to min) instead
    # of dividing by a bucket count that converts to 0.0, and the
    # renderer skips the row.
    bucketed = spread()
    bucketed.buckets[0] = 1 << 64
    check("wide bucket percentile(0)", bucketed.percentile(0.0), 1.0)
    check("wide bucket render skips row",
          "18446744073709551616" in bucketed.render(), False)
    # Merge compares both sides at qword width (0x606b1d4 /
    # 0x606b1ec): native other min 2 / max 20 win over dest 10/10.
    dest = Histogram()
    dest.add(10)
    other_wide = Histogram()
    other_wide.add(20)
    other_wide.min = (1 << 64) + 2
    other_wide.max = (1 << 64) + 20
    check("wide merge returns True", dest.merge(other_wide), True)
    check("wide merge min/max", (dest.min_value(), dest.max_value()),
          (2, 20))

    # Native-width exactness: bool/float qword spellings refuse,
    # and a refused add/merge mutates nothing.
    h = Histogram()
    for make in (lambda: h.add(True),
                 lambda: h.add(1.0),
                 lambda: bucket_index(True),
                 lambda: u64_to_f64(1.0),
                 lambda: h.percentile(True)):
        try:
            make()
        except ValueError:
            check("exactness refusal", True, True)
        else:
            check("exactness refusal", False, True)
    check("refused add mutates nothing", h.count, 0)
    dest = Histogram(); dest.add(10)
    other = Histogram(); other.add(20); other.count = True
    try:
        dest.merge(other)
    except ValueError:
        check("bool merge count refused", True, True)
    else:
        check("bool merge count refused", False, True)
    check("refused merge mutates nothing",
          (dest.count, dest.min_value(), dest.max_value()), (1, 10, 10))

    # Bucket-list identity survives add/merge; int percentile is
    # exact; a bool bucket in the destination refuses
    # a merge without mutating it.
    h = Histogram(); ref = h.buckets; h.add(10)
    check("add keeps bucket identity", h.buckets is ref, True)
    other = Histogram(); other.add(20)
    h.merge(other)
    check("merge keeps bucket identity", h.buckets is ref, True)
    check("int percentile exact", h.percentile(50) > 0, True)
    # 0x606b260 has no finiteness check: NaN and +inf thresholds never
    # satisfy comisd/jae (0x606b2a9, 0x606b2f7) and return max, -inf
    # stops at bucket 0 and clamps to min.
    wide = Histogram()
    for sample in (1, 10, 1000):
        wide.add(sample)
    for hist, low, high in ((wide, 1.0, 1000.0), (h, 10.0, 20.0)):
        check("NaN percentile is max", hist.percentile(float("nan")), high)
        check("+inf percentile is max", hist.percentile(float("inf")), high)
        check("-inf percentile is min", hist.percentile(float("-inf")), low)
    # inf * 0.0 is NaN, so an empty histogram walks off to max == 0.
    for pct in ("nan", "inf", "-inf"):
        check("empty non-finite percentile",
              Histogram().percentile(float(pct)), 0.0)
    dest = Histogram(); dest.add(10); dest.buckets[0] = True
    try:
        dest.merge(other)
    except ValueError:
        check("bool dest bucket merge refused", dest.count, 1)
    else:
        check("bool dest bucket merge refused", False, True)

    # A truncated bucket list is not the fixed 109-qword array:
    # add/percentile/render refuse, and a merge against one
    # refuses before min/max/count/sum move (it used to raise
    # IndexError after they had).
    trunc = Histogram(); trunc.add(10); trunc.buckets = trunc.buckets[:4]
    for fn in (lambda: trunc.add(20), lambda: trunc.percentile(50),
               lambda: trunc.render()):
        try:
            fn()
        except ValueError:
            check("truncated buckets refused", True, True)
        else:
            check("truncated buckets refused", False, True)
    dest = Histogram(); dest.add(10)
    try:
        dest.merge(trunc)
    except ValueError:
        check("truncated merge refused unmutated",
              (dest.count, dest.min_value(), dest.max_value()),
              (1, 10, 10))
    else:
        check("truncated merge refused unmutated", False, True)

    # Only the exact bucket list is the fixed array: tuple/dict
    # aliases and a list subclass lying through __len__/__iter__
    # refuse before anything moves (a tuple destination used to
    # merge min/max/count/sum and only then raise TypeError on
    # the bucket store), and an int percentile too wide for a
    # double refuses as ValueError, not OverflowError.
    class LyingBuckets(list):
        def __len__(self):
            return BUCKET_COUNT

        def __iter__(self):
            return iter([7] * BUCKET_COUNT)

    for alias in (lambda h: tuple(h.buckets),
                  lambda h: {i: 0 for i in range(BUCKET_COUNT)},
                  lambda h: LyingBuckets([0] * 3)):
        dest = Histogram(); dest.add(10)
        dest.buckets = alias(dest)
        other = Histogram(); other.add(20)
        for fn in (lambda: dest.add(30),
                   lambda: dest.percentile(50),
                   lambda: dest.render(),
                   lambda: dest.merge(other)):
            try:
                fn()
            except ValueError:
                check("non-exact buckets refused", True, True)
            else:
                check("non-exact buckets refused", False, True)
        check("refused alias merge mutates nothing",
              (dest.count, dest.min_value(), dest.max_value()),
              (1, 10, 10))
    try:
        Histogram().percentile(10 ** 400)
    except ValueError:
        check("oversized int percentile refused", True, True)
    else:
        check("oversized int percentile refused", False, True)

    # A duck-typed/subclass other that merely answers
    # "HistogramImpl" must not feed its fields into the merge;
    # the name-mismatch False arm above stays.
    class DuckHistogram:
        def name(self):
            return "HistogramImpl"
        min = max = count = sum = sum_sq = 0
        buckets = [0] * BUCKET_COUNT
    class SubHistogram(Histogram):
        pass
    for bad_other in (DuckHistogram(), SubHistogram()):
        dest = Histogram(); dest.add(10)
        try:
            dest.merge(bad_other)
        except ValueError:
            check("duck/subclass merge refused", dest.count, 1)
        else:
            check("duck/subclass merge refused", False, True)

    # 0x606ba1f..0x606ba56 / 0x606bb30..0x606bb42:
    # (1) 2**62 <= bar_f < 2**64 exceeds max_size (0x3fffffffffffffff) -> LengthError
    # (2) bar_f >= 2**64 produces cvttsd2si 0x8000000000000000 -> btc $0x3f -> 0 '#'
    bar_ovf = Histogram()
    bar_ovf.count = 1
    bar_ovf.min = 1
    bar_ovf.max = 1
    bar_ovf.sum = 1
    bar_ovf.sum_sq = 1
    bar_ovf.buckets[0] = 1 << 58  # bar_f = 5 * 2**60 > 0x3fffffffffffffff
    try:
        bar_ovf.render()
    except LengthError as exc:
        check("oversized render hash bar raises _M_replace_aux LengthError",
              str(exc), "basic_string::_M_replace_aux")
    else:
        check("oversized render hash bar raises _M_replace_aux LengthError",
              False, True)
    bar_ovf.buckets[0] = (1 << 64) - 1  # bar_f >= 2**64 -> btc(indefinite) == 0
    rendered_indef = bar_ovf.render()
    check("bar_f >= 2**64 renders 0 '#' via cvttsd2si+btc without OOM",
          rendered_indef.splitlines()[-1].endswith(" "), True)

    # merge_entry.txt 0x606be85 compares Name() via strcmp@plt (C-string NUL).
    class NulNameFake:
        def name(self):
            return "HistogramImpl\x00extra"

    h_nul = Histogram()
    try:
        h_nul.merge(NulNameFake())
    except ValueError:
        check("merge treats NUL-terminated HistogramImpl name as matching via strcmp",
              True, True)
    else:
        check("merge treats NUL-terminated HistogramImpl name as matching via strcmp",
              False, True)

    print("%d checks, %d failed" % (CHECKS, len(FAILURES)))
    for failure in FAILURES:
        print("FAIL: " + failure)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
