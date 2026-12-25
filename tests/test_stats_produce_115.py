"""Model tests for the node #115 statistics produce path
(RE-001-stats-produce-115).

Run directly (pytest is not installed on this VM):
    python3 tests/test_stats_produce_115.py

Every expectation is grounded in the pinned excerpts:
ticker sums from 0x6070430, the snprintf formats at
0x44fd60 / 0x9609a0, the percentile struct layout from
0x606bce0, the stats-emit gate from 0x5d52020, the
shared_ptr copy from 0x5d35c00 and the copy site in
0x5d57770.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from stats_produce_115 import (
    LengthError,
    histogram_data,
    histogram_delete_check,
    histogram_line,
    shared_ptr_copy,
    stats_copy_site,
    stats_emit,
    statistics_to_string,
    ticker_line,
    ticker_sum,
)

CHECKS = 0
FAILED = 0


def check(name, got, want):
    global CHECKS, FAILED
    CHECKS += 1
    if got != want:
        FAILED += 1
        print("FAIL %s: got %r want %r" % (name, got, want))


def main():
    # --- ticker_sum (0x6070430): sum over 2**bits shards ---
    check("sum-1shard", ticker_sum([{5: 7}], 0, 5), 7)
    check("sum-4shards", ticker_sum([{5: 1}, {5: 2}, {5: 3}, {5: 4}], 2, 5), 10)
    check("sum-missing", ticker_sum([{5: 1}, {}, {5: 3}, {}], 2, 5), 4)
    check("sum-other-ticker", ticker_sum([{5: 9, 6: 4}], 0, 6), 4)
    check("sum-zero", ticker_sum([{}, {}], 1, 0), 0)
    check("sum-u64-wrap", ticker_sum([{0: 0xFFFFFFFFFFFFFFFF}, {0: 1}], 1, 0), 0)
    check("sum-8shards", ticker_sum([{3: 10}] * 8, 3, 3), 80)

    # --- ticker_line: "%s COUNT : %lu\\n" at 0x44fd60 ---
    check("ticker-line", ticker_line("rocksdb.db.get.micros", 42),
          "rocksdb.db.get.micros COUNT : 42\n")
    check("ticker-line-zero", ticker_line("x", 0), "x COUNT : 0\n")
    check("ticker-line-big", ticker_line("x", 18446744073709551615),
          "x COUNT : 18446744073709551615\n")

    # --- histogram_line: "%s P50 : %f P95 : %f P99 : %f P100 : %f
    #     COUNT : %lu SUM : %lu\\n" at 0x9609a0 ---
    data = histogram_data(10.0, 20.0, 30.0, 15.5, 5.25, 40.0, 7, 123, 1.0)
    check("hist-line", histogram_line("rocksdb.db.write.micros", data),
          "rocksdb.db.write.micros P50 : 10.000000 P95 : 20.000000 "
          "P99 : 30.000000 P100 : 40.000000 COUNT : 7 SUM : 123\n")
    # average/stddev/min are computed but NOT printed by the format.
    data2 = histogram_data(1.0, 2.0, 3.0, 999.0, 888.0, 4.0, 5, 6, 777.0)
    check("hist-line-unprinted", histogram_line("h", data2),
          "h P50 : 1.000000 P95 : 2.000000 P99 : 3.000000 "
          "P100 : 4.000000 COUNT : 5 SUM : 6\n")
    # %f rounding: 1/3 -> 0.333333, 2/3 -> 0.666667.
    data3 = histogram_data(1.0 / 3.0, 2.0 / 3.0, 0.1, 0.0, 0.0, 1.0, 0, 0, 0.0)
    check("hist-line-rounding", histogram_line("h", data3),
          "h P50 : 0.333333 P95 : 0.666667 P99 : 0.100000 "
          "P100 : 1.000000 COUNT : 0 SUM : 0\n")
    check("hist-data-fields", (data["average"], data["stddev"], data["min"]),
          (15.5, 5.25, 1.0))

    # --- statistics_to_string: tickers first, then histograms,
    #     mutex bracketing, empty vectors -> empty string ---
    out, trace = statistics_to_string(
        [("tick.a", 0, [{0: 3}, {0: 4}]), ("tick.b", 1, [{1: 5}, {}])],
        [("hist.a", 2, [{}, {}],
          lambda t, s: histogram_data(1.0, 2.0, 3.0, 0.0, 0.0, 4.0, 9, 10, 0.0))],
        1)
    check("tostring-order", out,
          "tick.a COUNT : 7\ntick.b COUNT : 5\n"
          "hist.a P50 : 1.000000 P95 : 2.000000 P99 : 3.000000 "
          "P100 : 4.000000 COUNT : 9 SUM : 10\n")
    check("tostring-trace", trace, ["lock:+0x38", "unlock:+0x38"])
    out2, _ = statistics_to_string([], [], 0)
    check("tostring-empty", out2, "")

    # --- stats_emit (0x5d52020): null producer emits nothing ---
    check("emit-null", stats_emit(None), None)
    check("emit-ok", stats_emit("tick.a COUNT : 7\n"),
          "[db/db_impl/db_impl.cc:774] STATISTICS:\n tick.a COUNT : 7\n")

    # --- shared_ptr_copy (0x5d35c00): bump use count by one ---
    ctrl = {"use_count": 1}
    dst = {"ptr": 0, "control": None}
    check("sp-copy-count", shared_ptr_copy(dst, {"ptr": 0x1234, "control": ctrl}), 2)
    check("sp-copy-dst", (dst["ptr"], dst["control"] is ctrl), (0x1234, True))
    check("sp-copy-null", shared_ptr_copy({"ptr": 0, "control": None},
                                           {"ptr": 0x99, "control": None}), None)
    ctrl2 = {"use_count": 41}
    shared_ptr_copy({"ptr": 0, "control": None}, {"ptr": 1, "control": ctrl2})
    check("sp-copy-bump", ctrl2["use_count"], 42)

    # --- stats_copy_site (0x5d57770 0x5d58249..0x5d5828c) ---
    ctrl3 = {"use_count": 5}
    src = {0x2A0: 0x1111, 0x2A8: 0x2222, 0x2B0: 0x1,
           0x2B8: 0xABCD, 0x2C0: ctrl3}
    dst = {}
    check("site-use", stats_copy_site(dst, src), 6)
    check("site-fields", (dst[0x530], dst[0x538], dst[0x540]), (0x1111, 0x2222, 1))
    check("site-shared", (dst[0x548], dst[0x550] is ctrl3), (0xABCD, True))
    check("site-bool-mask", stats_copy_site(
        {}, {0x2A0: 0, 0x2A8: 0, 0x2B0: 0x1FF, 0x2B8: 0, 0x2C0: None}), None)

    # --- histogram_delete_check: slot 1 vs GOT 0x64ed2f0 ---
    check("delete-direct", histogram_delete_check(0x5D8B3B0), "direct")
    check("delete-virtual", histogram_delete_check(0x5D89570), "virtual")
    check("delete-other", histogram_delete_check(0x0), "virtual")

    # --- native-width exactness ---
    for make in (lambda: ticker_sum([{1: True}], 0, 1),
                 lambda: ticker_sum([{1: 1}], True, 1),
                 lambda: ticker_sum([{1: 1}], 0, True),
                 lambda: ticker_line("x", 1.0),
                 lambda: histogram_data(True, 0, 0, 0, 0, 0, 0, 0, 0),
                 lambda: histogram_data(0, 0, 0, 0, 0, 0, True, 0, 0),
                 lambda: histogram_delete_check(True)):
        try:
            make()
            check("exactness-refusal", False, True)
        except ValueError:
            check("exactness-refusal", True, True)
    dst = {"ptr": "old", "control": "old"}
    ctrl = {"use_count": True}
    try:
        shared_ptr_copy(dst, {"ptr": 1, "control": ctrl})
        check("use-count-refusal", False, True)
    except ValueError:
        check("use-count-refusal", dst, {"ptr": "old", "control": "old"})
    check("use-count-dword-wrap",
          shared_ptr_copy({}, {"ptr": 1,
                               "control": {"use_count": 0xFFFFFFFF}}), 0)
    dst = {}
    try:
        stats_copy_site(dst, {0x2A0: 0, 0x2A8: 0, 0x2B0: True,
                              0x2B8: 0, 0x2C0: None})
        check("copy-site-refusal", False, True)
    except ValueError:
        check("copy-site-refusal", dst, {})

    # Dict keys are native slots too: bool/float keys must not
    # alias the exact ticker / offset key.
    for make in (lambda: ticker_sum([{True: 7}], 0, 1),
                 lambda: ticker_sum([{1.0: 7}], 0, 1)):
        try:
            make()
            check("ticker-key-refusal", False, True)
        except ValueError:
            check("ticker-key-refusal", True, True)
    dst = {}
    try:
        stats_copy_site(dst, {672.0: 0, 680.0: 0, 688.0: 0,
                              696.0: 0, 704.0: None})
        check("offset-key-refusal", False, True)
    except ValueError:
        check("offset-key-refusal", dst, {})

    # Exact histogram key set: extra/non-string keys and a dict
    # subclass refuse; the unprinted fields may stay absent.
    good = histogram_data(1.0, 2.0, 3.0, 0.0, 0.0, 4.0, 5, 6, 0.0)

    class LyingDict(dict):
        pass

    for bad in (dict(good, extra=1), LyingDict(good),
                {**good, 1: 2}):
        try:
            histogram_line("h", bad)
            check("histogram-key-refusal", False, True)
        except ValueError:
            check("histogram-key-refusal", True, True)
    printed_only = {k: good[k] for k in
                    ("p50", "p95", "p99", "p100", "count", "sum")}
    check("histogram-printed-only",
          histogram_line("h", printed_only), histogram_line("h", good))

    # shared_ptr_copy records/pointer are exact too: bool/float/
    # str pointers, foreign or str-subclass keys, dict subclasses
    # and a non-dict control refuse before dst changes; a wide
    # pointer wraps at qword width.
    class KeyStr(str):
        pass

    for bad_src in ({"ptr": True, "control": None},
                    {"ptr": 1.0, "control": None},
                    {"ptr": "0x1234", "control": None},
                    {"ptr": 1, "control": None, "extra": 9},
                    {KeyStr("ptr"): 1, "control": None},
                    LyingDict(ptr=1, control=None),
                    {"ptr": 1, "control": []},
                    {"ptr": 1, "control": LyingDict(use_count=1)},
                    {"ptr": 1, "control": {"use_count": 1, "extra": 9}}):
        dst = {"ptr": "old", "control": "old"}
        try:
            shared_ptr_copy(dst, bad_src)
            check("sp-copy-exact-refusal", False, True)
        except ValueError:
            check("sp-copy-exact-refusal", dst,
                  {"ptr": "old", "control": "old"})
    for bad_dst in (LyingDict(), {"ptr": 0, "extra": 9}):
        try:
            shared_ptr_copy(bad_dst, {"ptr": 1, "control": None})
            check("sp-copy-dst-refusal", False, True)
        except ValueError:
            check("sp-copy-dst-refusal", True, True)
    dst = {}
    check("sp-copy-ptr-qword-wrap",
          shared_ptr_copy(dst, {"ptr": (1 << 64) + 5, "control": None}),
          None)
    check("sp-copy-ptr-wrapped", dst["ptr"], 5)

    # --- 200-byte snprintf buffer gates (0x60708ad..0x60708cb,
    #     0x6070937..0x607097d) and 32-bit ticker id (0x6070434) ---
    # Ticker line truncates to 199 chars (0xc8 - 1) via snprintf(buf, 200).
    long_ticker = "t" * 210
    got_tline = ticker_line(long_ticker, 7)
    check("ticker-line-trunc-199", (len(got_tline), got_tline),
          (199, (long_ticker + " COUNT : 7\n")[:199]))
    # Histogram line at exactly 199 bytes is emitted; >= 200 bytes is
    # omitted by 0x6070978: cmp $0xc7,%eax; ja 0x60709ac.
    hdata = histogram_data(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0, 0, 0.0)
    suffix_len = len(histogram_line("", hdata))
    name_199 = "h" * (199 - suffix_len)
    name_200 = "h" * (200 - suffix_len)
    check("hist-line-keep-199", len(histogram_line(name_199, hdata)), 199)
    check("hist-line-omit-200", histogram_line(name_200, hdata), "")
    out_200, _ = statistics_to_string(
        [(long_ticker, 0, [{0: 7}])],
        [(name_199, 0, [{}], lambda t, s: hdata),
         (name_200, 1, [{}], lambda t, s: hdata)],
        0)
    check("tostring-200-gates", out_200,
          (long_ticker + " COUNT : 7\n")[:199] + histogram_line(name_199, hdata))
    # 0x6070434: mov %esi,%esi zero-extends uint32_t ticker id.
    check("sum-ticker-u32", ticker_sum([{5: 7}], 0, (1 << 32) + 5), 7)
    check("sum-ticker-key-u32", ticker_sum([{(1 << 32) + 5: 9}], 0, 5), 9)
    check("sum-ticker-neg-u32", ticker_sum([{0xFFFFFFFF: 11}], 0, -1), 11)

    # Multibyte UTF-8 names count bytes, not Python chars, against 0xc7 (199).
    mb_ticker = "a" + "\u00e9" * 100  # 101 chars, 201 UTF-8 bytes
    got_mb_tline = ticker_line(mb_ticker, 7)
    check("ticker-line-utf8-bytes-199",
          (len(got_mb_tline.encode("utf-8")), got_mb_tline),
          (199, "a" + "\u00e9" * 99))
    mb_split = "\u00e9" * 150  # 150 chars, 300 UTF-8 bytes (splits at byte 199)
    got_mb_split = ticker_line(mb_split, 7)
    check("ticker-line-utf8-split-199",
          got_mb_split.encode("utf-8", errors="surrogateescape"),
          (mb_split + " COUNT : 7\n").encode("utf-8")[:199])
    # Histogram line with multibyte name (<199 chars) crossing 199/200 UTF-8 bytes.
    rem = 199 - suffix_len
    mb_h199 = ("a" if rem % 2 else "") + "\u00e9" * (rem // 2)
    mb_h200 = mb_h199 + "b"
    check("hist-line-utf8-keep-199",
          len(histogram_line(mb_h199, hdata).encode("utf-8")), 199)
    check("hist-line-utf8-omit-200", histogram_line(mb_h200, hdata), "")
    # 0x607046e..0x6070471: shl %cl,%rax masks shard_bits mod 64 (0x3f).
    check("sum-shard-bits-mod64", ticker_sum([{5: 13}], 64, 5), 13)

    # Negative-sign NaN formats as "-nan" under glibc snprintf (0x6070971),
    # which is 1 byte longer than "nan" and can cross the 0xc7 (199) gate.
    import math
    neg_nan = math.copysign(float("nan"), -1.0)
    pos_nan = math.copysign(float("nan"), 1.0)
    h_neg = histogram_data(neg_nan, pos_nan, 0.0, 0.0, 0.0, 0.0, 0, 0, 0.0)
    check("hist-line-neg-nan", histogram_line("h", h_neg),
          "h P50 : -nan P95 : nan P99 : 0.000000 P100 : 0.000000 COUNT : 0 SUM : 0\n")
    neg_suffix = len(histogram_line("", h_neg))
    check("hist-line-neg-nan-199", len(histogram_line("h" * (199 - neg_suffix), h_neg)), 199)
    check("hist-line-neg-nan-200-omit", histogram_line("h" * (200 - neg_suffix), h_neg), "")

    # stats_copy_site validates control shape before mutating dst[0x530..0x540].
    for bad_ctrl in (42, [], {}, LyingDict(use_count=1), {"use_count": 1, "extra": 9}):
        dst_atom = {}
        try:
            stats_copy_site(dst_atom, {0x2A0: 1, 0x2A8: 2, 0x2B0: 3, 0x2B8: 4, 0x2C0: bad_ctrl})
            check("site-ctrl-atomic-refusal", False, True)
        except ValueError:
            check("site-ctrl-atomic-refusal", dst_atom, {})

    # 0x60708c3 / 0x6070971 / 0x5d52078 pass C strings (%s), which stop at NUL.
    check("ticker-line-nul", ticker_line("tick\x00ignored", 9),
          "tick COUNT : 9\n")
    h_nul = histogram_data(1.0, 2.0, 3.0, 0.0, 0.0, 4.0, 5, 6, 0.0)
    check("hist-line-nul-under-cap",
          histogram_line("h\x00" + "x" * 250, h_nul),
          histogram_line("h", h_nul))
    check("emit-nul", stats_emit("abc\x00tail", file="f.cc\x00extra"),
          "[f.cc:774] STATISTICS:\n abc")

    # 0x5d52041 (stats_emit) and 0x5d35c0a (shared_ptr_copy): zero pointer qwords are null
    for z in (0, 1 << 64):
        check("emit-zero-qword-%r" % (z,), stats_emit(z), None)
        dst_z = {"ptr": 1, "control": {"use_count": 9}}
        use_z = shared_ptr_copy(dst_z, {"ptr": 0x100, "control": z})
        check("copy-zero-ctrl-%r" % (z,), (use_z, dst_z), (None, {"ptr": 0x100, "control": None}))
        site_dst = {}
        site_use = stats_copy_site(site_dst, {
            0x2A0: 1, 0x2A8: 2, 0x2B0: 1, 0x2B8: 0x200, 0x2C0: z,
        })
        check("site-zero-ctrl-%r" % (z,), (site_use, site_dst[0x548], site_dst[0x550]),
              (None, 0x200, None))
    # bool False must not alias a null control pointer qword
    try:
        shared_ptr_copy({}, {"ptr": 0x100, "control": False})
        check("copy-bool-ctrl-refused", False, True)
    except ValueError:
        check("copy-bool-ctrl-refused", True, True)
    try:
        stats_copy_site({}, {0x2A0: 1, 0x2A8: 2, 0x2B0: 1, 0x2B8: 0x200, 0x2C0: False})
        check("site-bool-ctrl-refused", False, True)
    except ValueError:
        check("site-bool-ctrl-refused", True, True)

    print("%d checks, %d failed" % (CHECKS, FAILED))
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
