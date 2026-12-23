"""Tests for tools/chain_histogram_snapshot_115.py.

Every expectation is target-grounded: the constants and rules come
from research/work-items/RE-001-chain-histogram-snapshot-115/
records.json and, for the HistogramImpl rules, from open PR #3371.
Run from the repository root: python3 tests/test_chain_histogram_snapshot_115.py
"""

import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from chain_histogram_snapshot_115 import (
    Arena, BOUNDARIES, ChainNode, FakeLogger, HashLinkListRep, Histogram,
    Index38, LogGate, ThreadSeed, advance_seed, bucket_index,
    generate_boundaries, mersenne_step, normalize_block_size,
    rebuild_and_report,
)

PASSED = 0
FAILED = 0


def check(name, cond):
    global PASSED, FAILED
    if cond:
        PASSED += 1
    else:
        FAILED += 1
        print("FAILED:", name)


# --- size normalizer (0x605cfa0) -------------------------------------------
check("normalizer 0 -> 0x1000", normalize_block_size(0) == 0x1000)
check("normalizer 0x1000 -> 0x1000", normalize_block_size(0x1000) == 0x1000)
check("normalizer 0x1001 -> 0x1010", normalize_block_size(0x1001) == 0x1010)
check("normalizer 0x100f -> 0x1010", normalize_block_size(0x100F) == 0x1010)
check("normalizer 0x1010 -> 0x1010", normalize_block_size(0x1010) == 0x1010)
check("normalizer 0x2000 -> 0x2000", normalize_block_size(0x2000) == 0x2000)
check("normalizer 0x7fffffff -> 0x80000000",
      normalize_block_size(0x7FFFFFFF) == 0x80000000)
# 0x605cfb8 adds 0x7ffff000 to %rax (0x1000 -> 0x80000000) before cmp/jae ret.
check("normalizer 0x80000000 -> 0x80000000",
      normalize_block_size(0x80000000) == 0x80000000)
check("normalizer 0x80000001 -> 0x80000000",
      normalize_block_size(0x80000001) == 0x80000000)
check("normalizer 0xffffffffffffffff -> 0x80000000",
      normalize_block_size(0xFFFFFFFFFFFFFFFF) == 0x80000000)

# --- mersenne step (0x605f340 hash) ----------------------------------------
random.seed(20261106)
for _ in range(200):
    s = random.randrange(1, 0x7FFFFFFF)
    got = mersenne_step(s)
    want = (s * 0x41A7) % 0x7FFFFFFF
    check("mersenne_step(%d)" % s, got == want or (want == 0 and got == 0x7FFFFFFF))
check("mersenne_step(1)", mersenne_step(1) == 0x41A7)
check("mersenne_step(0x7ffffffe)",
      mersenne_step(0x7FFFFFFE) == (0x7FFFFFFE * 0x41A7) % 0x7FFFFFFF
      or mersenne_step(0x7FFFFFFE) == 0x7FFFFFFF)

# --- seed advance (0x605f340 rehash) ---------------------------------------
check("advance count<=1 skips loop",
      advance_seed(12345, 0x20000000, 1) == (12345, 1))
check("advance count 0 skips loop",
      advance_seed(12345, 0x20000000, 0) == (12345, 1))
s2, n2 = advance_seed(1, 0x20000000, 12)
check("advance size in range", 1 <= n2 <= 12)
check("advance seed reaches step or cap",
      s2 >= 0x20000000 or n2 == 12)
# 0x605f4c1..0x605f641: early exit returns height r12d (1..count-1),
# cap exit (ecx == count) sets r12d = count at 0x605f5ca (never count+1).
check("advance early exit height=1",
      advance_seed(0x10D63AF1, 0x20000000, 12)[1] == 1)
check("advance three-step height=3", n2 == 3)
check("advance cap exit height==count",
      advance_seed(1, 0x7FFFFFFF, 3)[1] == 3)
# 0x605f4d5: mov (%rax),%edx zero-extends the 32-bit seed;
# 0x605f518: cmp %esi,%edx; jb compares unsigned 32-bit.
check("mersenne_step u32 mask -1",
      mersenne_step(-1) == mersenne_step(0xFFFFFFFF))
check("mersenne_step u32 mask high bits",
      mersenne_step((1 << 32) + 1) == 0x41A7)
check("advance unsigned u32 step",
      advance_seed(1, -1, 3)[1] == 3)
# Determinism: same inputs, same outputs.
check("advance deterministic",
      advance_seed(1, 0x20000000, 12) == (s2, n2))
# Hand-stepped: seed 1 -> 0x41a7 (16711) < step, -> 16711*0x41a7 mod ..
v = mersenne_step(1)
check("advance first step", v == 0x41A7)
for _make in (lambda: mersenne_step(True), lambda: mersenne_step(1.0),
              lambda: advance_seed(True, 0x20000000, 12),
              lambda: advance_seed(1, 0x20000000, 2.5),
              lambda: advance_seed(1, True, 12)):
    try:
        _make()
    except ValueError:
        check("seed operands exact", True)
    else:
        check("seed operands exact", False)

# --- bucket boundaries (#3371) ---------------------------------------------
check("boundaries first 12",
      BOUNDARIES[:12] == [1, 2, 3, 4, 6, 10, 15, 22, 34, 51, 76, 110])
check("boundaries count 109", len(BOUNDARIES) == 109)
check("boundaries last", BOUNDARIES[-1] == 13000000000000000000)
check("boundaries strictly increasing",
      all(BOUNDARIES[i] < BOUNDARIES[i + 1] for i in range(len(BOUNDARIES) - 1)))
check("generate_boundaries matches BOUNDARIES",
      generate_boundaries() == BOUNDARIES)
check("bucket_index 0 -> 0", bucket_index(0) == 0)
check("bucket_index 1 -> 0", bucket_index(1) == 0)
check("bucket_index 2 -> 1", bucket_index(2) == 1)
check("bucket_index 5 -> 4", bucket_index(5) == 4)
check("bucket_index huge -> 108", bucket_index(2 ** 64 - 1) == 108)

# --- histogram record/render (#3371) ---------------------------------------
h = Histogram()
for v in (0, 0, 0, 5):
    h.record(v)
check("hist count 4", h.count == 4)
check("hist min 0", h.min == 0)
check("hist max 5", h.max == 5)
check("hist sum 5", h.sum == 5)
check("hist bucket0 == 3", h.buckets[0] == 3)
check("hist bucket4 == 1", h.buckets[4] == 1)
rendered = h.render()
check("render Count line", "Count: 4 Average:" in rendered)
check("render Min line", "Min: 0  Median:" in rendered)
check("render Percentiles line", "Percentiles: P50:" in rendered)
check("render separator", "-" * 54 in rendered)
check("render bucket row", "[       0,       1 ]        3" in rendered)
h0 = Histogram()
check("empty render Count 0", "Count: 0 Average: 0.0000" in h0.render())
check("empty render Min 0", "Min: 0  Median: 0.0000  Max: 0" in h0.render())
# Percentile clamp (0x606b260): one recorded 100 sits in the
# (76, 110] bucket and interpolates to 93 at the median, but the
# core clamps to [min, max], so every percentile is 100.
h100 = Histogram()
h100.record(100)
check("single-value median clamps to the value", h100.median() == 100.0)
check("single-value p99 clamps to the value",
      h100.percentile(99.0) == 100.0)
# Bar rounding (0x606b6f0): the 100 bucket holds 1 of 8 records
# (12.5%), and int(12.5 / 5 + 0.5) is 3 hashes, where Python's
# round(12.5 / 5) banker's-rounds to 2.
h8 = Histogram()
for v in (0, 1, 2, 3, 4, 5, 6, 100):
    h8.record(v)
check("12.5 percent bucket bar is three hashes",
      "100.000% ###\n" in h8.render())

# 0x606b93b divides before multiplying at 0x606b996. Both orders
# print 62.500%, but the native product falls just below the bar tie.
h232 = Histogram()
for v in [0] * 145 + [2] * 87:
    h232.record(v)
first_bucket = h232.render().splitlines()[-2]
check("145 of 232 stays below the 12.5-bar tie",
      "62.500%" in first_bucket and first_bucket.count("#") == 12)

# Cumulative 15/192 is just above the three-digit formatting tie.
h192 = Histogram()
for v in [0] * 10 + [2] * 5 + [3] * 177:
    h192.record(v)
check("15 of 192 cumulative rounds up",
      "  2.604%   7.813% " in h192.render().splitlines()[-2])

# 0x606b130 wraps buckets[idx] and count at u64 (add $0x1).
h_wrap = Histogram()
h_wrap.buckets[0] = (1 << 64) - 1
h_wrap.count = (1 << 64) - 1
h_wrap.record(0)
check("hist bucket u64 wrap", h_wrap.buckets[0] == 0)
check("hist count u64 wrap", h_wrap.count == 0)

# --- log gate (0x5fcef60) ---------------------------------------------------
def make_gate(level):
    seen = []
    gate = LogGate(lambda: level, lambda lv, text: seen.append((lv, text)))
    return gate, seen

g, seen = make_gate(0)
check("gate level 0 logs", g.log("x %s", "y") is True and seen == [(1, "x y")])
g, seen = make_gate(1)
check("gate level 1 logs", g.log("x") is True and seen == [(1, "x")])
g, seen = make_gate(2)
check("gate level 2 drops", g.log("x") is False and seen == [])
g, seen = make_gate(255)
check("gate level 255 drops", g.log("x") is False and seen == [])
# 0x5fcf006: cmp $0x1,%al; jbe 0x5fcf028 compares the unsigned low byte %al.
g, seen = make_gate(-1)
check("gate level -1 (al=0xff) drops", g.log("x") is False and seen == [])
g, seen = make_gate(0x100)
check("gate level 0x100 (al=0) logs", g.log("x") is True and seen == [(1, "x")])
g, seen = make_gate(0x101)
check("gate level 0x101 (al=1) logs", g.log("x") is True and seen == [(1, "x")])
g, seen = make_gate(0x102)
check("gate level 0x102 (al=2) drops", g.log("x") is False and seen == [])

# --- arena (0x605dd90) ------------------------------------------------------
a = Arena(0x1000, 0, 0)
check("arena normalized 0x1000", a.normalized_size == 0x1000)
check("arena two slot blocks", a.slot_blocks == 2)
check("arena two data blocks", a.data_blocks == 2)
check("arena tail consts", a.tail["const_a"] == 0x800 and a.tail["const_b"] == 0x800)
check("arena host args no counter add", a.counter_add_calls == [])
a2 = Arena(0x5000, 3, 7)
check("arena normalized 0x5000", a2.normalized_size == 0x5000)
check("arena rounded arg4", a2.tail["rounded_arg4"] == ((0x5000 - 1) // 7 + 1) * 7)
check("arena counter add recorded", a2.counter_add_calls == [(3, 0x800)])
a3 = Arena(0x1000, 0, 0x1000)
check("arena arg4 == size stays", a3.tail["rounded_arg4"] == 0x1000)

# --- thread seed (0x61c4080) ------------------------------------------------
ts = ThreadSeed(b"\x01\x02\x03\x04\x05\x06\x07\x08")
v1 = ts.pointer()
check("seed in range", 1 <= v1 <= 0x7FFFFFFF)
check("seed cached", ts.pointer() == v1)
ts2 = ThreadSeed(b"\x01\x02\x03\x04\x05\x06\x07\x08")
check("seed deterministic", ts2.pointer() == v1)
ts3 = ThreadSeed(b"\x08\x07\x06\x05\x04\x03\x02\x01")
check("seed differs by tid", ts3.pointer() != v1)
ts.store(0x41A7)
check("seed store", ts.pointer() == 0x41A7)

# --- index (0x605f290 / 0x605f340) -------------------------------------------
ts4 = ThreadSeed(b"\x00" * 8)
idx = Index38(0xC, 0x4, object(), object(), ts4)
check("index step", idx.step == 0x20000000)
check("index array A size", len(idx.array_a) == 13)
check("index array B size", len(idx.array_b) == 12)
check("index B points at A", all(b is idx.array_a for b in idx.array_b))
check("index capacity 1", idx.capacity == 1)
comp = lambda a, b: (a > b) - (a < b)
idx.insert(10, comp)
idx.insert(5, comp)
idx.insert(20, comp)
check("index chains hold keys",
      sorted(k for chain in idx.chains.values() for k in chain) == [5, 10, 20])
check("index chain ordered",
      all(chain == sorted(chain) for chain in idx.chains.values()))

# --- host end to end (0x605feb0) --------------------------------------------
def chain(*keys):
    head = None
    for k in reversed(keys):
        head = ChainNode(k, head)
    return head

logger = FakeLogger(1)
rep = HashLinkListRep(
    buckets=[chain(30, 10, 20), None, chain(7)],
    key_obj=object(), logger=logger, report_flag=1,
    size_source=lambda: 0x2000)
it, hist, text = rebuild_and_report(rep, object(), ThreadSeed(b"\x00" * 8), comp)
check("host records one value per bucket", hist.count == 3)
check("host recorded lengths", sorted(
    (i, c) for i, c in enumerate(hist.buckets) if c) ==
    [(bucket_index(0), 2), (bucket_index(3), 1)])
check("host min length 0", hist.min == 0)
check("host max length 3", hist.max == 3)
check("host rendered text", text.startswith("Count: 3 Average:"))
check("host logged once", len(logger.emitted) == 1)
check("host log format",
      logger.emitted[0][1].startswith(
          "hashLinkedList Entry distribution among buckets: "))
check("host log level 1", logger.emitted[0][0] == 1)
check("host iterator vtable", it["vtable"] == 0x64D2090)
check("host iterator index 12/4",
      it["index"].count == 12 and it["index"].divisor == 4)
check("host iterator arena size", it["arena"].normalized_size == 0x2000)

logger2 = FakeLogger(1)
rep2 = HashLinkListRep(
    buckets=[chain(1, 2)], key_obj=object(), logger=logger2,
    report_flag=0, size_source=lambda: 0x1000)
it2, hist2, text2 = rebuild_and_report(rep2, object(), ThreadSeed(b"\x00" * 8), comp)
check("host flag 0 records nothing", hist2.count == 0)
check("host flag 0 logs nothing", logger2.emitted == [])
check("host flag 0 renders nothing", text2 == "")

logger3 = FakeLogger(2)
rep3 = HashLinkListRep(
    buckets=[chain(1)], key_obj=object(), logger=logger3,
    report_flag=1, size_source=lambda: 0x1000)
it3, hist3, text3 = rebuild_and_report(rep3, object(), ThreadSeed(b"\x00" * 8), comp)
check("host logger level 2 drops", logger3.emitted == [])
check("host logger level 2 still records", hist3.count == 1)

def _spaced(raw):
    out = bytearray()
    for byte in raw:
        out += bytes([byte, 0xEE])
    return memoryview(bytes(out))[::2]


for _raw in (b"12345678",):
    for _view in (_spaced(_raw), memoryview(_raw)[::-1],
                  memoryview(bytearray(_raw * 2)).cast(
                      "B", (2, len(_raw)))):
        try:
            ThreadSeed(_view)
        except ValueError:
            check("strided tid refused", True)
        else:
            check("strided tid refused", False)
    check("contiguous tid view seeds identically",
          ThreadSeed(memoryview(_raw)).pointer()
          == ThreadSeed(_raw).pointer())

# --- TDD checks for 0x606b020/0x606b130 min init, 0x606b977 cum wrap,
# --- 0x605dd90 u64 arg3/arg4, and 0x605ffa7/0x606005b byte-width report_flag ---
h_hi = Histogram()
check("empty histogram min initialized to ceiling (0x606b020)",
      h_hi.min == BOUNDARIES[-1] and h_hi.max == 0)
h_hi.record((1 << 64) - 1)
check("record above ceiling keeps min at ceiling (0x606b15b..0x606b162)",
      h_hi.min == BOUNDARIES[-1] and h_hi.max == (1 << 64) - 1)

h_wrap = Histogram()
h_wrap.count = (1 << 64) - 1
h_wrap.min = 1
h_wrap.max = 2
h_wrap.buckets[0] = (1 << 64) - 1
h_wrap.buckets[1] = 2
rendered_wrap = h_wrap.render()
# 0x606b977: add %rax, %r15 wraps cumulative sum mod 2**64 -> (2**64 - 1 + 2) & MASK64 == 1 (0.000%).
check("render wraps cumulative bucket sum mod 2**64 (0x606b977)",
      rendered_wrap.splitlines()[-1].split()[-1] == "0.000%")

a_wrap = Arena(0x1000, 1 << 64, 1 << 64)
# 0x605df56 (test %r12,%r12) and 0x605df80 (test %r13,%r13) test 64-bit registers.
check("arena masks arg3/arg4 to 64-bit u64 (0x605df56/0x605df80)",
      a_wrap.tail["arg3"] == 0 and a_wrap.tail["rounded_arg4"] == 0
      and a_wrap.counter_add_calls == [])

logger_flag = FakeLogger(1)
rep_flag = HashLinkListRep(
    buckets=[chain(1, 2)], key_obj=object(), logger=logger_flag,
    report_flag=0x100, size_source=lambda: 0x1000)
_, hist_flag, text_flag = rebuild_and_report(
    rep_flag, object(), ThreadSeed(b"\x00" * 8), comp)
# 0x605ffa7 / 0x606005b: cmpb $0x0, 0x44(%rbp) tests only the low byte.
check("host report_flag=0x100 has low byte 0 (0x605ffa7/0x606005b)",
      hist_flag.count == 0 and text_flag == "" and logger_flag.emitted == [])

# --- 0x605f2a0..0x605f2c8: Index38 stores u16 count/divisor and divides by movzwl %r8w ---
idx_u16 = Index38(0x1000C, 0x10004, object(), object(), ThreadSeed(b"\x00" * 8))
check("Index38 masks count/divisor to u16 and computes u32 step (0x605f2a0..0x605f2c8)",
      idx_u16.count == 0xC and idx_u16.divisor == 0x4
      and idx_u16.step == (0x80000000 // 4)
      and len(idx_u16.array_a) == 0xD and len(idx_u16.array_b) == 0xC)
for bad_c, bad_d in ((True, 4), (4, False), (4, 0x10000), (4, 0)):
    try:
        Index38(bad_c, bad_d, object(), object(), ThreadSeed(b"\x00" * 8))
        check("Index38 refuses non-exact/zero u16 divisor (%r, %r)" % (bad_c, bad_d), False)
    except ValueError:
        check("Index38 refuses non-exact/zero u16 divisor (%r, %r)" % (bad_c, bad_d), True)

print("PASSED %d, FAILED %d" % (PASSED, FAILED))
sys.exit(1 if FAILED else 0)
