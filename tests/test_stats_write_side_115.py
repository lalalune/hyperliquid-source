"""Tests for the node #115 StatisticsImpl write-side model.

Run directly (pytest is not installed on this VM):
    python3 tests/test_stats_write_side_115.py

Every expectation is pinned to the binary behavior documented in
tools/stats_write_side_115.py and the evidence packet
research/work-items/RE-001-stats-write-side-115/.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import stats_write_side_115 as m

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError("check failed: " + label)


def cpu(apic):
    """A CPUID result for the given APIC id (leaf 0 max != 0)."""
    return (1, apic << 24)


def fresh(bits=3, delegate=None, enabled=3):
    return m.StatisticsImpl(shard_bits=bits, delegate=delegate,
                            enabled=enabled)


def total_ticker(stats, tid):
    return sum(s.tickers[tid] for s in stats.shards)


def total_hist_count(stats, hid):
    return sum(s.histograms[hid].count for s in stats.shards)


# --- boundaries (generator 0x606bf10) -------------------------------
b = m.BOUNDARIES
check(len(b) == 109, "109 boundaries")
check(b[0] == 1 and b[1] == 2, "seeds 1, 2")
check(b[:6] == [1, 2, 3, 4, 6, 10], "first six boundaries")
check(b[10] == 76 and b[11] == 110 and b[12] == 170, "truncated values")
check(b[20] == 4400, "b[20] == 4400")
check(b[50] == 850000000, "b[50]")
check(b[100] == 540000000000000000, "b[100]")
check(b[-1] == 13000000000000000000, "ceiling is the last boundary")
check(b == sorted(b) and len(set(b)) == len(b), "strictly increasing")
check(m.histogram_boundaries() == b, "generator is deterministic")

# --- bucket index (0x606afa0 lower_bound) ---------------------------
check(m.bucket_index(0) == 0, "bucket 0 -> 0")
check(m.bucket_index(1) == 0, "bucket 1 -> 0")
check(m.bucket_index(2) == 1, "bucket 2 -> 1")
check(m.bucket_index(3) == 2, "bucket 3 -> 2")
check(m.bucket_index(4) == 3, "bucket 4 -> 3")
check(m.bucket_index(5) == 4, "bucket 5 -> 4")
check(m.bucket_index(6) == 4, "bucket 6 -> 4")
check(m.bucket_index(10) == 5, "bucket 10 -> 5")
check(m.bucket_index(11) == 6, "bucket 11 -> 6")
check(m.bucket_index(110) == 11, "bucket 110 -> 11")
check(m.bucket_index(111) == 12, "bucket 111 -> 12")
check(m.bucket_index(13000000000000000000) == 108, "ceiling -> last")
check(m.bucket_index(2 ** 64 - 1) == 108, "above ceiling -> last")

# --- CPU shard pick (0x60d5cd0) --------------------------------------
check(m.cpu_shard_pick(0, 0) == -1, "CPUID unavailable -> -1")
check(m.cpu_shard_pick(1, 0) == 0, "APIC 0")
check(m.cpu_shard_pick(1, 2 << 24) == 2, "APIC 2")
check(m.cpu_shard_pick(1, 0xFF000000) == 255, "APIC 255")
check(m.cpu_shard_pick(1, 0x01FFFFFF) == 1, "only EBX[31:24] counts")
# CPUID registers are dwords: wide spellings wrap, non-exact
# spellings refuse, and EBX stays unread when leaf 0 reports 0.
check(m.cpu_shard_pick(2 ** 32, "bogus") == -1,
      "max leaf wraps at dword width, EBX unread")
check(m.cpu_shard_pick(2 ** 32 + 1, 2 ** 32 + (2 << 24)) == 2,
      "wide max leaf and EBX read at dword width")
check(m.cpu_shard_pick(-1, -1) == 255, "negative dwords wrap")


class _DwordSubclass(int):
    pass


for _max_leaf, _ebx in ((False, 0), (0.0, 0), (True, 2 << 24),
                        (_DwordSubclass(1), 2 << 24),
                        (1, True), (1, 2.0), (1, "bogus"),
                        (1, _DwordSubclass(2 << 24))):
    try:
        m.cpu_shard_pick(_max_leaf, _ebx)
    except ValueError:
        check(True, "non-exact CPUID dword refused")
    else:
        check(False, "non-exact CPUID dword refused")

# --- Park-Miller LCG (0x61c4080 fallback) ----------------------------
seed = m.ThreadSeed(1)
check([seed.next_state() for _ in range(5)] == [
    16807, 282475249, 1622650073, 984943658, 1144108930],
    "Park-Miller sequence from seed 1")
seed = m.ThreadSeed(0x7FFFFFFE)
check(seed.next_state() == (0x7FFFFFFE * 16807) % 0x7FFFFFFF,
      "LCG reduction matches modular arithmetic")
import random
rng = random.Random(20261106)
for _ in range(20):
    s = rng.randrange(1, 0x7FFFFFFF)
    seed = m.ThreadSeed(s)
    check(seed.next_state() == (s * 16807) % 0x7FFFFFFF,
          "LCG reduction matches mod for random state " + str(s))
seed = m.ThreadSeed.from_thread_id(b"\x01\x02\x03\x04\x05\x06\x07\x08")
check(1 <= seed.state <= 0x7FFFFFFE, "seeded state is in range")
check(m.ThreadSeed.from_thread_id(b"\x01\x02\x03\x04\x05\x06\x07\x08").state
      == seed.state, "thread seed is deterministic")
check(m._hash_bytes(b"abcdefgh", 0xC70F6907)
      == m._hash_bytes(b"abcdefgh", 0xC70F6907), "hash is deterministic")
check(m._hash_bytes(b"abcdefgh", 0xC70F6907)
      != m._hash_bytes(b"abcdefgi", 0xC70F6907),
      "hash changes with the input")
check(0 <= m._hash_bytes(b"abcdefgh", 0xC70F6907) <= m.MASK64,
      "hash stays in 64 bits")

# --- record_tick gates (slot 0xb0) -----------------------------------
s = fresh()
s.record_tick(5, 7, cpu=cpu(0))
check(total_ticker(s, 5) == 7, "tick lands on the picked shard")
check(s.shards[0].tickers[5] == 7, "CPU 0 -> shard 0")
check(s.shards[1].tickers[5] == 0, "other shards untouched")
s.record_tick(5, 3, cpu=cpu(0))
check(total_ticker(s, 5) == 10, "lock-add accumulates")
s.record_tick(5, 1, cpu=cpu(1))
check(s.shards[1].tickers[5] == 1, "CPU 1 -> shard 1 with 3 bits")
check(total_ticker(s, 5) == 11, "total across shards")
s2 = fresh(bits=2)
s2.record_tick(9, 4, cpu=cpu(5))
check(s2.shards[1].tickers[9] == 4, "APIC 5 & mask 3 -> shard 1")
s3 = fresh(enabled=0)
s3.record_tick(5, 7, cpu=cpu(0))
check(total_ticker(s3, 5) == 0, "enabled 0 records nothing")
s4 = fresh(enabled=1)
s4.record_tick(5, 7, cpu=cpu(0))
check(total_ticker(s4, 5) == 7, "enabled 1 still records ticks")
s.record_tick(178, 7, cpu=cpu(0))
check(total_ticker(s, 178) == 0, "ticker id 178 is out of range")
s.record_tick(177, 7, cpu=cpu(0))
check(total_ticker(s, 177) == 7, "ticker id 177 is the last valid one")

# --- LCG fallback shard pick -----------------------------------------
seed = m.ThreadSeed(1)
s5 = fresh()
s5.record_tick(3, 5, cpu=(0, 0), seed=seed)  # CPUID unavailable
check(seed.state == 16807, "fallback consumes one LCG step")
check(total_ticker(s5, 3) == 5, "fallback tick lands somewhere")
check(s5.shards[16807 & 7].tickers[3] == 5, "fallback shard is 16807 & 7")
seed = m.ThreadSeed(1)
s6 = fresh()
s6.record_tick(3, 5, cpu=(0, 0), seed=seed)
s6.record_tick(3, 5, cpu=(0, 0), seed=seed)
check(seed.state == 282475249, "second fallback advances the seed again")
check(total_ticker(s6, 3) == 10, "both fallback ticks recorded")

# --- delegate chain forwarding (slot 0xb0) ---------------------------
leaf = fresh()
mid = fresh(delegate=leaf)
top = fresh(delegate=mid)
top.record_tick(5, 7, cpu=cpu(0))
for obj in (top, mid, leaf):
    check(obj.shards[0].tickers[5] == 7, "tick forwarded down the chain")
check(top.lock_acquisitions == 0, "record_tick takes no lock")
top.record_tick(5, 7, cpu=cpu(0))
check(total_ticker(leaf, 5) == 14, "chain forwards every tick")
dead = fresh(enabled=0)
live = fresh(delegate=dead)
live.record_tick(5, 7, cpu=cpu(0))
check(total_ticker(dead, 5) == 0, "disabled delegate records nothing")
check(total_ticker(live, 5) == 7, "live level still records")

# --- set_core / set_ticker (0x6070ac0, slot 0xb8) --------------------
s = fresh()
for i in range(8):
    s.record_tick(5, 10, cpu=cpu(i))
check(total_ticker(s, 5) == 80, "spread over 8 shards first")
s.set_ticker(5, 42)
check(s.shards[0].tickers[5] == 42, "set lands on shard 0")
check(all(sh.tickers[5] == 0 for sh in s.shards[1:]),
      "set zeroes the other shards")
check(total_ticker(s, 5) == 42, "set total is the new value")
s.record_tick(5, 8, cpu=cpu(3))
check(s.shards[3].tickers[5] == 8, "record after set adds on shard 3")
check(total_ticker(s, 5) == 50, "set then add")
s.set_ticker(6, 9)
check(total_ticker(s, 5) == 50, "set of another id leaves id 5 alone")
check(s.lock_depth == 0, "lock released after set_ticker")
check(s.lock_acquisitions == 2, "two set_ticker calls took two locks")
leaf = fresh()
for i in range(8):
    leaf.record_tick(5, 1, cpu=cpu(i))
top = fresh(delegate=leaf)
top.set_ticker(5, 3)
check(total_ticker(top, 5) == 3, "set forwards: top set")
check(total_ticker(leaf, 5) == 3, "set forwards: delegate set to 0 then 3")
check(leaf.lock_acquisitions == 1, "delegate set took its own lock")
s.set_ticker(178, 11)
check(s.shards[0].tickers[178] == 11, "set_core accepts the capacity slot")
check(s.shards[0].tickers[177] == 0, "capacity slot is distinct")

# --- get_and_reset_ticker (slot 0xc0) --------------------------------
s = fresh()
s.record_tick(7, 5, cpu=cpu(0))
s.record_tick(7, 6, cpu=cpu(1))
s.record_tick(7, 7, cpu=cpu(2))
check(s.get_and_reset_ticker(7) == 18, "get-and-reset returns the sum")
check(total_ticker(s, 7) == 0, "all shards zeroed")
check(s.get_and_reset_ticker(7) == 0, "second get-and-reset is 0")
check(s.lock_depth == 0, "lock released after get-and-reset")
leaf = fresh()
leaf.record_tick(7, 4, cpu=cpu(0))
leaf.record_tick(7, 4, cpu=cpu(1))
top = fresh(delegate=leaf)
top.record_tick(7, 1, cpu=cpu(0))
check(top.get_and_reset_ticker(7) == 1, "top sum only counts the top")
check(total_ticker(leaf, 7) == 0, "delegate chain was reset too")
check(total_ticker(top, 7) == 0, "top zeroed")

# --- record_histogram gates and record (slots 0xd8/0xd0) -------------
s = fresh(enabled=1)
s.record_histogram(2, 100, cpu=cpu(0))
check(total_hist_count(s, 2) == 0, "enabled 1 records no histograms")
s = fresh(enabled=2)
s.record_histogram(2, 100, cpu=cpu(0))
rec = s.shards[0].histograms[2]
check(rec.count == 1 and rec.total == 100, "histogram record counted")
check(rec.minimum == 100 and rec.maximum == 100, "min/max set")
check(rec.buckets[m.bucket_index(100)] == 1, "value in the right bucket")
s.record_histogram(2, 50, cpu=cpu(0))
check(rec.count == 2 and rec.total == 150, "second record accumulates")
check(rec.minimum == 50 and rec.maximum == 100, "min/max track")
check(rec.total_sq == 100 * 100 + 50 * 50, "sum of squares")
s.record_histogram(2, 200, cpu=cpu(1))
check(s.shards[1].histograms[2].count == 1, "CPU 1 -> shard 1 record")
s.record_histogram(52, 10, cpu=cpu(0))
check(s.shards[0].histograms[52].count == 1, "hist id 52 records locally")
leaf = fresh()
top = fresh(delegate=leaf)
top.record_histogram(51, 10, cpu=cpu(0))
check(total_hist_count(top, 51) == 1, "hist 51 recorded on top")
check(total_hist_count(leaf, 51) == 1, "hist 51 forwarded to delegate")
top.record_histogram(52, 10, cpu=cpu(0))
check(total_hist_count(leaf, 52) == 0, "hist 52 is not forwarded")
seed = m.ThreadSeed(1)
s = fresh()
s.record_histogram(2, 100, cpu=(0, 0), seed=seed)
check(seed.state == 16807, "hist fallback consumes one LCG step")
check(s.shards[16807 & 7].histograms[2].count == 1, "hist fallback shard")

# --- histogram record init (slots 0x10/0x20 helpers) -----------------
rec = m.HistogramRecord()
check(rec.minimum == m.U64_CEILING and rec.maximum == 0,
      "fresh record starts at ceiling/0")
check(rec.count == 0 and rec.total == 0 and rec.total_sq == 0,
      "fresh record is empty")
check(all(v == 0 for v in rec.buckets), "fresh buckets are zero")
rec.record(5)
rec.record(5000)
check(rec.minimum == 5 and rec.maximum == 5000, "record min/max")
check(rec.count == 2, "record count")
rec.locked_init()
check(rec.minimum == m.U64_CEILING and rec.count == 0,
      "locked init clears the record")
check(all(v == 0 for v in rec.buckets), "locked init clears buckets")

# --- reset (slot 0xe0) ------------------------------------------------
s = fresh()
s.record_tick(3, 9, cpu=cpu(0))
s.record_tick(3, 9, cpu=cpu(4))
s.record_histogram(1, 42, cpu=cpu(0))
s.record_histogram(1, 43, cpu=cpu(2))
status = s.reset()
check(status.ok() and status.code == 0, "reset returns Status OK")
check(total_ticker(s, 3) == 0, "reset zeroes tickers")
check(total_hist_count(s, 1) == 0, "reset clears histograms")
check(s.shards[0].histograms[1].minimum == m.U64_CEILING,
      "reset restores the ceiling min")
check(s.lock_depth == 0, "lock released after reset")
leaf = fresh()
leaf.record_tick(3, 9, cpu=cpu(0))
top = fresh(delegate=leaf)
top.reset()
check(total_ticker(leaf, 3) == 9, "reset does not touch the delegate")
check(top.enabled == 3, "reset does not change the enable byte")
s_disabled = fresh(enabled=0)
s_disabled.record_tick(3, 5, cpu=cpu(0))
check(s_disabled.reset().ok(), "reset works while disabled")

# --- accessors (slots 0x70/0x88/0xf8) ----------------------------------
s = fresh()
check(s.name() == "BasicStatistics", "name accessor")
check(s.delegate_ptr() is None, "no delegate by default")
leaf = fresh()
check(fresh(delegate=leaf).delegate_ptr() is leaf, "delegate accessor")
check(m.StatisticsImpl.hist_id_valid(0), "hist id 0 valid")
check(m.StatisticsImpl.hist_id_valid(51), "hist id 51 valid")
check(not m.StatisticsImpl.hist_id_valid(52), "hist id 52 invalid")
check(not m.StatisticsImpl.hist_id_valid(200), "hist id 200 invalid")

# --- model tables match the packet ------------------------------------
check(m.STATISTICS_IMPL_VTABLE_SLOTS[0xB0] == 0x606FBA0, "slot 0xb0")
check(m.STATISTICS_IMPL_VTABLE_SLOTS[0xB8] == 0x6070DC0, "slot 0xb8")
check(m.STATISTICS_IMPL_VTABLE_SLOTS[0xC0] == 0x6070C50, "slot 0xc0")
check(m.STATISTICS_IMPL_VTABLE_SLOTS[0xD0] == 0x606FFD0, "slot 0xd0")
check(m.STATISTICS_IMPL_VTABLE_SLOTS[0xD8] == 0x606FEF0, "slot 0xd8")
check(m.STATISTICS_IMPL_VTABLE_SLOTS[0xE0] == 0x6070B30, "slot 0xe0")
check(len(m.STATISTICS_IMPL_VTABLE_SLOTS) == 32, "32 vtable slots")
check(m.DISPATCH_SITES == {0xB0: 400, 0xB8: 36, 0xC0: 42,
                           0xD0: 14, 0xD8: 48, 0xE0: 31},
      "dispatch site counts")

def _spaced(raw):
    out = bytearray()
    for byte in raw:
        out += bytes([byte, 0xEE])
    return memoryview(bytes(out))[::2]


for _raw in (b"12345678", b"hello world hello!"):
    for _view in (_spaced(_raw), memoryview(_raw)[::-1],
                  memoryview(bytearray(_raw * 2)).cast(
                      "B", (2, len(_raw)))):
        try:
            m.ThreadSeed.from_thread_id(_view)
        except ValueError:
            check(True, "strided thread id refused")
        else:
            check(False, "strided thread id refused")
    check(m.ThreadSeed.from_thread_id(memoryview(_raw)).state
          == m.ThreadSeed.from_thread_id(_raw).state,
          "contiguous thread id view seeds identically")

# --- regression: _Hash_bytes tail matches libstdc++ MurmurHash64A (0x61c40e6) ---
check(m._hash_bytes(b"", 0xC70F6907) == 0x553E93901E462A6E,
      "_hash_bytes empty matches libstdc++")
check(m._hash_bytes(b"a", 0xC70F6907) == 0x454DDEE488C1ED6B,
      "_hash_bytes 1-byte tail matches libstdc++")
check(m._hash_bytes(b"ab", 0xC70F6907) == 0x4C4DA6CD289C737B,
      "_hash_bytes 2-byte tail matches libstdc++")
check(m._hash_bytes(b"Statistics", 0xC70F6907) == 0xD971F53C71278410,
      "_hash_bytes 10-byte tail matches libstdc++")

# --- regression: ThreadSeed cmovs keeps 0x7fffffff (0x606fc4d / 0x606ffbf) ---
smax = m.ThreadSeed(m.PARK_MILLER_MOD)
check(smax.next_state() == m.PARK_MILLER_MOD,
      "LCG cmovs keeps 0x7fffffff instead of reducing to 0")
check(smax.state == m.PARK_MILLER_MOD, "LCG state stays 0x7fffffff")
s_fb = fresh(bits=3)
s_fb.record_tick(2, 5, cpu=(0, 0), seed=m.ThreadSeed(m.PARK_MILLER_MOD))
check(s_fb.shards[7].tickers[2] == 5 and s_fb.shards[0].tickers[2] == 0,
      "0x7fffffff seed routes to shard 7, not shard 0")

# --- regression: unsigned 32-bit id gates & 8-bit enabled (0x606fba4/8, 0x606fa44) ---
leaf = fresh()
top = fresh(delegate=leaf)
top.record_tick(-1, 9, cpu=cpu(0))
check(top.shards[0].tickers[178] == 0 and leaf.shards[0].tickers[178] == 0,
      "negative ticker_id wraps as u32 > 0xb1 and does not touch slot 178")
check(not m.StatisticsImpl.hist_id_valid(-1),
      "hist_id_valid(-1) is False (unsigned 0xffffffff > 0x33)")
s_u8 = fresh(enabled=0x100)
s_u8.record_tick(1, 5, cpu=cpu(0))
check(total_ticker(s_u8, 1) == 0, "enabled byte 0x100 reads low byte 0")
s_u8_1 = fresh(enabled=0x101)
s_u8_1.record_histogram(1, 5, cpu=cpu(0))
check(total_hist_count(s_u8_1, 1) == 0, "record_histogram reads low byte 1 <= 1")

# --- regression: HistogramRecord.record wraps bucket and count mod 2**64 (0x606b154/71) ---
hw = m.HistogramRecord()
hw.count = m.MASK64
hw.buckets[0] = m.MASK64
hw.record(1)
check(hw.count == 0, "record count wraps mod 2**64")
check(hw.buckets[0] == 0, "record bucket wraps mod 2**64")

# Negative IDs must never alias tickers[-1] or histograms[-1] locally.
neg = fresh(delegate=fresh())
neg.shards[0].tickers[-1] = 77
neg.shards[0].histograms[-1].record(12)
for bad_call, label in (
        (lambda: neg.get_and_reset_ticker(-1), "get_and_reset_ticker(-1)"),
        (lambda: neg.record_histogram(-1, 5, cpu=cpu(0)), "record_histogram(-1)"),
        (lambda: neg.set_ticker(-1, 1), "set_ticker(-1)")):
    try:
        bad_call()
        check(False, "%s refused negative u32 index" % label)
    except IndexError:
        check(True, "%s refused negative u32 index" % label)
check(neg.shards[0].tickers[-1] == 77, "tickers[-1] untouched after negative id")
check(neg.shards[0].histograms[-1].count == 1, "histograms[-1] untouched after negative id")


# Lone-surrogate / non-exact write operands refuse with ValueError
# before any counter, record or delegate chain is touched; a bool
# spelling no longer aliases id/value 1.
_s1745 = fresh(delegate=fresh())
for _make in (lambda: _s1745.record_tick("\ud800", 1, cpu=cpu(0)),
              lambda: _s1745.record_tick(1, "\ud800", cpu=cpu(0)),
              lambda: _s1745.record_tick(True, 1, cpu=cpu(0)),
              lambda: _s1745.set_ticker("\ud800", 1),
              lambda: _s1745.set_ticker(1, 1.0),
              lambda: _s1745.get_and_reset_ticker("\ud800"),
              lambda: _s1745.record_histogram("\ud800", 1, cpu=cpu(0)),
              lambda: _s1745.record_histogram(1, "\ud800", cpu=cpu(0)),
              lambda: m.StatisticsImpl.hist_id_valid("\ud800"),
              lambda: m.StatisticsImpl(shard_bits="\ud800"),
              lambda: m.StatisticsImpl(shard_bits=True),
              lambda: m.StatisticsImpl(enabled="\ud800"),
              lambda: m.StatisticsImpl(delegate="\ud800"),
              lambda: m.HistogramRecord().record("\ud800"),
              lambda: m.ThreadSeed("\ud800"),
              lambda: m.ThreadSeed.from_thread_id("\ud800"),
              lambda: m.Status("\ud800"),
              lambda: _s1745.record_tick(1, 1, cpu="\ud800"),
              lambda: _s1745.record_tick(1, 1, cpu=(0, 0), seed="\ud800")):
    try:
        _make()
        check(False, "surrogate write operand refused 1745")
    except ValueError:
        check(True, "surrogate write operand refused 1745")
check(total_ticker(_s1745, 1) == 0
      and total_ticker(_s1745.delegate, 1) == 0,
      "refused writes leave counters untouched")
_s1745.record_tick(1, 5, cpu=cpu(0))
check(total_ticker(_s1745, 1) == 5
      and total_ticker(_s1745.delegate, 1) == 5,
      "exact write still records and forwards")


# --- TDD checks: _pick_shard shl %cl,%edx (& 31), _set_core shard_bits==0 early exit, Status.ok byte width ---
_s_shift = m.StatisticsImpl(shard_bits=2)
_s_shift.shard_bits = 32  # 0x606fbd7: shl %cl,%edx masks shift count mod 32 -> 1<<0 == 1 -> mask 0
check(_s_shift._pick_shard(cpu(5), None) == 0,
      "_pick_shard masks shard_bits mod 32 (0x606fbd7)")
_s_shift.shard_bits = 33  # 33 & 31 == 1 -> mask 1
check(_s_shift._pick_shard(cpu(5), None) == 1,
      "_pick_shard shard_bits=33 masks low 1 bit (0x606fbd7)")

_s_zero = m.StatisticsImpl(shard_bits=2)
_s_zero.shards[1].tickers[0] = 77
_s_zero.shard_bits = 0  # 0x6070ad5..0x6070ada: mov 0x68(%rdi),%eax; test %eax,%eax; je ret
_s_zero._set_core(0, 42)
check(_s_zero.shards[0].tickers[0] == 42 and _s_zero.shards[1].tickers[0] == 77,
      "_set_core exits early when shard_bits==0 without clearing shard 1 (0x6070ad8)")

_s_zero2 = m.StatisticsImpl(shard_bits=2)
_s_zero2.shards[1].tickers[0] = 88
_s_zero2.shard_bits = 1 << 32  # 32-bit load mov 0x68(%rdi),%eax reads 0
_s_zero2._set_core(0, 11)
check(_s_zero2.shards[0].tickers[0] == 11 and _s_zero2.shards[1].tickers[0] == 88,
      "_set_core reads shard_bits at 32-bit width (0x6070ad5)")

_st_wide = m.Status(0)
_st_wide.code = 0x100
check(_st_wide.ok() is True, "Status.ok masks code to byte width")
_st_wide.code = 0x101
check(_st_wide.ok() is False, "Status.ok nonzero low byte is False")

# get_and_reset_ticker (0x6070c9c..0x6070cb5) and reset (0x6070bb7..0x6070bd0)
# loop over 1 << (shard_bits & 63) shards rather than all allocated shards.
_s_gr = m.StatisticsImpl(shard_bits=2)
_s_gr.shards[0].tickers[0] = 5
_s_gr.shards[1].tickers[0] = 9
_s_gr.shard_bits = 0
check(_s_gr.get_and_reset_ticker(0) == 5,
      "get_and_reset_ticker sums only 1<<(shard_bits&63) shards (0x6070caf)")
check(_s_gr.shards[0].tickers[0] == 0 and _s_gr.shards[1].tickers[0] == 9,
      "get_and_reset_ticker leaves shards past 1<<(shard_bits&63) untouched")

_s_rst = m.StatisticsImpl(shard_bits=2)
_s_rst.shards[0].histograms[0].record(10)
_s_rst.shards[1].histograms[0].record(20)
_s_rst.shard_bits = 64  # shl %cl,%rax masks cl & 63 == 0 -> 1 shard
_s_rst.reset()
check(_s_rst.shards[0].histograms[0].count == 0
      and _s_rst.shards[1].histograms[0].count == 1,
      "reset re-inits only 1<<(shard_bits&63) histogram shards (0x6070bca)")

_seed_bad = m.ThreadSeed(1)
_seed_bad.state = True
try:
    _seed_bad.next_state()
    check(False, "ThreadSeed.next_state rejects bool state")
except ValueError:
    check(True, "ThreadSeed.next_state rejects bool state")

# Regression: 0x6070af0..0x6070b18 is a do-while so nonzero shard_bits with (bits&63)==0 still zeroes shard 1.
_s_dw = m.StatisticsImpl(shard_bits=2)
for _sh in _s_dw.shards:
    _sh.tickers[5] = 9
_s_dw.shard_bits = 64
_s_dw.set_ticker(5, 7)
check([_sh.tickers[5] for _sh in _s_dw.shards] == [7, 0, 9, 9],
      "_set_core do-while zeroes shard 1 when shard_bits==64 (0x6070af0)")

# 0x606fbf9 / 0x6070dfb / 0x6070cc4 / 0x606ff5f: zero delegate qwords are null
for _z in (0, 1 << 64):
    _sz = m.StatisticsImpl(shard_bits=1, delegate=_z)
    check(_sz.delegate_ptr() is None,
          "StatisticsImpl normalizes zero delegate qword %r" % (_z,))
    _sz.delegate = _z
    check(_sz.delegate_ptr() is None,
          "delegate_ptr treats mutated zero qword %r as null" % (_z,))
    _sz.record_tick(0, 5, cpu=(1, 0))
    _sz.set_ticker(0, 9)
    check(_sz.get_and_reset_ticker(0) == 9,
          "tick/set/get_and_reset work with mutated zero delegate %r" % (_z,))
    _sz.record_histogram(0, 10, cpu=(1, 0))
    check(_sz.shards[0].histograms[0].count == 1,
          "record_histogram works with mutated zero delegate %r" % (_z,))
try:
    m.StatisticsImpl(shard_bits=1, delegate=False)
    check(False, "StatisticsImpl rejects bool False delegate")
except ValueError:
    check(True, "StatisticsImpl rejects bool False delegate")

print("%d checks passed" % CHECKS)
