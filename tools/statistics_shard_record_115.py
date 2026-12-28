"""Python model of RE-001 StatisticsImpl shard record (node #115).

Models the behaviour pinned by research/work-items/
RE-001-statistics-shard-record-115/ from the digest-verified work
binary (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
StatisticsImpl records tickers and histograms into a per-CPU sharded
store. The shard is picked by a CPUID logical-processor count
(0x60d5cd0); when CPUID is unavailable the per-thread LCG seed
(0x61c4080) is advanced instead. The ticker slot 0xb0 (0x606fba0)
and the histogram slots 0xd0/0xd8 (0x606ffd0/0x606fef0) are the
StatisticsImpl vtable methods; the histogram record reaches the
per-shard HistogramImpl record through its vtable slot 0x20, the
record thunk 0x606b1c0.

The _Hash_bytes / ThreadSeed / mersenne_step helpers and the
Histogram record rules are reused from open PR #3575
(RE-001-chain-histogram-snapshot-115), whose model in turn follows
open PR #3371 for the 109 bucket boundaries; the record impl
(0x606b130) and the seed (0x61c4080) are re-shipped byte-identical
from #3575 in this packet.
"""

import math

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Shard-store layout (established by the re-shipped ctor 0x6071a00
# and shard-store builder 0x60716d0 from open PR #3572):
# this+0x20 level byte, this+0x28 delegate, this+0x60 records base,
# this+0x68 bucket exponent. Each shard is 0xce40 bytes: a 0x598-byte
# header holding the ticker counters (8 bytes each), then 53 records
# of 0x3c8 bytes (HistogramImpl, vtable 0x64d2b80) at shard+0x598.
SHARD_SIZE = 0xCE40
HEADER_SIZE = 0x598
RECORD_SIZE = 0x3C8
RECORD_COUNT = 53
TICKER_MAX = 0xB1          # ticker ids 0..0xb1 inclusive are recorded
HISTOGRAM_FORWARD_MAX = 0x33  # only hist ids 0..0x33 are forwarded
MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # 0x606fbf9 / 0x606ff5f / 0x6070054: test %rdi,%rdi skips null 64-bit delegate pointers.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact(value, name, mask=MASK64):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _signed(value, name, bits=32):
    value = _exact(value, name, (1 << bits) - 1)
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def _bytes(value, name):
    # Exact buffer types only: a bytes/bytearray subclass can
    # override __bytes__ and substitute a different pthread_self/hash buffer
    # than the buffer it was constructed with.
    if type(value) in (bytes, bytearray):
        return bytes(value)
    if type(value) is memoryview:
        if value.ndim != 1 or not value.c_contiguous:
            # cast("B") flattens a multi-dimensional (or 0-d)
            # C-contiguous view into a 1-D byte string nobody
            # supplied flat; only a contiguous 1-D view spells
            # the buffer (a wide-format 1-D view still measures
            # in underlying bytes).
            raise ValueError("%s must be a contiguous byte buffer" % name)
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)

# ---------------------------------------------------------------------------
# 0x60d5cd0: CPUID logical-processor picker
# ---------------------------------------------------------------------------


def cpuid_logical_count(max_leaf, leaf1_ebx):
    """The picker's exact rule.

    cpuid leaf 0 gives the max leaf in eax; when it is 0 the picker
    returns -1. Otherwise cpuid leaf 1 is read and the count is
    EBX >> 24 (the maximum number of addressable logical-processor
    IDs). max_leaf / leaf1_ebx are the injected cpuid results.
    """
    # Both cpuid results are dwords; leaf 1 is unread when the
    # max leaf is 0 (the picker returns -1 first).
    if _exact(max_leaf, "max leaf", 0xFFFFFFFF) == 0:
        return -1
    return (_exact(leaf1_ebx, "leaf1 ebx", 0xFFFFFFFF) >> 24) & 0xFF


def pick_shard(source_value, exponent):
    """Shard index as computed at 0x606fbd2..0x606fbde / 0x606ff1c..0x606ff28 /
    0x6070011..0x607001d: 32-bit `shl %cl,%edx; lea -1(%rdx),%eax; and %esi,%eax`.

    The x86-64 32-bit shift masks the count mod 32 (`exponent & 31`), so
    `mask = ((1 << (exponent & 31)) - 1) & 0xffffffff`, and the 32-bit `and`
    reads only the low 32 bits of `source_value` (never setting bit 31).
    """
    if type(exponent) is not int or not 0 <= exponent <= 63:
        raise ValueError("exponent must be an exact count 0..63")
    edx = (1 << (exponent & 31)) & 0xFFFFFFFF
    mask = (edx - 1) & 0xFFFFFFFF
    return _exact(source_value, "shard source", 0xFFFFFFFF) & mask


# ---------------------------------------------------------------------------
# 0x61c4080: per-thread hash seed (libstdc++ _Hash_bytes over
# pthread_self); reused from open PR #3575.
# ---------------------------------------------------------------------------

_MURMUR_M = 0xC6A4A7935BD1E995
_MURMUR_R = 47
_MASK64 = (1 << 64) - 1


def _hash_bytes(data, seed):
    """libstdc++ _Hash_bytes (MurmurHash64A) over data with the given seed."""
    data = _bytes(data, "hash data")
    seed = _exact(seed, "hash seed")
    h = (seed ^ ((len(data) * _MURMUR_M) & _MASK64)) & _MASK64
    nblocks = len(data) // 8
    for i in range(nblocks):
        k = int.from_bytes(data[i * 8:(i + 1) * 8], "little")
        k = (k * _MURMUR_M) & _MASK64
        k ^= k >> _MURMUR_R
        k = (k * _MURMUR_M) & _MASK64
        h ^= k
        h = (h * _MURMUR_M) & _MASK64
    tail = data[nblocks * 8:]
    if tail:
        # _Hash_bytes folds the tail little-endian into the low bytes.
        h ^= int.from_bytes(tail, "little")
        h = (h * _MURMUR_M) & _MASK64
    h ^= h >> _MURMUR_R
    h = (h * _MURMUR_M) & _MASK64
    h ^= h >> _MURMUR_R
    return h


class ThreadSeed:
    """The per-thread cached seed at thread-0x20 (pointer at thread-0x10).

    First use computes _Hash_bytes(&pthread_self, 8, 0xc70f6907) &
    0x7fffffff (or 1 when that is 0) and caches it; later uses return
    the cached value. Callers advance the cached value in place.
    """

    SEED_CONSTANT = 0xC70F6907

    def __init__(self, tid_bytes):
        tid_bytes = _bytes(tid_bytes, "pthread_self bytes")
        if len(tid_bytes) != 8:
            raise ValueError("pthread_self is one qword (8 bytes)")
        self._tid_bytes = tid_bytes
        self._cached = None

    def pointer(self):
        """Return the cached seed value, computing it on first use."""
        if self._cached is None:
            v = _hash_bytes(self._tid_bytes, self.SEED_CONSTANT) & 0x7FFFFFFF
            self._cached = v if v != 0 else 1
        return _exact(self._cached, "cached seed", 0xFFFFFFFF)

    def store(self, value):
        self._cached = _exact(value, "seed", 0xFFFFFFFF)


def mersenne_step(seed):
    """One 0x41a7 multiply mod (2**31 - 1), exactly as the binary does it.

    v = seed * 0x41a7; folded = (v & 0x7fffffff) + (v >> 31); when the
    32-bit sum overflows into bit 31, subtract 0x7fffffff once (the
    cmovs after the add, whose flags come from the add because lea
    does not touch flags). The result is the true modulus except that
    a true 0 is represented as 0x7fffffff.
    """
    v = _exact(seed, "seed", 0xFFFFFFFF) * 0x41A7
    folded = (v & 0x7FFFFFFF) + (v >> 31)
    folded &= 0xFFFFFFFF
    if folded & 0x80000000:
        folded = (folded - 0x7FFFFFFF) & 0xFFFFFFFF
    return folded


# ---------------------------------------------------------------------------
# HistogramImpl record (0x606b130 via the thunk 0x606b1c0); the 109
# generated bucket boundaries follow open PR #3371.
# ---------------------------------------------------------------------------


def generate_boundaries():
    """The 109 generated bucket boundaries (see #3371).

    Seed [1, 2]; cur starts at 3.0 and grows by 1.5; a pushed value
    above 109 is divided by 10 (integer) at least once, repeating
    while the pre-division value exceeds 1099, counting a factor of
    10 each time, then multiplied back.
    Stops when cur reaches 2**64.
    """
    out = [1, 2]
    cur = 3.0
    while cur < 2 ** 64:
        v = int(cur)
        if v > 109:
            f = 1
            while True:
                prev = v
                v //= 10
                f *= 10
                if prev <= 1099:
                    break
            v *= f
        out.append(v)
        cur *= 1.5
    return out


BOUNDARIES = generate_boundaries()


def bucket_index(value):
    """First index j with BOUNDARIES[j] >= value; values at or above
    the ceiling return count - 1 (std::lower_bound rule, #3371)."""
    value = _exact(value, "histogram value")
    lo, hi = 0, len(BOUNDARIES)
    while lo < hi:
        mid = (lo + hi) // 2
        if BOUNDARIES[mid] < value:
            lo = mid + 1
        else:
            hi = mid
    return min(lo, len(BOUNDARIES) - 1)


class Histogram:
    """The HistogramImpl inner record (0x606b130) as documented by #3371."""

    def __init__(self):
        self.buckets = [0] * len(BOUNDARIES)
        # 0x606b020 shared init: min initialized to ceiling BOUNDARIES[-1], max to 0.
        self.min = BOUNDARIES[-1]
        self.max = 0
        self.count = 0
        self.sum = 0
        self.sum_sq = 0

    def _fields(self):
        # Every stored qword validates before any mutation/read.
        if type(self.buckets) is not list \
                or len(self.buckets) != len(BOUNDARIES):
            raise ValueError("buckets must hold the 109 counters")
        buckets = [_exact(c, "bucket count") for c in self.buckets]
        lo = None if self.min is None else _exact(self.min, "min")
        hi = None if self.max is None else _exact(self.max, "max")
        return (buckets, lo, hi, _exact(self.count, "count"),
                _exact(self.sum, "sum"), _exact(self.sum_sq, "sum_sq"))

    def record(self, value):
        value = _exact(value, "histogram value")
        buckets, lo, hi, count, total, total_sq = self._fields()
        buckets[bucket_index(value)] = \
            (buckets[bucket_index(value)] + 1) & MASK64
        self.buckets = buckets
        # record.txt 0x606b15b..0x606b16b: unsigned cmp against +0x00 (min) and +0x08 (max).
        self.min = value if (lo is None or value < lo) else lo
        self.max = value if (hi is None or value > hi) else hi
        self.count = (count + 1) & MASK64
        self.sum = (total + value) & MASK64
        self.sum_sq = (total_sq + value * value) & MASK64

    def average(self):
        _b, _lo, _hi, count, total, _sq = self._fields()
        # 0x606b540: sum and count convert to double separately
        # (0x606b55e/0x606b56c) before the divsd at 0x606b571;
        # exact int/int division rounds the rational instead and
        # can land 1 ulp away for large qwords.
        return float(total) / float(count) if count else 0.0

    def stddev(self):
        _b, _lo, _hi, count, total, total_sq = self._fields()
        if not count:
            return 0.0
        # 0x606b61e..0x606b640: (n*sumsq - sum*sum) / (n*n) in doubles;
        # a negative quotient returns 0.0.
        n = float(count)
        total = float(total)
        var = (float(total_sq) * n - total * total) / (n * n)
        return math.sqrt(var) if var > 0 else 0.0

    def median(self):
        return self.percentile(50.0)

    def percentile(self, p):
        if type(p) not in (int, float) or p != p \
                or p in (float("inf"), float("-inf")) \
                or not 0 <= p <= 100:
            raise ValueError("percentile must be a finite 0..100")
        buckets, lo_field, hi_field, count, _t, _sq = self._fields()
        if not count:
            return 0.0
        if lo_field is None or hi_field is None:
            raise ValueError("recorded histogram has no min/max")
        # The renderer's percentile helper (0x606b260) walks every
        # bucket (empty ones included) until the running total
        # reaches count * (p / 100), interpolates inside that
        # bucket -- an empty bucket contributes its lower
        # boundary -- and clamps the result to [min, max]; running
        # past the last bucket returns max. Skipping empty buckets
        # and returning the raw interpolation (or the ceiling past
        # the end) reported values outside the recorded range: a
        # single recorded 100 read back below 100 at p0 and above
        # it at p100.
        threshold = float(count) * (float(p) / 100.0)
        cumulative = 0
        previous = 0
        for i, c in enumerate(buckets):
            cumulative = (cumulative + c) & MASK64
            if float(cumulative) >= threshold:
                lo = 0 if i == 0 else BOUNDARIES[i - 1]
                hi = BOUNDARIES[i]
                if c == 0:
                    value = float(lo)
                else:
                    frac = (threshold - float(previous)) / float(c)
                    value = float(lo) + frac * float(hi - lo)
                return min(max(value, float(lo_field)),
                           float(hi_field))
            previous = cumulative
        return float(hi_field)


# ---------------------------------------------------------------------------
# StatisticsImpl shard store and record slots
# ---------------------------------------------------------------------------


class Shard:
    """One 0xce40-byte shard: 178 ticker counters, then 53 records."""

    def __init__(self):
        self.tickers = [0] * (TICKER_MAX + 1)
        self.records = [Histogram() for _ in range(RECORD_COUNT)]


class StatisticsImpl:
    """The StatisticsImpl object as the record slots see it.

    level is the +0x20 byte (the ctor writes 3); delegate is the
    +0x28 pointer (None when the ctor's argument was zeroed);
    exponent is the +0x68 bucket exponent and shards the records
    base at +0x60. slot_d8 holds the object's vtable slot 0xd8
    target: the canonical 0x606fef0 by default, or an override
    callable taking (stats, hist_id, value).
    """

    CANONICAL_D8 = 0x606FEF0

    def __init__(self, level=3, exponent=3, delegate=None):
        self.level = _exact(level, "level", 0xFF)
        if type(exponent) is not int or not 0 <= exponent <= 10:
            raise ValueError("exponent must be an exact count 0..10 "
                             "(the shard-store allocation bound)")
        self.delegate = delegate
        self.exponent = exponent
        self.shards = [Shard() for _ in range(1 << exponent)]
        self.slot_d8 = self.CANONICAL_D8

    def _validate_store(self):
        if type(self.exponent) is not int \
                or not 0 <= self.exponent <= 10:
            raise ValueError("exponent must be an exact count 0..10")
        if type(self.shards) is not list \
                or len(self.shards) != (1 << self.exponent):
            raise ValueError("shard store does not match exponent")
        seen_shards = set()
        seen_records = set()
        for shard in self.shards:
            # Shards/records are distinct store slots: the same
            # object filed under two indices would make a record
            # in one shard appear in the other.
            if id(shard) in seen_shards:
                raise ValueError("shard aliases another shard in store")
            seen_shards.add(id(shard))
            if isinstance(shard, Shard) and type(shard.records) is list:
                for record in shard.records:
                    if id(record) in seen_records:
                        raise ValueError(
                            "record aliases another record in store")
                    seen_records.add(id(record))
            if not isinstance(shard, Shard) \
                    or type(shard.tickers) is not list \
                    or len(shard.tickers) != TICKER_MAX + 1 \
                    or type(shard.records) is not list \
                    or len(shard.records) != RECORD_COUNT:
                raise ValueError("malformed shard in store")
            # Every counter/record validates before the seed can
            # advance in _shard_for, so refusal is atomic.
            for counter in shard.tickers:
                _exact(counter, "ticker counter")
            for record in shard.records:
                if not isinstance(record, Histogram):
                    raise ValueError("malformed record in store")
                record._fields()

    def _shard_for(self, cpu_count, seed):
        """Shard pick shared by all three record slots.

        Returns (shard_index, used_seed). When the picker returns a
        negative count the caller's per-thread seed is advanced by
        one mersenne step and that value picks the shard.
        """
        cpu_count = _signed(cpu_count, "cpu count")
        if cpu_count >= 0:
            # The seed is unread on the CPUID arm.
            return pick_shard(cpu_count, self.exponent), None
        if not isinstance(seed, ThreadSeed):
            raise ValueError("seed must be a ThreadSeed")
        new_seed = mersenne_step(seed.pointer())
        seed.store(new_seed)
        return pick_shard(new_seed, self.exponent), new_seed

    def record_ticker(self, ticker_id, value, cpu_count, seed):
        """Slot 0xb0 (0x606fba0): record one ticker value.

        Returns True when the value was recorded. The level gate
        (level byte == 0) and the id gate (id > 0xb1) both return
        without recording and without forwarding. The delegate, when
        present, receives the same (id, value) through its slot 0xb0.
        """
        ticker_id = _exact(ticker_id, "ticker id", 0xFFFFFFFF)
        if ticker_id > TICKER_MAX:
            return False
        if _exact(self.level, "level", 0xFF) == 0:
            return False
        # Value, store, counter and delegate all validate before
        # the counter moves or the seed advances.
        value = _exact(value, "ticker value")
        self._validate_store()
        if not _is_null_qword(self.delegate) and not callable(
                getattr(self.delegate, "record_ticker", None)):
            raise ValueError("delegate has no record_ticker slot")
        shard_index, _ = self._shard_for(cpu_count, seed)
        shard = self.shards[shard_index]
        counter = _exact(shard.tickers[ticker_id], "ticker counter")
        shard.tickers[ticker_id] = (counter + value) & MASK64
        if not _is_null_qword(self.delegate):
            self.delegate.record_ticker(ticker_id, value, cpu_count, seed)
        return True

    def record_histogram(self, hist_id, value, cpu_count, seed):
        """Slot 0xd8 (0x606fef0): record one histogram sample.

        Returns True when the sample was recorded. The level gate
        (level <= 1) returns without recording and without
        forwarding. The sample lands in the picked shard's record
        hist_id through its slot 0x20 (the record thunk). The
        delegate, when present, receives the same (id, value)
        through its slot 0xd8 only when hist_id <= 0x33.
        """
        if _exact(self.level, "level", 0xFF) <= 1:
            return False
        hist_id = _exact(hist_id, "histogram id", 0xFFFFFFFF)
        if hist_id >= RECORD_COUNT:
            raise ValueError("histogram id past the record store")
        value = _exact(value, "histogram value")
        self._validate_store()
        if hist_id <= HISTOGRAM_FORWARD_MAX \
                and not _is_null_qword(self.delegate) and not callable(
                    getattr(self.delegate, "record_histogram", None)):
            raise ValueError("delegate has no record_histogram slot")
        shard_index, _ = self._shard_for(cpu_count, seed)
        shard = self.shards[shard_index]
        shard.records[hist_id].record(value)
        if hist_id <= HISTOGRAM_FORWARD_MAX and not _is_null_qword(self.delegate):
            self.delegate.record_histogram(hist_id, value, cpu_count, seed)
        return True

    def record_histogram_entry(self, hist_id, value, cpu_count, seed):
        """Slot 0xd0 (0x606ffd0): histogram entry with a canonical check.

        When this object's slot 0xd8 is not the canonical 0x606fef0,
        the call is tail-dispatched to that slot instead (the level
        gate is not consulted); otherwise the canonical body above
        runs. Returns whatever the dispatched call returns.
        """
        if callable(self.slot_d8):
            # 0x6070078..0x607007f: the tail jump restores the qword value from
            # %rbx to %rdx and leaves the id in %esi, a uint32_t argument (the
            # canonical slot reads it as a dword too).
            hist_id = _exact(hist_id, "histogram id", 0xFFFFFFFF)
            value = _exact(value, "histogram value")
            return self.slot_d8(self, hist_id, value, cpu_count, seed)
        if _exact(self.slot_d8, "slot 0xd8") != self.CANONICAL_D8:
            raise ValueError("slot 0xd8 must be callable or canonical")
        return self.record_histogram(hist_id, value, cpu_count, seed)
