"""Python model of RE-001 chain-histogram snapshot (node #115).

Models the behaviour pinned by research/work-items/
RE-001-chain-histogram-snapshot-115/ from the digest-verified work
binary (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
HashLinkListRep slot 0x90 (0x605feb0) rebuilds its entry index, measures
the per-bucket chain-length distribution into a stack HistogramImpl, renders
it and logs it. The model implements only the semantics established in the
packet; virtual dispatches (the slot-0x20 size source, the slot-0x18 node
allocator, the slot-0x08 comparator, the logger's slots) are injected as
callables, and the HistogramImpl record/render rules follow open PR #3371.
"""

import math

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# ---------------------------------------------------------------------------
# 0x605cfa0: block-size normalizer
# ---------------------------------------------------------------------------


def normalize_block_size(n):
    """Clamp to [0x1000, 0x80000000] then round up to a multiple of 16.

    n <= 0x1000 -> 0x1000; n >= 0x80000000 -> 0x80000000 (0x605cfb8 adds
    0x7ffff000 to %rax before returning); otherwise the smallest multiple
    of 16 >= n.
    """
    n &= (1 << 64) - 1
    if n <= 0x1000:
        return 0x1000
    if n >= 0x80000000:
        return 0x80000000
    if n & 0xF:
        return (n & ~0xF) + 0x10
    return n


# ---------------------------------------------------------------------------
# 0x61c4080: per-thread hash seed (libstdc++ _Hash_bytes over pthread_self)
# ---------------------------------------------------------------------------

_MURMUR_M = 0xC6A4A7935BD1E995
_MURMUR_R = 47
_MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    return value is None or (type(value) is int and (value & _MASK64) == 0)


def _hash_bytes(data, seed):
    """libstdc++ _Hash_bytes (MurmurHash64A) over data with the given seed."""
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
    the cached value. The insert advances the cached value in place.
    """

    SEED_CONSTANT = 0xC70F6907

    def __init__(self, tid_bytes):
        if isinstance(tid_bytes, memoryview):
            # bytes() would compact a strided view (or flatten a
            # multi-dimensional one) into a pthread_self buffer that
            # exists nowhere contiguously in the caller's buffer;
            # only a contiguous 1-D view spells it.
            if tid_bytes.ndim != 1 or not tid_bytes.c_contiguous:
                raise ValueError(
                    "tid_bytes must be a contiguous byte buffer")
            tid_bytes = tid_bytes.tobytes()
        self._tid_bytes = bytes(tid_bytes)
        self._cached = None

    def pointer(self):
        """Return the cached seed value, computing it on first use."""
        if self._cached is None:
            v = _hash_bytes(self._tid_bytes, self.SEED_CONSTANT) & 0x7FFFFFFF
            self._cached = v if v != 0 else 1
        return self._cached

    def store(self, value):
        self._cached = value & 0xFFFFFFFF


def mersenne_step(seed):
    """One 0x41a7 multiply mod (2**31 - 1), exactly as 0x605f340 does it.

    v = seed * 0x41a7; folded = (v & 0x7fffffff) + (v >> 31); when the
    32-bit sum overflows into bit 31, subtract 0x7fffffff once (the
    cmovs after the add, whose flags come from the add because lea
    does not touch flags). The result is the true modulus except that
    a true 0 is represented as 0x7fffffff.
    """
    # The seed is a native 31-bit word: bool/float spellings
    # alias the integer seed (True steps exactly like 1, a
    # float seed returns a float) instead of refusing.
    if type(seed) is not int:
        raise ValueError("seed must be an exact integer")
    # 0x605f4d5: mov (%rax),%edx zero-extends the 32-bit thread seed.
    v = (seed & 0xFFFFFFFF) * 0x41A7
    folded = (v & 0x7FFFFFFF) + (v >> 31)
    folded &= 0xFFFFFFFF
    if folded & 0x80000000:
        folded = (folded - 0x7FFFFFFF) & 0xFFFFFFFF
    return folded


def advance_seed(seed, step, count):
    """The insert's rehash seed advance (0x605f340, 0x605f4bc..0x605f5e1).

    Returns (new_seed, height). count is loaded as u16 (0x605f4c1:
    movzwl (%rbx),%edi) and step as u32 (0x605f4d7: mov 0x4(%rbx),%esi).
    When count <= 1 the loop is skipped and height stays 1. Otherwise
    the seed is multiplied until unsigned seed >= step (height = r12d,
    1..count-1; node allocation is (r12d + 1) * 8) or ecx == count
    (0x605f5ca: mov %edi,%r12d sets height = count; allocation is
    (count + 1) * 8).
    """
    # step/count are native words too: a float count never
    # equals the integer iteration counter, so the advance
    # could spin past its cap instead of refusing.
    if type(seed) is not int or type(step) is not int or type(count) is not int:
        raise ValueError("seed, step and count must be exact integers")
    count &= 0xFFFF
    step &= 0xFFFFFFFF
    if count <= 1:
        return seed, 1
    seed &= 0xFFFFFFFF
    r12 = 1
    while True:
        seed = mersenne_step(seed)
        ecx = r12 + 1
        if seed >= step:
            return seed, r12
        if ecx == count:
            return seed, count
        r12 = ecx


# ---------------------------------------------------------------------------
# HistogramImpl record/render rules (pinned by open PR #3371)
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


def _qword(value, name="value"):
    # A native qword field read exactly, as histogram_stats_115
    # already does for the same HistogramImpl: bool/float
    # spellings never alias, wide values wrap to 64 bits.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & _MASK64


def bucket_index(value):
    """First index j with BOUNDARIES[j] >= value; values at or above
    the ceiling return count - 1 (std::lower_bound rule, #3371)."""
    # The recorded value is a u64: bucket_index(-1) returned
    # bucket 0 while record(-1) masked to 2**64-1 and landed
    # in the last bucket, and True/1.5 spelled bucket 0/1.
    # Read the value at qword width like record does.
    value = _qword(value)
    lo, hi = 0, len(BOUNDARIES)
    while lo < hi:
        mid = (lo + hi) // 2
        if BOUNDARIES[mid] < value:
            lo = mid + 1
        else:
            hi = mid
    return min(lo, len(BOUNDARIES) - 1)


class Histogram:
    """The HistogramImpl inner record (0x606b130) plus the ToString
    renderer (0x606b6f0) as documented by #3371."""

    def __init__(self):
        self.buckets = [0] * len(BOUNDARIES)
        # 0x606b020: min initialized to ceiling (BOUNDARIES[-1]), max to 0.
        self.min = BOUNDARIES[-1]
        self.max = 0
        self.count = 0
        self.sum = 0
        self.sum_sq = 0

    def _buckets(self):
        # The bucket array is fixed storage, one qword per
        # boundary: a truncated list crashed record with a raw
        # IndexError and silently shortened the percentile /
        # render walks. Snapshot every bucket qword before any
        # field moves, like histogram_stats_115.
        if type(self.buckets) is not list \
                or len(self.buckets) != len(BOUNDARIES):
            raise ValueError(
                "buckets must hold %d entries" % len(BOUNDARIES))
        return [_qword(b, "bucket") for b in self.buckets]

    def record(self, value):
        value = _qword(value)
        buckets = self._buckets()
        cur_min = _qword(self.min, "min")
        cur_max = _qword(self.max, "max")
        count = _qword(self.count, "count")
        total = _qword(self.sum, "sum")
        sum_sq = _qword(self.sum_sq, "sum of squares")
        idx = bucket_index(value)
        buckets[idx] = (buckets[idx] + 1) & _MASK64
        self.buckets[:] = buckets
        # 0x606b15b..0x606b16b: unsigned comparisons against min (+0x00) and max (+0x08).
        if value < cur_min:
            self.min = value
        if value > cur_max:
            self.max = value
        self.count = (count + 1) & _MASK64
        self.sum = (total + value) & _MASK64
        self.sum_sq = (sum_sq + value * value) & _MASK64

    def average(self):
        # 0x606b540: sum (+0x18) and count (+0x10) convert to double
        # separately (0x606b55e/0x606b56c) before the divsd at
        # 0x606b571; exact int/int division rounds the rational
        # instead and can land 1 ulp away for large qwords.
        return float(self.sum) / float(self.count) if self.count else 0.0

    def stddev(self):
        if not self.count:
            return 0.0
        c = float(self.count)
        var = (c * float(self.sum_sq) - float(self.sum) * float(self.sum)) / (c * c)
        return math.sqrt(var) if var > 0 else 0.0

    def median(self):
        return self.percentile(50.0)

    def percentile(self, p):
        count = _qword(self.count, "count")
        if not count:
            return 0.0
        if type(p) not in (int, float):
            raise ValueError("percentile must be an exact number")
        buckets = self._buckets()
        cur_min = _qword(self.min, "min")
        cur_max = _qword(self.max, "max")
        # 0x606b260: walk all 109 buckets (empty included) wrapping
        # cumulative mod 2**64, stop when cumulative >= rank (jae
        # 0x606b2fd), interpolate (empty bucket -> float(lo)), and
        # clamp to [min, max].
        rank = (float(p) / 100.0) * float(count)
        seen = 0
        for i, c in enumerate(buckets):
            prev = seen
            seen = (seen + c) & _MASK64
            # 0x606b2a4..0x606b2ad / 0x606b2ee..0x606b2fb: cvtsi2sd then
            # comisd compares (double)cumulative against threshold, not
            # exact integer seen against float rank.
            if float(seen) >= rank:
                lo = 0 if i == 0 else BOUNDARIES[i - 1]
                hi = BOUNDARIES[i]
                if c == 0:
                    value = float(lo)
                else:
                    frac = (rank - float(prev)) / float(c)
                    value = float(lo) + frac * float(hi - lo)
                return min(max(value, float(cur_min)),
                           float(cur_max))
        return float(cur_max)

    def render(self):
        """The renderer's exact line shapes (see #3371)."""
        buckets = self._buckets()
        count = _qword(self.count, "count")
        cur_min = _qword(self.min, "min")
        cur_max = _qword(self.max, "max")
        lines = []
        lines.append("Count: %d Average: %.4f  StdDev: %.2f\n"
                     % (count, self.average(), self.stddev()))
        if count:
            lines.append("Min: %d  Median: %.4f  Max: %d\n"
                         % (cur_min, self.median(), cur_max))
        else:
            lines.append("Min: %d  Median: %.4f  Max: %d\n"
                         % (0, 0.0, 0))
        lines.append("Percentiles: P50: %.2f P75: %.2f P99: %.2f "
                     "P99.9: %.2f P99.99: %.2f\n"
                     % (self.percentile(50.0), self.percentile(75.0),
                        self.percentile(99.0), self.percentile(99.9),
                        self.percentile(99.99)))
        lines.append("-" * 54 + "\n")
        # 0x606b93b computes the scale once. Moving the division past
        # either multiply changes the last bit at rounding boundaries.
        scale = 100.0 / count if count else 0.0
        cum = 0
        for i, c in enumerate(buckets):
            if c == 0:
                continue
            pct = c * scale
            # 0x606b977: add %rax, %r15 wraps cumulative sum mod 2**64.
            cum = (cum + c) & _MASK64
            cum_pct = cum * scale
            lo = 0 if i == 0 else BOUNDARIES[i - 1]
            # The renderer (0x606b6f0) rounds the bar half up --
            # int(pct / 5 + 0.5), with the 0.5 constant at .rodata
            # 0x459490 -- not Python's banker's rounding, which
            # gives 2 hashes for a 12.5% bucket instead of 3.
            lines.append("%c %7d, %7d ] %8d %7.3f%% %7.3f%% %s\n"
                         % ("[" if i == 0 else "(", lo, BOUNDARIES[i], c,
                            pct, cum_pct, "#" * int(pct / 5 + 0.5)))
        return "".join(lines)


# ---------------------------------------------------------------------------
# 0x605dd90: rocksdb::Arena (observable state only)
# ---------------------------------------------------------------------------


class Arena:
    """The Arena built by 0x605dd90 (vtable 0x64d1fb8).

    block_size is the normalized hint; each of the two tables holds a
    64-byte slot block and a 512-byte data block; the tail struct
    carries the 0x800 constants and the rounded arg4.
    """

    SIZE = 0x8F0

    def __init__(self, size_hint, arg3=0, arg4=0):
        # 0x605df56 (test %r12,%r12) / 0x605df80 (test %r13,%r13): 64-bit registers.
        arg3 = arg3 & _MASK64
        arg4 = arg4 & _MASK64
        self.normalized_size = normalize_block_size(size_hint)
        self.slot_blocks = 2  # two 64-byte blocks (8 slots each)
        self.data_blocks = 2  # two 512-byte blocks
        self.tail = {
            "size_ptr": "out+0x810",
            "base_ptr": "out+0x10",
            "const_a": 0x800,
            "rounded_arg4": (arg4 if arg4 == 0 or arg4 >= self.normalized_size
                             else ((self.normalized_size - 1) // arg4 + 1) * arg4),
            "const_b": 0x800,
            "arg3": arg3,
        }
        self.counter_add_calls = []
        if arg3 != 0:
            # counter_add 0x605e830(arg3, 0x800)
            self.counter_add_calls.append((arg3, 0x800))


# ---------------------------------------------------------------------------
# 0x605f290 / 0x605f340: the 0x38-byte index
# ---------------------------------------------------------------------------


class Index38:
    """The index built by 0x605f290 and grown by 0x605f340.

    count/divisor/step mirror the struct fields; array A holds
    count+1 zeroed head slots, array B holds count tail pointers all
    starting at A; insert splices keys into the one level-0 list headed
    at A, ordered by the injected comparator, advancing the shared
    thread seed and growing the arrays exactly as the binary's
    arithmetic dictates.
    """

    SIZE = 0x38

    def __init__(self, count, divisor, key_obj, allocator, thread_seed):
        self.count = count
        self.divisor = divisor
        self.step = 0x80000000 // divisor
        self.key_obj = key_obj
        self.allocator = allocator
        self.thread_seed = thread_seed
        self.array_a = [None] * (count + 1)  # heads, zeroed
        self.array_b = [self.array_a] * count  # tails, all start at A
        self.capacity = 1  # +0x20
        self.size_marker = 1  # +0x30
        self.chains = {0: []}  # level 0: every key, in comparator order

    def insert(self, key, comparator):
        """Insert one key into the single comparator-ordered list."""
        # 0x605f340 never hashes the key: it only reaches the comparator
        # (0x605f36c, 0x605f3a0, 0x605f3ee) and the new node (0x605f547,
        # 0x605f552). The 0x41a7 multiply at 0x605f4f3 takes the thread
        # seed loaded at 0x605f4d5. The full search starts at the one head
        # (+0x18); the shortcut at 0x605f450 reuses the predecessors saved
        # at +0x28, which lie in the same list. Each node has height >= 1,
        # so the splice at 0x605f560..0x605f587 always links level 0.
        chain = self.chains[0]
        # Advance while the listed key compares below the new key.
        pos = 0
        while pos < len(chain) and comparator(chain[pos], key) < 0:
            pos += 1
        chain.insert(pos, key)
        # Every path of 0x605f340 reaches the seed call at 0x605f4bc: the
        # scan exit (0x605f425), the +0x30 <= 1 exit (0x605f456) and both
        # tail-fill exits (0x605f4b1/0x605f4b8, 0x605f6d0). No chain length
        # is tested, so each insert advances the seed and draws a height.
        seed = self.thread_seed.pointer()
        seed, new_size = advance_seed(seed, self.step, self.count)
        self.thread_seed.store(seed)
        # 0x605f530..0x605f533: cmp %r12d,%eax; jl grows +0x20 only.
        if self.capacity < new_size:
            self.capacity = new_size
        # 0x605f590: mov %r12d,0x30(%rbx) writes the new height unconditionally.
        self.size_marker = new_size


# ---------------------------------------------------------------------------
# 0x5fcef60: level-gated log dispatch
# ---------------------------------------------------------------------------


class LogGate:
    """The log gate: slot 0x40 returns the level; <= 1 emits through
    slot 0x28 with level 1, > 1 drops the message."""

    def __init__(self, level_fn, emit_fn):
        self.level_fn = level_fn
        self.emit_fn = emit_fn
        self.emitted = []

    def log(self, fmt, *args):
        # 0x5fcf006: cmp $0x1,%al; jbe 0x5fcf028 compares unsigned low byte %al.
        if (self.level_fn() & 0xFF) > 1:
            return False
        rendered = fmt % args if args else fmt
        self.emit_fn(1, rendered)
        self.emitted.append(rendered)
        return True


# ---------------------------------------------------------------------------
# 0x605feb0: the host — rebuild, measure, report
# ---------------------------------------------------------------------------

LOG_FORMAT = "hashLinkedList Entry distribution among buckets: %s"


class HashLinkListRep:
    """The rep object (this) behind the host: bucket array, key object,
    logger, report flag."""

    def __init__(self, buckets, key_obj, logger, report_flag, size_source):
        self.buckets = buckets  # list of chain heads (or None)
        self.key_obj = key_obj
        self.logger = logger
        self.report_flag = report_flag
        self.size_source = size_source  # slot-0x20 size getter


def rebuild_and_report(rep, allocator, thread_seed, comparator):
    """The host 0x605feb0 end to end.

    Builds an Arena from the rep's size source, builds a 12-bucket /
    divisor-4 index, walks every bucket's chains inserting each entry
    (counting per bucket), records each per-bucket count into a stack
    histogram when the report flag is set, renders and logs the
    histogram, and returns (iterator, histogram, rendered_text).
    The iterator is modelled as the (index, arena) pair the binary
    installs under the FullListIterator vtable.
    """
    arena = Arena(rep.size_source(), 0, 0)
    index = Index38(0xC, 0x4, rep.key_obj, allocator, thread_seed)
    hist = Histogram()
    # 0x605ffa7 / 0x606005b: cmpb $0x0, 0x44(%rbp) tests only the low byte.
    report_enabled = (
        bool(rep.report_flag & 0xFF)
        if type(rep.report_flag) is int
        else bool(rep.report_flag)
    )
    for head in rep.buckets:
        count = 0
        node = None if _is_null_qword(head) else head
        if node is not None and node.next is node:
            # 0x60600ec/0x60600ef: a head linked to itself is a sub-index
            # block, so 0x6060130..0x6060169 walks level 0 of the index
            # embedded at +0x10 instead of the +0x00 links.
            for key in node.index.chains[0]:
                index.insert(key, comparator)
                count += 1
            node = None
        while not _is_null_qword(node):
            index.insert(node.key, comparator)
            count += 1
            node = node.next
        if report_enabled:
            hist.record(count)
    rendered = ""
    if report_enabled and not _is_null_qword(rep.logger):
        rendered = hist.render()
        gate = LogGate(rep.logger.level, rep.logger.emit)
        gate.log(LOG_FORMAT, rendered)
    iterator = {"index": index, "arena": arena,
                "vtable": 0x64D2090}  # FullListIterator
    return iterator, hist, rendered


class ChainNode:
    def __init__(self, key, nxt=None):
        self.key = key
        self.next = nxt


class IndexBucket:
    """A converted bucket head: the 0x48-byte block whose +0x00 link is
    itself (0x605fb9a) and whose +0x10 is an embedded Index38."""

    def __init__(self, index):
        self.next = self
        self.index = index


class FakeLogger:
    def __init__(self, level):
        self._level = level
        self.emitted = []

    def level(self):
        return self._level

    def emit(self, level, text):
        self.emitted.append((level, text))
