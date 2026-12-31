"""Python model of the node #115 StatisticsImpl locked read accessors.

Reconstructed from the node #115 binary (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)
under RE-001; evidence packet
research/work-items/RE-001-locked-ticker-read-115/.

The three routines pinned here are the StatisticsImpl vtable
slots 0x98/0xa0/0xa8 (primary vtable 0x64d2d88, typeinfo
N7rocksdb14StatisticsImplE, base N7rocksdb10StatisticsE):
    0x6070490  slot 0x98  locked ticker count
    0x6070610  slot 0xa0  locked histogram percentiles
    0x6070700  slot 0xa8  locked histogram text (sret)
All three share one discipline: lock the mutex at this+0x38,
delegate to an unlocked helper (the ticker getter 0x6070430 or
the histogram builder 0x6070500), unlock, and on any exception
unlock (destroying the built temp first when one exists) and
resume unwinding. The two internal callers of the raw getter
(ToString 0x6070810 and the slot-0xf0 fill 0x6076030) call it
directly because they already hold the lock; the three slots
here are the public thread-safe path and are reached only
through the vtable (zero direct calls anywhere in the binary).

Object layout (StatisticsImpl, from #3362/#3378/#3386):
    this+0x20  u8 enabled flag (slot-0xb0 record gate)
    this+0x28  StatisticsOptions record pointer
    this+0x38  pthread mutex (the lock these accessors take)
    this+0x60  shard-store base pointer
    this+0x68  u8 shard_bits; shard count is 2**shard_bits
    shard s is 0xce40 bytes at base + s*0xce40
    shard+id*8         u64 ticker counter for ticker id
    shard+0x598+id*0x3c8  HistogramImpl record for histogram id
    (0x598 + 53*0x3c8 == 0xce00, leaving a 0x40 tail per shard
    whose contents are an open unknown)

The HistogramImpl snapshot semantics (boundaries, percentile
interpolation, text rendering) follow the RE-001-histogram-
stats-family-115 packet (#3371); the percentile struct is the
9-field record of 0x606bce0 (vtable slot 0x78) and the text is
the 0x606b6f0 renderer (vtable slot 0x30).

Unsigned 64-bit arithmetic wraps (the binary adds with plain
64-bit `add`); doubles use the binary's unsigned-conversion
fixup, which is round-to-nearest-even, identical to a direct
u64->double conversion.
"""

import math
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



MASK64 = (1 << 64) - 1
TWO63 = 1 << 63
TWO64 = 1 << 64

TARGET_SHA256 = ("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f"
                 "249e98c3867b5301")

# StatisticsImpl primary vtable (0x64d2d88) and its three locked
# reads. The full 32-slot table is STATISTICS_IMPL_VTABLE below.
STATISTICS_IMPL_VTABLE = 0x64D2D88
STATISTICS_IMPL_TYPEINFO = 0x64D2CF8
STATISTICS_IMPL_TYPEINFO_NAME = "N7rocksdb14StatisticsImplE"
STATISTICS_TYPEINFO = 0x64D2CE0
STATISTICS_TYPEINFO_NAME = "N7rocksdb10StatisticsE"
LOCKED_TICKER_READ = 0x6070490       # slot 0x98
LOCKED_PERCENTILES = 0x6070610       # slot 0xa0
LOCKED_HISTOGRAM_TEXT = 0x6070700    # slot 0xa8
TICKER_GETTER = 0x6070430
HISTOGRAM_BUILDER = 0x6070500
MUTEX_LOCK = 0x60D5230
MUTEX_UNLOCK = 0x60D52F0
SIZED_DELETE = 0x5D8B3B0             # GOT slot 0x64ed2f0
TOSTRING = 0x6070810                 # slot 0xe8
TICKER_MAP_FILL = 0x6076030          # slot 0xf0

# Shard-store layout.
SHARD_SIZE = 0xCE40
SHARD_BITS_MAX = 8                   # observed; see README unknowns
HISTOGRAM_BASE = 0x598
HISTOGRAM_SIZE = 0x3C8
TICKER_MAX = 0xB1                    # slot-0xb0 record gate (cited)

# Double constants read from the binary (.rodata), as in #3371.
PCT_DIVISOR = 100.0        # 0x459498, percentile threshold divisor
P50_CONST = 50.0           # 0x459950
P75_CONST = 75.0           # 0x459c50
P95_CONST = 95.0           # 0x459640
P99_CONST = 99.0           # 0x459258
P99_9_CONST = 99.9         # 0x459ce8
P99_99_CONST = 99.99       # 0x459080
GROWTH_FACTOR = 1.5        # 0x4596c8, boundary generator multiplier
BOUNDARY_SEED0 = 1         # .rodata 0x453950, first qword
BOUNDARY_SEED1 = 2         # .rodata 0x453958, second qword
ROUND_KEEP_BELOW = 109     # 0x6d, values at or below keep exact
ROUND_LOOP_LIMIT = 1099    # 0x44b, divide-while-above limit
HASH_BAR_DIVISOR = 5.0     # 0x4593d0, one '#' per 5 percent
HASH_BAR_HALF = 0.5        # 0x459490, round-to-nearest for the bar

# Format strings read from the binary (.rodata), as in #3371.
COUNT_FORMAT = "Count: %lu Average: %.4f  StdDev: %.2f\n"          # 0x9663a0
MIN_MAX_FORMAT = "Min: %lu  Median: %.4f  Max: %lu\n"              # 0x964d10
PERCENTILES_FORMAT = ("Percentiles: P50: %.2f P75: %.2f P99: %.2f "
                      "P99.9: %.2f P99.99: %.2f\n")                 # 0x959298
DASHES = "------------------------------------------------------\n"  # 0x959b38
BUCKET_FORMAT = "%c %7lu, %7lu ] %8lu %7.3f%% %7.3f%% "           # 0x966d98
LENGTH_ERROR_MESSAGE = "basic_string::append"  # 0x4474d2

# Indirect virtual-dispatch sites through each slot's
# displacement, counted by the packet census over the whole
# binary. Displacement-wide, not type-attributed: any class with
# a slot at that displacement contributes, so these are upper
# bounds on StatisticsImpl dispatches, not exact caller counts.
DISPATCH_SITES = {0x98: 241, 0xA0: 522, 0xA8: 54}

# The StatisticsImpl primary vtable: slot offset -> routine.
# Re-derived from the RELATIVE records in relocations.txt.
STATISTICS_IMPL_VTABLE_SLOTS = {
    0x00: 0x6070EA0, 0x08: 0x6071040, 0x10: 0x609D760,
    0x18: 0x609DC40, 0x20: 0x5D32560, 0x28: 0x6095E70,
    0x30: 0x6096790, 0x38: 0x5D2E090, 0x40: 0x60956F0,
    0x48: 0x609D0E0, 0x50: 0x60986B0, 0x58: 0x6095710,
    0x60: 0x609DE80, 0x68: 0x609D980, 0x70: 0x606FA20,
    0x78: 0x5D32A30, 0x80: 0x5D2E770, 0x88: 0x606FA30,
    0x90: 0x5D2CA10, 0x98: 0x6070490, 0xA0: 0x6070610,
    0xA8: 0x6070700, 0xB0: 0x606FBA0, 0xB8: 0x6070DC0,
    0xC0: 0x6070C50, 0xC8: 0x5D48960, 0xD0: 0x606FFD0,
    0xD8: 0x606FEF0, 0xE0: 0x6070B30, 0xE8: 0x6070810,
    0xF0: 0x6076030, 0xF8: 0x606FA40,
}

# Vtables that follow the primary vtable in the group (their
# typeinfo slots sit at primary +0x108/+0x138/+0x170). They are
# not StatisticsImpl slots; only their identities are recorded.
FOLLOWING_VTABLES = {
    0x64D2E98: ("N7rocksdb13ObjectLibrary12FactoryEntryINS_10StatisticsEEE",
                0x64D2D10),
    0x64D2EC8: ("St15_Sp_counted_ptrIPN7rocksdb14StatisticsImplELN9__gnu_cxx12_Lock_policyE2EE",
                0x64D2D48),
    0x64D2F00: ("St15_Sp_counted_ptrIPN7rocksdb10StatisticsELN9__gnu_cxx12_Lock_policyE2EE",
                0x64D2D60),
}


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted slot.

    Construction validated the field once, but deleting it after
    construction used to crash the read path with AttributeError
    (sometimes after earlier phases had already mutated state)
    instead of the ValueError every other malformed shape gets.
    Only fields on the arm actually read go through here, so a
    deleted unread slot stays unread.
    """
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        raise ValueError("%s is missing field %r" % (label, name))
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # ``name in state`` / ``state[name]``, so the model read a
    # key that is not the documented field. Fields on arms that
    # never read them, and unrelated extra keys, stay unread.
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("%s is missing field %r" % (label, name))
    return state[name]


class LengthError(Exception):
    """Raised where the binary throws __throw_length_error."""


class MutexError(Exception):
    """Model-level misuse: the binary would deadlock (double lock)
    or unlock an unheld mutex instead of raising."""


def u64_to_f64(value):
    if type(value) is not int:
        raise ValueError('u64_to_f64 requires exact int operand')
    """Unsigned u64 -> double exactly as the binary does it."""
    value &= MASK64
    if value < TWO63:
        return float(value)
    return float((value >> 1) | (value & 1)) * 2.0


def _truncate_boundary(value):
    if type(value) is not int:
        raise ValueError('_truncate_boundary requires exact int operand')
    """The 0x606bf10 rounding step for a just-pushed boundary."""
    if value <= ROUND_KEEP_BELOW:
        return value
    factor = 1
    current = value
    while True:
        previous = current
        factor *= 10
        current //= 10
        if previous <= ROUND_LOOP_LIMIT:
            break
    return factor * current


def generate_boundaries():
    """Reproduce the 0x606bf10 static boundary generator."""
    boundaries = [BOUNDARY_SEED0, BOUNDARY_SEED1]
    cur = float(BOUNDARY_SEED1) * GROWTH_FACTOR
    while True:
        if cur < float(TWO63):
            pushed = int(cur)  # cvttsd2si truncates toward zero
        else:
            pushed = (int(cur - float(TWO63)) ^ TWO63) & MASK64
        boundaries.append(_truncate_boundary(pushed))
        cur = cur * GROWTH_FACTOR
        if TWO64 < cur:
            break
    return boundaries


BOUNDARIES = generate_boundaries()
BUCKET_COUNT = len(BOUNDARIES)  # 109; 0x28 + 109*8 == 0x390
CEILING = BOUNDARIES[-1]        # statics +0x18; the initial min
FIRST_BOUNDARY = BOUNDARIES[0]  # statics +0x20


def bucket_index(value):
    if type(value) is not int:
        raise ValueError('bucket_index requires exact int operand')
    """0x606afa0: first index j with BOUNDARIES[j] >= value."""
    value &= MASK64
    if value >= CEILING:
        return BUCKET_COUNT - 1
    lo, hi = 0, BUCKET_COUNT
    while lo < hi:
        mid = (lo + hi) // 2
        if BOUNDARIES[mid] < value:
            lo = mid + 1
        else:
            hi = mid
    return lo


class Histogram:
    """One HistogramImpl statistics struct (the `inner` object).

    Layout (from #3362/#3371): min/max/count/sum/sumSq at
    inner+0x00/+0x08/+0x10/+0x18/+0x20, buckets[0..108] at
    inner+0x28, bucket count at inner+0x390, mutex at obj+0x3a0.
    """

    def __init__(self):
        # 0x606b020: min = ceiling, max/count/sum/sumSq = 0,
        # buckets zeroed; bucket count set by 0x606b080.
        self.min = CEILING
        self.max = 0
        self.count = 0
        self.sum = 0
        self.sum_sq = 0
        self.buckets = [0] * BUCKET_COUNT
        self.destroyed = False

    def name(self):
        """0x606af40 (vtable slot 0x38)."""
        return "HistogramImpl"

    def is_empty(self):
        """0x606b110 (vtable slot 0x18, via thunk 0x606b120)."""
        count = _field(self, "count", "histogram")
        if type(count) is not int:
            raise ValueError("histogram count must be exact int")
        return (count & MASK64) == 0

    def add(self, value):
        if type(value) is not int:
            raise ValueError('add requires exact int operand')
        """0x606b130 (vtable slot 0x20, via thunk 0x606b1c0)."""
        value &= MASK64
        index = bucket_index(value)
        # Snapshot every field before mutating: a deleted min
        # used to crash add() after the bucket was incremented.
        buckets = _field(self, "buckets", "histogram")
        if type(buckets) is not list or len(buckets) != BUCKET_COUNT:
            raise ValueError("histogram buckets must be exact")
        old_min = _field(self, "min", "histogram")
        old_max = _field(self, "max", "histogram")
        old_count = _field(self, "count", "histogram")
        old_sum = _field(self, "sum", "histogram")
        old_sum_sq = _field(self, "sum_sq", "histogram")
        for label, field_val in (("min", old_min), ("max", old_max),
                                 ("count", old_count), ("sum", old_sum),
                                 ("sum_sq", old_sum_sq)):
            if type(field_val) is not int:
                raise ValueError("histogram %s must be exact int" % label)
        old_min &= MASK64
        old_max &= MASK64
        old_count &= MASK64
        old_sum &= MASK64
        old_sum_sq &= MASK64
        buckets[index] = (buckets[index] + 1) & MASK64
        if value < old_min:
            self.min = value
        if value > old_max:
            self.max = value
        self.count = (old_count + 1) & MASK64
        self.sum = (old_sum + value) & MASK64
        self.sum_sq = (old_sum_sq + value * value) & MASK64

    def percentile(self, pct):
        if type(pct) is not float:
            raise ValueError('percentile requires exact float operand')
        """0x606b260 (vtable slot 0x60, via thunk 0x606b530)."""
        buckets = _field(self, "buckets", "histogram")
        if type(buckets) is not list or len(buckets) != BUCKET_COUNT:
            raise ValueError("histogram buckets must be exact")
        threshold = u64_to_f64(
            _field(self, "count", "histogram")) * (pct / PCT_DIVISOR)
        cumulative = 0
        previous = 0
        for index in range(BUCKET_COUNT):
            bval = buckets[index]
            if type(bval) is not int:
                raise ValueError("histogram bucket must be exact int")
            bval &= MASK64
            cumulative = (cumulative + bval) & MASK64
            if u64_to_f64(cumulative) >= threshold:
                lower = 0 if index == 0 else BOUNDARIES[index - 1]
                upper = BOUNDARIES[index]
                if bval == 0:
                    value = u64_to_f64(lower)
                else:
                    frac = (threshold - u64_to_f64(previous)) / u64_to_f64(bval)
                    value = u64_to_f64(lower) + frac * u64_to_f64((upper - lower) & MASK64)
                return min(
                    max(value,
                        u64_to_f64(_field(self, "min", "histogram"))),
                    u64_to_f64(_field(self, "max", "histogram")))
            previous = cumulative
        return u64_to_f64(_field(self, "max", "histogram"))

    def median(self):
        """0x606b500 (vtable slot 0x58, via thunk 0x606b520)."""
        return self.percentile(P50_CONST)

    def average(self):
        """0x606b540 (vtable slot 0x68, via thunk 0x606b5c0)."""
        count = _field(self, "count", "histogram")
        if type(count) is not int:
            raise ValueError("histogram count must be exact int")
        count &= MASK64
        if count == 0:
            return 0.0
        return (u64_to_f64(_field(self, "sum", "histogram"))
                / u64_to_f64(count))

    def stddev(self):
        """0x606b5d0 (vtable slot 0x70, via thunk 0x606b6b0)."""
        count = _field(self, "count", "histogram")
        if type(count) is not int:
            raise ValueError("histogram count must be exact int")
        count &= MASK64
        if count == 0:
            return 0.0
        count_f = u64_to_f64(count)
        sum_f = u64_to_f64(_field(self, "sum", "histogram"))
        variance = (count_f
                    * u64_to_f64(_field(self, "sum_sq", "histogram"))
                    - sum_f * sum_f)
        variance /= count_f * count_f
        if variance < 0.0:
            variance = 0.0
        return math.sqrt(variance)

    def percentile_struct(self):
        """0x606bce0 (vtable slot 0x78, via thunk 0x606bdd0)."""
        count = _field(self, "count", "histogram")
        total = _field(self, "sum", "histogram")
        if type(count) is not int or type(total) is not int:
            raise ValueError("histogram count/sum must be exact int")
        return {
            "p50": self.median(),
            "p95": self.percentile(P95_CONST),
            "p99": self.percentile(P99_CONST),
            "average": self.average(),
            "stddev": self.stddev(),
            "p100": u64_to_f64(_field(self, "max", "histogram")),
            "count": count & MASK64,
            "sum": total & MASK64,
            "min": u64_to_f64(_field(self, "min", "histogram")),
        }

    def _merge_inner(self, other):
        """0x606bdf0 -> 0x606b1d0: lock and merge HistogramStat fields
        directly without the virtual name check (called both by
        0x606be40 after strcmp and directly by build_histogram at
        0x6070595)."""
        # Snapshot and validate both sides before mutating: a deleted
        # field, short bucket array, or non-exact-int field must fail
        # before min/max/count/sum/buckets are touched.
        fields = {}
        for label, obj in (("histogram", self), ("other", other)):
            buckets = _field(obj, "buckets", label)
            if type(buckets) is not list \
                    or len(buckets) != BUCKET_COUNT:
                raise ValueError("%s buckets must be exact" % label)
            for bval in buckets:
                if type(bval) is not int:
                    raise ValueError("%s bucket must be exact int" % label)
            vals = (
                _field(obj, "min", label),
                _field(obj, "max", label),
                _field(obj, "count", label),
                _field(obj, "sum", label),
                _field(obj, "sum_sq", label),
            )
            for fname, fval in zip(("min", "max", "count", "sum", "sum_sq"),
                                   vals):
                if type(fval) is not int:
                    raise ValueError("%s %s must be exact int"
                                     % (label, fname))
            fields[label] = (buckets,) + tuple(v & MASK64 for v in vals)
        (buckets, old_min, old_max, old_count, old_sum,
         old_sum_sq) = fields["histogram"]
        (other_buckets, other_min, other_max, other_count,
         other_sum, other_sum_sq) = fields["other"]
        # 0x606b1e0 cmp %rax,%rsi; jae / 0x606b1f8 cmp %rsi,%rax; jae:
        # unsigned 64-bit comparisons on min and max.
        if other_min < old_min:
            self.min = other_min
        if other_max > old_max:
            self.max = other_max
        self.count = (old_count + other_count) & MASK64
        self.sum = (old_sum + other_sum) & MASK64
        self.sum_sq = (old_sum_sq + other_sum_sq) & MASK64
        for index in range(BUCKET_COUNT):
            buckets[index] = (
                (buckets[index] & MASK64)
                + (other_buckets[index] & MASK64)) & MASK64

    def merge(self, other):
        """0x606be40 + 0x606bdf0 + 0x606b1d0 (vtable slot 0x28).

        0x606be85 calls strcmp@plt on other->Name() and this->Name(),
        comparing the NUL-terminated C strings up to the first NUL byte.
        """
        other_name = other.name()
        self_name = self.name()
        if isinstance(other_name, str):
            other_name = other_name.split("\x00", 1)[0]
        if isinstance(self_name, str):
            self_name = self_name.split("\x00", 1)[0]
        if other_name != self_name:
            return False
        self._merge_inner(other)
        return True

    def _check_append_room(self, out_len, chunk_len,
                           message=LENGTH_ERROR_MESSAGE):
        """The renderer's __throw_length_error guard."""
        if 0x3FFFFFFFFFFFFFFF - out_len < chunk_len:
            raise LengthError(message)

    def render(self):
        """0x606b6f0 (vtable slot 0x30, via entry 0x606bc90)."""
        count = _field(self, "count", "histogram")
        if type(count) is not int:
            raise ValueError("histogram count must be exact int")
        count &= MASK64
        buckets = _field(self, "buckets", "histogram")
        if type(buckets) is not list or len(buckets) != BUCKET_COUNT:
            raise ValueError("histogram buckets must be exact")
        out = ""
        line = COUNT_FORMAT % (count, self.average(), self.stddev())
        self._check_append_room(len(out), len(line))
        out += line
        if count != 0:
            mn = _field(self, "min", "histogram")
            mx = _field(self, "max", "histogram")
            if type(mn) is not int or type(mx) is not int:
                raise ValueError("histogram min/max must be exact int")
            line = MIN_MAX_FORMAT % (mn & MASK64, self.median(), mx & MASK64)
        else:
            line = MIN_MAX_FORMAT % (0, self.median(), 0)
        self._check_append_room(len(out), len(line))
        out += line
        line = PERCENTILES_FORMAT % (
            self.percentile(P50_CONST), self.percentile(P75_CONST),
            self.percentile(P99_CONST), self.percentile(P99_9_CONST),
            self.percentile(P99_99_CONST))
        self._check_append_room(len(out), len(line))
        out += line
        self._check_append_room(len(out), len(DASHES))
        out += DASHES
        if count == 0:
            return out
        per_unit = PCT_DIVISOR / u64_to_f64(count)
        cumulative = 0
        for index in range(BUCKET_COUNT):
            bucket = buckets[index] & MASK64
            if bucket == 0:
                continue
            cumulative = (cumulative + bucket) & MASK64
            lower = 0 if index == 0 else BOUNDARIES[index - 1]
            upper = BOUNDARIES[index]
            bucket_pct = u64_to_f64(bucket) * per_unit
            cum_pct = u64_to_f64(cumulative) * per_unit
            char = "[" if index == 0 else "("
            line = BUCKET_FORMAT % (char, lower, upper, bucket,
                                    bucket_pct, cum_pct)
            self._check_append_room(len(out), len(line))
            out += line
            bar_f = bucket_pct / HASH_BAR_DIVISOR + HASH_BAR_HALF
            if bar_f >= float(TWO64):
                bar = 0
            elif bar_f >= float(TWO63):
                bar = (int(bar_f - float(TWO63)) ^ TWO63) & MASK64
            else:
                bar = int(bar_f) & MASK64
            # 0x606ba56: the '#' run goes through libstdc++'s
            # _M_replace_aux, which has its own length_error text.
            self._check_append_room(len(out), bar,
                                    "basic_string::_M_replace_aux")
            out += "#" * bar
            out += "\n"
        return out


class Statistics:
    """A StatisticsImpl object: shard store plus the mutex.

    The shard store is a list of per-shard dicts (counters and
    histogram records), standing in for the binary's flat
    0xce40-byte shards at *(this+0x60). The lock discipline is
    modelled explicitly: _lock/_unlock track the held state and
    the accessors mirror the binary's landing pads (unlock, and
    destroy the temp when one was built, before resuming the
    exception).
    """

    def __init__(self, shard_bits=0):
        if type(shard_bits) is not int:
            raise ValueError('Statistics requires exact int shard_bits')
        self.shard_bits = shard_bits
        self.shards = [
            {"counters": {}, "histograms": {}}
            for _ in range(1 << shard_bits)
        ]
        self._locked = False
        self.lock_events = []  # ("lock"/"unlock", routine) in order
        self.destroyed_temps = 0

    @property
    def shard_count(self):
        bits = _field(self, "shard_bits", "statistics")
        if type(bits) is not int:
            raise ValueError("shard_bits must be an exact int")
        return 1 << (bits & 63)

    def set_ticker(self, shard, index, value):
        if type(shard) is not int or type(index) is not int or type(value) is not int:
            raise ValueError('set_ticker requires exact int shard/index/value')
        """Seed a shard counter (test/setup helper)."""
        _field(self, "shards", "statistics")[shard]["counters"][
            index & MASK64] = value & MASK64

    def set_histogram(self, shard, hist_id, histogram):
        if type(shard) is not int or type(hist_id) is not int:
            raise ValueError('set_histogram requires exact int shard/hist_id')
        """Seed a shard histogram record (test/setup helper)."""
        _field(self, "shards", "statistics")[shard]["histograms"][
            hist_id & 0xFFFFFFFF] = histogram

    def _lock(self, routine):
        # Snapshot the event log first: a deleted lock_events
        # used to crash after _locked was set, leaving the
        # mutex held forever.
        lock_events = _field(self, "lock_events", "statistics")
        if _field(self, "_locked", "statistics"):
            raise MutexError("double lock (the binary would deadlock)")
        self._locked = True
        lock_events.append(("lock", routine))

    def _unlock(self, routine):
        lock_events = _field(self, "lock_events", "statistics")
        if not _field(self, "_locked", "statistics"):
            raise MutexError("unlock of an unheld mutex")
        self._locked = False
        lock_events.append(("unlock", routine))

    def ticker_getter(self, index):
        if type(index) is not int:
            raise ValueError('ticker_getter requires exact int index')
        """0x6070430: sum over 2**(shard_bits & 63) shards of the u64 at
        shard_base + shard*0xce40 + index*8 (index zero-extended
        from u32 via mov %esi,%esi at 0x6070434; loop bound from
        mov 0x68(%rdi),%ecx; shl %cl,%rax at 0x607046e..0x6070471).
        Unlocked; the three locked reads and the two internal
        callers are the only users."""
        index &= 0xFFFFFFFF
        shards = _field(self, "shards", "statistics")
        shard_bits = _field(self, "shard_bits", "statistics")
        if type(shard_bits) is not int:
            raise ValueError('shard_bits must be an exact int')
        count = 1 << (shard_bits & 63)
        total = 0
        for i in range(count):
            total = (total + _get_strict(shards[i]["counters"], index, 0)) & MASK64
        return total

    def locked_ticker_read(self, index):
        if type(index) is not int:
            raise ValueError('locked_ticker_read requires exact int index')
        """0x6070490 (vtable slot 0x98): lock this+0x38, call the
        getter, unlock, return the sum. The landing pad at
        0x607047e unlocks and resumes on exception."""
        self._lock("locked_ticker_read")
        try:
            value = self.ticker_getter(index)
        except BaseException:
            # Pad 0x607047e unlocks on every unwind, not only
            # Exception subclasses: a KeyboardInterrupt/SystemExit
            # from the getter left the mutex locked for good.
            self._unlock("locked_ticker_read")
            raise
        self._unlock("locked_ticker_read")
        return value

    def build_histogram(self, hist_id):
        if type(hist_id) is not int:
            raise ValueError('build_histogram requires exact int hist_id')
        """0x6070500: allocate a fresh 0x3c8-byte HistogramImpl,
        initialise it, and merge each shard's record for hist_id
        (zero-extended from u32 via mov %edx,%r13d at 0x6070512,
        at shard + 0x598 + hist_id*0x3c8) across 2**(shard_bits & 63)
        shards (0x607059a..0x60705a6) via 0x606bdf0. The merge step
        has no throwing operation in the binary, so a build failure
        means no temp was published."""
        hist_id &= 0xFFFFFFFF
        shards = _field(self, "shards", "statistics")
        shard_bits = _field(self, "shard_bits", "statistics")
        if type(shard_bits) is not int:
            raise ValueError('shard_bits must be an exact int')
        count = 1 << (shard_bits & 63)
        temp = Histogram()
        for i in range(count):
            record = _get_strict(shards[i]["histograms"], hist_id)
            if record is not None:
                temp._merge_inner(record)
        return temp

    def _destroy_temp(self, temp):
        """The sized-delete fast path (GOT 0x64ed2f0 holds the
        sized delete 0x5d8b3b0): the temp's deleting dtor is the
        standard one, so the binary frees it with _ZdlPvm 0x3c8
        instead of calling the dtor."""
        if _field(temp, "destroyed", "histogram"):
            raise MutexError("double destroy of a histogram temp")
        destroyed_temps = _field(self, "destroyed_temps",
                                 "statistics")
        temp.destroyed = True
        self.destroyed_temps = destroyed_temps + 1

    def locked_percentiles(self, hist_id):
        if type(hist_id) is not int:
            raise ValueError('locked_percentiles requires exact int hist_id')
        """0x6070610 (vtable slot 0xa0): lock, build the temp,
        fill the caller's struct through the temp's vtable slot
        0x78 (percentile struct 0x606bce0), destroy the temp,
        unlock. Exceptions from the builder use the unlock-only
        pad (0x60705e7); exceptions after the build use the
        delete+unlock pad (0x60705d8)."""
        self._lock("locked_percentiles")
        temp = None
        try:
            temp = self.build_histogram(hist_id)
            out = temp.percentile_struct()
        except BaseException:
            # Pads 0x60705e7/0x60705d8 delete+unlock on every
            # unwind, BaseException included.
            if temp is not None:
                self._destroy_temp(temp)
            self._unlock("locked_percentiles")
            raise
        self._destroy_temp(temp)
        self._unlock("locked_percentiles")
        return out

    def locked_histogram_text(self, hist_id):
        if type(hist_id) is not int:
            raise ValueError('locked_histogram_text requires exact int hist_id')
        """0x6070700 (vtable slot 0xa8): lock the SECOND argument's
        mutex (the stats object arrives in rsi; rdi is the sret
        out-string, returned unchanged), build the temp, render
        into the out string through the temp's vtable slot 0x30
        (renderer 0x606b6f0), destroy the temp, unlock. Pads are
        the mirror of slot 0xa0 (0x60706ca delete+unlock,
        0x60706d9 unlock-only)."""
        self._lock("locked_histogram_text")
        temp = None
        try:
            temp = self.build_histogram(hist_id)
            out = temp.render()
        except BaseException:
            # Pads 0x60706d9/0x60706ca delete+unlock on every
            # unwind, BaseException included.
            if temp is not None:
                self._destroy_temp(temp)
            self._unlock("locked_histogram_text")
            raise
        self._destroy_temp(temp)
        self._unlock("locked_histogram_text")
        return out
