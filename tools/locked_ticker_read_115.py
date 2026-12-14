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


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    if type(value) not in (Path, type(Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 63) <= value <= (1 << 64):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value



def _exact_tables():
    _exact_list(BOUNDARIES, "boundaries")
    _exact_pinned(BOUNDARIES, "boundaries")
    _exact_int(BOUNDARY_SEED0, "boundary seed0", 1 << 64, -(1 << 63))
    _exact_int(BOUNDARY_SEED1, "boundary seed1", 1 << 64, -(1 << 63))
    _exact_int(BUCKET_COUNT, "bucket count", 1 << 64, -(1 << 63))
    _exact_str(BUCKET_FORMAT, "bucket format")
    _exact_int(CEILING, "ceiling", 1 << 64, -(1 << 63))
    _exact_str(COUNT_FORMAT, "count format")
    _exact_str(DASHES, "dashes")
    _exact_dict(DISPATCH_SITES, "dispatch sites")
    _exact_pinned(DISPATCH_SITES, "dispatch sites")
    _exact_int(FIRST_BOUNDARY, "first boundary", 1 << 64, -(1 << 63))
    _exact_dict(FOLLOWING_VTABLES, "following vtables")
    _exact_pinned(FOLLOWING_VTABLES, "following vtables")
    _exact_float(GROWTH_FACTOR, "growth factor")
    _exact_float(HASH_BAR_DIVISOR, "hash bar divisor")
    _exact_float(HASH_BAR_HALF, "hash bar half")
    _exact_int(HISTOGRAM_BASE, "histogram base", 1 << 64, -(1 << 63))
    _exact_int(HISTOGRAM_BUILDER, "histogram builder", 1 << 64, -(1 << 63))
    _exact_int(HISTOGRAM_SIZE, "histogram size", 1 << 64, -(1 << 63))
    _exact_str(LENGTH_ERROR_MESSAGE, "length error message")
    _exact_int(LOCKED_HISTOGRAM_TEXT, "locked histogram text", 1 << 64, -(1 << 63))
    _exact_int(LOCKED_PERCENTILES, "locked percentiles", 1 << 64, -(1 << 63))
    _exact_int(LOCKED_TICKER_READ, "locked ticker read", 1 << 64, -(1 << 63))
    _exact_int(MASK64, "mask64", 1 << 64, -(1 << 63))
    _exact_str(MIN_MAX_FORMAT, "min max format")
    _exact_int(MUTEX_LOCK, "mutex lock", 1 << 64, -(1 << 63))
    _exact_int(MUTEX_UNLOCK, "mutex unlock", 1 << 64, -(1 << 63))
    _exact_float(P50_CONST, "p50 const")
    _exact_float(P75_CONST, "p75 const")
    _exact_float(P95_CONST, "p95 const")
    _exact_float(P99_99_CONST, "p99 99 const")
    _exact_float(P99_9_CONST, "p99 9 const")
    _exact_float(P99_CONST, "p99 const")
    _exact_float(PCT_DIVISOR, "pct divisor")
    _exact_str(PERCENTILES_FORMAT, "percentiles format")
    _exact_int(ROUND_KEEP_BELOW, "round keep below", 1 << 64, -(1 << 63))
    _exact_int(ROUND_LOOP_LIMIT, "round loop limit", 1 << 64, -(1 << 63))
    _exact_int(SHARD_BITS_MAX, "shard bits max", 1 << 64, -(1 << 63))
    _exact_int(SHARD_SIZE, "shard size", 1 << 64, -(1 << 63))
    _exact_int(SIZED_DELETE, "sized delete", 1 << 64, -(1 << 63))
    _exact_int(STATISTICS_IMPL_TYPEINFO, "statistics impl typeinfo", 1 << 64, -(1 << 63))
    _exact_str(STATISTICS_IMPL_TYPEINFO_NAME, "statistics impl typeinfo name")
    _exact_int(STATISTICS_IMPL_VTABLE, "statistics impl vtable", 1 << 64, -(1 << 63))
    _exact_dict(STATISTICS_IMPL_VTABLE_SLOTS, "statistics impl vtable slots")
    _exact_pinned(STATISTICS_IMPL_VTABLE_SLOTS, "statistics impl vtable slots")
    _exact_int(STATISTICS_TYPEINFO, "statistics typeinfo", 1 << 64, -(1 << 63))
    _exact_str(STATISTICS_TYPEINFO_NAME, "statistics typeinfo name")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TICKER_GETTER, "ticker getter", 1 << 64, -(1 << 63))
    _exact_int(TICKER_MAP_FILL, "ticker map fill", 1 << 64, -(1 << 63))
    _exact_int(TICKER_MAX, "ticker max", 1 << 64, -(1 << 63))
    _exact_int(TOSTRING, "tostring", 1 << 64, -(1 << 63))
    _exact_int(TWO63, "two63", 1 << 64, -(1 << 63))
    _exact_int(TWO64, "two64", 1 << 64, -(1 << 63))


def _exact_histogram(histogram):
    if type(histogram) is not Histogram:
        raise ValueError("histogram must be an exact Histogram")
    for field in ("min", "max", "count", "sum", "sum_sq"):
        _exact_int(getattr(histogram, field), "histogram " + field)
    _exact_list(histogram.buckets, "buckets")
    if len(histogram.buckets) != BUCKET_COUNT:
        raise ValueError("buckets must be exact")
    for bucket in histogram.buckets:
        _exact_int(bucket, "bucket")
    _exact_bool(histogram.destroyed, "destroyed")
    _exact_tables()
    return histogram


def _exact_statistics(stats):
    _exact_int(stats.shard_bits, "shard bits", SHARD_BITS_MAX)
    _exact_list(stats.shards, "shards")
    if len(stats.shards) != (1 << stats.shard_bits):
        raise ValueError("shards must be exact")
    for shard in stats.shards:
        _exact_dict(shard, "shard")
        if set(shard) != {"counters", "histograms"}:
            raise ValueError("shard keys must be exact")
        _exact_dict(shard["counters"], "counters")
        for index, value in shard["counters"].items():
            _exact_int(index, "counter index", (1 << 32) - 1)
            _exact_int(value, "counter value")
        _exact_dict(shard["histograms"], "histograms")
        for hist_id, histogram in shard["histograms"].items():
            _exact_int(hist_id, "histogram id")
            _exact_histogram(histogram)
    _exact_bool(stats._locked, "locked")
    _exact_list(stats.lock_events, "lock events")
    for event in stats.lock_events:
        _exact_tuple(event, "lock event", 2)
        _exact_str(event[0], "lock event kind")
        _exact_str(event[1], "lock event routine")
    _exact_int(stats.destroyed_temps, "destroyed temps")
    _exact_tables()
    return stats


class LengthError(Exception):
    """Raised where the binary throws __throw_length_error."""


class MutexError(Exception):
    """Model-level misuse: the binary would deadlock (double lock)
    or unlock an unheld mutex instead of raising."""


def u64_to_f64(value):
    """Unsigned u64 -> double exactly as the binary does it."""
    _exact_int(value, "value", 1 << 64, -(1 << 63))
    _exact_tables()
    value &= MASK64
    if value < TWO63:
        return float(value)
    return float((value >> 1) | (value & 1)) * 2.0


def _truncate_boundary(value):
    """The 0x606bf10 rounding step for a just-pushed boundary."""
    _exact_int(value, "value")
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
    """0x606afa0: first index j with BOUNDARIES[j] >= value."""
    _exact_int(value, "value", 1 << 64, -(1 << 63))
    _exact_tables()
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
        _exact_tables()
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
        _exact_histogram(self)
        return "HistogramImpl"

    def is_empty(self):
        """0x606b110 (vtable slot 0x18, via thunk 0x606b120)."""
        _exact_histogram(self)
        return self.count == 0

    def add(self, value):
        """0x606b130 (vtable slot 0x20, via thunk 0x606b1c0)."""
        _exact_int(value, "value", 1 << 64, -(1 << 63))
        _exact_histogram(self)
        value &= MASK64
        index = bucket_index(value)
        self.buckets[index] = (self.buckets[index] + 1) & MASK64
        if value < self.min:
            self.min = value
        if value > self.max:
            self.max = value
        self.count = (self.count + 1) & MASK64
        self.sum = (self.sum + value) & MASK64
        self.sum_sq = (self.sum_sq + value * value) & MASK64

    def percentile(self, pct):
        """0x606b260 (vtable slot 0x60, via thunk 0x606b530)."""
        if type(pct) not in (int, float) or type(pct) is bool:
            raise ValueError("percentile must be an exact number")
        if type(pct) is int:
            _exact_int(pct, "percentile", 1000000, -1000000)
        _exact_histogram(self)
        threshold = u64_to_f64(self.count) * (pct / PCT_DIVISOR)
        cumulative = 0
        previous = 0
        for index in range(BUCKET_COUNT):
            cumulative = (cumulative + self.buckets[index]) & MASK64
            if u64_to_f64(cumulative) >= threshold:
                lower = 0 if index == 0 else BOUNDARIES[index - 1]
                upper = BOUNDARIES[index]
                bucket_count = self.buckets[index]
                if bucket_count == 0:
                    value = float(lower)
                else:
                    frac = (threshold - u64_to_f64(previous)) / u64_to_f64(bucket_count)
                    value = float(lower) + frac * float(upper - lower)
                return min(max(value, u64_to_f64(self.min)),
                           u64_to_f64(self.max))
            previous = cumulative
        return u64_to_f64(self.max)

    def median(self):
        """0x606b500 (vtable slot 0x58, via thunk 0x606b520)."""
        _exact_histogram(self)
        return self.percentile(P50_CONST)

    def average(self):
        """0x606b540 (vtable slot 0x68, via thunk 0x606b5c0)."""
        _exact_histogram(self)
        if self.count == 0:
            return 0.0
        return u64_to_f64(self.sum) / u64_to_f64(self.count)

    def stddev(self):
        """0x606b5d0 (vtable slot 0x70, via thunk 0x606b6b0)."""
        _exact_histogram(self)
        if self.count == 0:
            return 0.0
        count_f = u64_to_f64(self.count)
        variance = (count_f * u64_to_f64(self.sum_sq)
                    - u64_to_f64(self.sum) * u64_to_f64(self.sum))
        variance /= count_f * count_f
        if variance < 0.0:
            variance = 0.0
        return math.sqrt(variance)

    def percentile_struct(self):
        """0x606bce0 (vtable slot 0x78, via thunk 0x606bdd0)."""
        _exact_histogram(self)
        return {
            "p50": self.median(),
            "p95": self.percentile(P95_CONST),
            "p99": self.percentile(P99_CONST),
            "average": self.average(),
            "stddev": self.stddev(),
            "p100": u64_to_f64(self.max),
            "count": self.count,
            "sum": self.sum,
            "min": u64_to_f64(self.min),
        }

    def merge(self, other):
        """0x606be40 + 0x606bdf0 + 0x606b1d0 (vtable slot 0x28)."""
        _exact_histogram(self)
        _exact_histogram(other)
        if other.name() != self.name():
            return False
        if other.min < self.min:
            self.min = other.min
        if other.max > self.max:
            self.max = other.max
        self.count = (self.count + other.count) & MASK64
        self.sum = (self.sum + other.sum) & MASK64
        self.sum_sq = (self.sum_sq + other.sum_sq) & MASK64
        for index in range(BUCKET_COUNT):
            self.buckets[index] = (
                self.buckets[index] + other.buckets[index]) & MASK64
        return True

    def _check_append_room(self, out_len, chunk_len):
        """The renderer's __throw_length_error guard."""
        _exact_int(out_len, "output length")
        _exact_int(chunk_len, "chunk length")
        _exact_histogram(self)
        if 0x3FFFFFFFFFFFFFFF - out_len < chunk_len:
            raise LengthError(LENGTH_ERROR_MESSAGE)

    def render(self):
        """0x606b6f0 (vtable slot 0x30, via entry 0x606bc90)."""
        _exact_histogram(self)
        out = ""
        line = COUNT_FORMAT % (self.count, self.average(), self.stddev())
        self._check_append_room(len(out), len(line))
        out += line
        if self.count != 0:
            line = MIN_MAX_FORMAT % (self.min, self.median(), self.max)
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
        if self.count == 0:
            return out
        per_unit = PCT_DIVISOR / u64_to_f64(self.count)
        cumulative = 0
        for index in range(BUCKET_COUNT):
            bucket = self.buckets[index]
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
            bar = int(bucket_pct / HASH_BAR_DIVISOR + HASH_BAR_HALF)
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
        _exact_int(shard_bits, "shard bits", SHARD_BITS_MAX)
        _exact_tables()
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
        return 1 << self.shard_bits

    def set_ticker(self, shard, index, value):
        """Seed a shard counter (test/setup helper)."""
        _exact_int(shard, "shard", 1000000)
        _exact_int(index, "index", 1 << 64, -(1 << 63))
        _exact_int(value, "value", 1 << 64, -(1 << 63))
        _exact_statistics(self)
        self.shards[shard]["counters"][index & MASK64] = value & MASK64

    def set_histogram(self, shard, hist_id, histogram):
        """Seed a shard histogram record (test/setup helper)."""
        _exact_int(shard, "shard", 1000000)
        _exact_int(hist_id, "histogram id")
        _exact_histogram(histogram)
        _exact_statistics(self)
        self.shards[shard]["histograms"][hist_id] = histogram

    def _lock(self, routine):
        _exact_str(routine, "routine")
        _exact_statistics(self)
        if self._locked:
            raise MutexError("double lock (the binary would deadlock)")
        self._locked = True
        self.lock_events.append(("lock", routine))

    def _unlock(self, routine):
        _exact_str(routine, "routine")
        _exact_statistics(self)
        if not self._locked:
            raise MutexError("unlock of an unheld mutex")
        self._locked = False
        self.lock_events.append(("unlock", routine))

    def ticker_getter(self, index):
        """0x6070430: sum over 2**shard_bits shards of the u64 at
        shard_base + shard*0xce40 + index*8 (index zero-extended
        from u32). Unlocked; the three locked reads and the two
        internal callers are the only users."""
        _exact_int(index, "index", 1 << 64, -(1 << 63))
        _exact_statistics(self)
        index &= 0xFFFFFFFF
        total = 0
        for shard in self.shards:
            total = (total + shard["counters"].get(index, 0)) & MASK64
        return total

    def locked_ticker_read(self, index):
        """0x6070490 (vtable slot 0x98): lock this+0x38, call the
        getter, unlock, return the sum. The landing pad at
        0x607047e unlocks and resumes on exception."""
        _exact_int(index, "index", 1 << 64, -(1 << 63))
        _exact_statistics(self)
        self._lock("locked_ticker_read")
        try:
            value = self.ticker_getter(index)
        except Exception:
            self._unlock("locked_ticker_read")
            raise
        self._unlock("locked_ticker_read")
        return value

    def build_histogram(self, hist_id):
        """0x6070500: allocate a fresh 0x3c8-byte HistogramImpl,
        initialise it, and merge each shard's record for hist_id
        (at shard + 0x598 + hist_id*0x3c8) via 0x606bdf0. The
        merge step has no throwing operation in the binary, so a
        build failure means no temp was published."""
        _exact_int(hist_id, "histogram id")
        _exact_statistics(self)
        temp = Histogram()
        for shard in self.shards:
            record = shard["histograms"].get(hist_id)
            if record is not None:
                temp.merge(record)
        return temp

    def _destroy_temp(self, temp):
        """The sized-delete fast path (GOT 0x64ed2f0 holds the
        sized delete 0x5d8b3b0): the temp's deleting dtor is the
        standard one, so the binary frees it with _ZdlPvm 0x3c8
        instead of calling the dtor."""
        _exact_histogram(temp)
        _exact_statistics(self)
        if temp.destroyed:
            raise MutexError("double destroy of a histogram temp")
        temp.destroyed = True
        self.destroyed_temps += 1

    def locked_percentiles(self, hist_id):
        """0x6070610 (vtable slot 0xa0): lock, build the temp,
        fill the caller's struct through the temp's vtable slot
        0x78 (percentile struct 0x606bce0), destroy the temp,
        unlock. Exceptions from the builder use the unlock-only
        pad (0x60705e7); exceptions after the build use the
        delete+unlock pad (0x60705d8)."""
        _exact_int(hist_id, "histogram id")
        _exact_statistics(self)
        self._lock("locked_percentiles")
        temp = None
        try:
            temp = self.build_histogram(hist_id)
            out = temp.percentile_struct()
        except Exception:
            if temp is not None:
                self._destroy_temp(temp)
            self._unlock("locked_percentiles")
            raise
        self._destroy_temp(temp)
        self._unlock("locked_percentiles")
        return out

    def locked_histogram_text(self, hist_id):
        """0x6070700 (vtable slot 0xa8): lock the SECOND argument's
        mutex (the stats object arrives in rsi; rdi is the sret
        out-string, returned unchanged), build the temp, render
        into the out string through the temp's vtable slot 0x30
        (renderer 0x606b6f0), destroy the temp, unlock. Pads are
        the mirror of slot 0xa0 (0x60706ca delete+unlock,
        0x60706d9 unlock-only)."""
        _exact_int(hist_id, "histogram id")
        _exact_statistics(self)
        self._lock("locked_histogram_text")
        temp = None
        try:
            temp = self.build_histogram(hist_id)
            out = temp.render()
        except Exception:
            if temp is not None:
                self._destroy_temp(temp)
            self._unlock("locked_histogram_text")
            raise
        self._destroy_temp(temp)
        self._unlock("locked_histogram_text")
        return out
