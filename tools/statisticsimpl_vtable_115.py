"""Python model of the node #115 StatisticsImpl primary vtable.

Covers RE-001-statisticsimpl-vtable-115: all 32 slots of the
rocksdb::StatisticsImpl primary vtable (stored pointer 0x64d2d88,
Itanium base 0x64d2d78, typeinfo N7rocksdb14StatisticsImplE at
0x64d2cf8, base N7rocksdb10StatisticsE at 0x64d2ce0), plus the
helpers and lifecycle routines the slots depend on. Every number
below is pinned to the node #115 binary (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301);
the evidence packet is
research/work-items/RE-001-statisticsimpl-vtable-115/.

Slot map (offset -> target, role):
    0x00  0x6070ea0  D1 destructor
    0x08  0x6071040  D0 deleting destructor (sized delete, 0x70)
    0x10  0x609d760  Customizable::GetOption (shared, 63 vtables)
    0x18  0x609dc40  Customizable::AreEquivalent (shared, 63)
    0x20  0x5d32560  returns empty std::string (shared, 66; name open)
    0x28  0x6095e70  base Configurable::PrepareOptions (shared, 50)
    0x30  0x6096790  Configurable::ValidateOptions (shared, 64)
    0x38  0x5d2e090  Customizable::GetOptionsPtr (shared, 62)
    0x40  0x60956f0  returns empty Status (shared, 68; name open)
    0x48  0x609d0e0  Configurable::ConfigureOptions (shared, 66)
    0x50  0x60986b0  Configurable::ParseOption (shared, 67)
    0x58  0x6095710  Configurable::OptionsAreEqual (shared, 65)
    0x60  0x609de80  base Customizable::SerializeOptions (shared, 50)
    0x68  0x609d980  Customizable::GetOptionName (shared, 63)
    0x70  0x606fa20  Name() -> "BasicStatistics"
    0x78  0x5d32a30  GetId (shared, 55; Name() as std::string)
    0x80  0x5d2e770  IsInstanceOf (shared, 44; Name or NickName)
    0x88  0x606fa30  delegate getter: *(this+0x28)
    0x90  0x5d2ca10  NickName() -> "" (shared, 45)
    0x98  0x6070490  locked ticker read (getTickerCount)
    0xa0  0x6070610  locked histogram percentiles (getHistogramData)
    0xa8  0x6070700  locked histogram text (getHistogramString)
    0xb0  0x606fba0  record tick (lock-free)
    0xb8  0x6070dc0  locked set ticker (setTickerCount)
    0xc0  0x6070c50  get-and-reset ticker (getAndResetTickerCount)
    0xc8  0x5d48960  level-3-only histogram forward (measureTime)
    0xd0  0x606ffd0  record histogram, devirtualized twin
    0xd8  0x606fef0  record histogram
    0xe0  0x6070b30  reset (Reset; Status OK)
    0xe8  0x6070810  StatisticsImpl::ToString
    0xf0  0x6076030  ticker-map fill (getTickerMap)
    0xf8  0x606fa40  histogram-id check (HistEnabledForType)

Layout (StatisticsImpl, 0x70 bytes, ctor 0x6071a00):
    +0x00  vtable pointer (0x64d2d88)
    +0x08  options vector {begin, end, capacity}
    +0x20  enable byte: 0 = record nothing, 1 = tickers only,
            >= 2 = tickers and histograms (ctor writes 3; the
            ctor is the single writer — no vtable slot writes it)
    +0x28  delegate Statistics* (shared_ptr raw pointer; +0x30 is
            the control block) moved in from the ctor's 2nd argument
    +0x38  mutex (pthread_mutex_t, init via 0x60d50c0)
    +0x60  shard-store pointer (built by 0x60716d0)
    +0x68  shard_bits (u8): shard count is 1 << shard_bits

Shard store: 1 << shard_bits shards of 0xce40 bytes each.
    shard + id*8            ticker counter id (u64)
    shard + 0x598 + id*0x3c8  HistogramImpl record id (0x3c8 bytes)
    shard + 0xce00..0xce40  0x40 tail, contents open (see README)

Valid ids: tickers 0..0xb1 (178), histograms 0..0x33 (52, slot
0xf8). Physical capacity is one slot wider on both sides
(179 ticker slots, 53 histogram records per shard).

Level gates (the enable byte at +0x20):
    record_tick (0xb0):        enabled != 0 and id <= 0xb1
    record_histogram (0xd8):   enabled > 1 (no id bound locally)
    measure_time (0xc8):       enabled > 2, then slot 0xd8
    set_ticker / get-reset / reset: no gate at all

The delegate chain is a singly linked list through +0x28. The
model walks it uniformly; the binary unrolls the first two levels
inline (with a devirtualization check on the delegate's slot) and
tail-calls the third, which is behaviorally identical when no
slot is overridden.

Algorithms reused here (faithful to the sibling models):
    histogram boundaries / bucket index / _Hash_bytes /
    ThreadSeed / cpu_shard_pick: tools/stats_write_side_115.py
    percentile / average / stddev / percentile struct / text
    render: tools/histogram_stats_115.py (0x606b260, 0x606b500,
    0x606b540, 0x606b5d0, 0x606bce0, 0x606b6f0)
"""

import math

MASK64 = (1 << 64) - 1
U64_CEILING = 13000000000000000000  # last histogram boundary
TICKER_COUNT = 178                 # valid ticker ids 0..0xb1
TICKER_CAPACITY = 179             # physical ticker slots per shard
HISTOGRAM_COUNT = 52              # valid histogram ids 0..0x33
HISTOGRAM_CAPACITY = 53           # physical histogram records per shard
SHARD_SIZE = 0xCE40
TICKER_AREA = 0x598
HIST_RECORD_SIZE = 0x3C8
PARK_MILLER_MOD = 0x7FFFFFFF       # 2**31 - 1
PARK_MILLER_MULT = 0x41A7          # 16807
HASH_SEED = 0xC70F6907
STATISTICS_NAME = "BasicStatistics"
STATISTICS_NICKNAME = ""
SIZEOF_STATISTICS_IMPL = 0x70
VTABLE_STORED = 0x64D2D88
VTABLE_BASE = 0x64D2D78
TYPEINFO = 0x64D2CF8
TYPEINFO_NAME = "N7rocksdb14StatisticsImplE"
BASE_TYPEINFO = 0x64D2CE0
BASE_TYPEINFO_NAME = "N7rocksdb10StatisticsE"

SLOT_TARGETS = {
    0x00: 0x6070EA0, 0x08: 0x6071040, 0x10: 0x609D760, 0x18: 0x609DC40,
    0x20: 0x5D32560, 0x28: 0x6095E70, 0x30: 0x6096790, 0x38: 0x5D2E090,
    0x40: 0x60956F0, 0x48: 0x609D0E0, 0x50: 0x60986B0, 0x58: 0x6095710,
    0x60: 0x609DE80, 0x68: 0x609D980, 0x70: 0x606FA20, 0x78: 0x5D32A30,
    0x80: 0x5D2E770, 0x88: 0x606FA30, 0x90: 0x5D2CA10, 0x98: 0x6070490,
    0xA0: 0x6070610, 0xA8: 0x6070700, 0xB0: 0x606FBA0, 0xB8: 0x6070DC0,
    0xC0: 0x6070C50, 0xC8: 0x5D48960, 0xD0: 0x606FFD0, 0xD8: 0x606FEF0,
    0xE0: 0x6070B30, 0xE8: 0x6070810, 0xF0: 0x6076030, 0xF8: 0x606FA40,
}

SLOT_ROLES = {
    0x00: "D1 destructor",
    0x08: "D0 deleting destructor",
    0x10: "Customizable::GetOption",
    0x18: "Customizable::AreEquivalent",
    0x20: "returns empty std::string (C++ name open)",
    0x28: "base Configurable::PrepareOptions",
    0x30: "Configurable::ValidateOptions",
    0x38: "Customizable::GetOptionsPtr",
    0x40: "returns empty Status (C++ name open)",
    0x48: "Configurable::ConfigureOptions",
    0x50: "Configurable::ParseOption",
    0x58: "Configurable::OptionsAreEqual",
    0x60: "base Customizable::SerializeOptions",
    0x68: "Customizable::GetOptionName",
    0x70: "Name() -> \"BasicStatistics\"",
    0x78: "GetId",
    0x80: "IsInstanceOf",
    0x88: "delegate getter (returns *(this+0x28))",
    0x90: "NickName() -> \"\"",
    0x98: "locked ticker read (getTickerCount)",
    0xA0: "locked histogram percentiles (getHistogramData)",
    0xA8: "locked histogram text (getHistogramString)",
    0xB0: "record tick",
    0xB8: "locked set ticker (setTickerCount)",
    0xC0: "get-and-reset ticker (getAndResetTickerCount)",
    0xC8: "level-3-only histogram forward (measureTime, inference)",
    0xD0: "record histogram, devirtualized twin",
    0xD8: "record histogram",
    0xE0: "reset (Reset)",
    0xE8: "StatisticsImpl::ToString",
    0xF0: "ticker-map fill (getTickerMap)",
    0xF8: "histogram-id check (HistEnabledForType)",
}

# Displacement-wide indirect-dispatch site counts from census.py
# (upper bounds on StatisticsImpl dispatches, not exact counts).
DISPATCH_SITES = {
    0x00: 43, 0x08: 2039, 0x10: 1808, 0x18: 4639, 0x20: 5149,
    0x28: 335, 0x30: 244, 0x38: 297, 0x40: 144, 0x48: 120, 0x50: 188,
    0x58: 17, 0x60: 177, 0x68: 321, 0x70: 85, 0x78: 55, 0x80: 180,
    0x88: 50, 0x90: 50, 0x98: 241, 0xA0: 522, 0xA8: 54, 0xB0: 400,
    0xB8: 36, 0xC0: 42, 0xC8: 29, 0xD0: 14, 0xD8: 48, 0xE0: 31,
    0xE8: 55, 0xF0: 38, 0xF8: 37,
}

# Number of vtables installing each shared base slot (RELATIVE
# counts from the packet census; the StatisticsImpl vtable is one
# of them).
SHARED_SLOT_VTABLE_COUNTS = {
    0x609D760: 63, 0x609DC40: 63, 0x5D32560: 66, 0x6095E70: 50,
    0x6096790: 64, 0x5D2E090: 62, 0x60956F0: 68, 0x609D0E0: 66,
    0x60986B0: 67, 0x6095710: 65, 0x609DE80: 50, 0x609D980: 63,
    0x5D32A30: 55, 0x5D2E770: 44, 0x5D2CA10: 45,
}

PCT_DIVISOR = 100.0
P50_CONST = 50.0
P75_CONST = 75.0
P95_CONST = 95.0
P99_CONST = 99.0
P99_9_CONST = 99.9
P99_99_CONST = 99.99
COUNT_FORMAT = "Count: %lu, Average: %.4f, StdDev: %.2f\n"
MIN_MAX_FORMAT = "Min: %lu, Median: %.2f, Max: %lu\n"
PERCENTILES_FORMAT = ("Percentiles: P50: %.2f P75: %.2f P99: %.2f "
                      "P99.9: %.2f P99.99: %.2f\n")
DASHES = ("------------------------------------------------------"
          "------------------------------------------------------\n")
BUCKET_FORMAT = "%s%lu, %lu] %9lu %7.2f%% %7.2f%% %s\n"
TICKER_LINE_FORMAT = "%s COUNT : %lu\n"
HISTOGRAM_LINE_FORMAT = ("%s P50 : %f P95 : %f P99 : %f "
                         "P100 : %f COUNT : %lu SUM : %lu\n")
LENGTH_ERROR_MESSAGE = "basic_string::_M_replace_aux"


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
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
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
            if type(key) not in (str, int, bytes, tuple, float, bool):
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
        if not -(1 << 512) <= value <= (1 << 512):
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




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_int(BASE_TYPEINFO, "base typeinfo", 1 << 512, -(1 << 512))
    _exact_str(BASE_TYPEINFO_NAME, "base typeinfo name")
    _exact_list(BOUNDARIES, "boundaries")
    _exact_pinned(BOUNDARIES, "boundaries")
    _exact_int(BUCKET_COUNT, "bucket count", 1 << 512, -(1 << 512))
    _exact_str(BUCKET_FORMAT, "bucket format")
    _exact_str(COUNT_FORMAT, "count format")
    _exact_str(DASHES, "dashes")
    _exact_dict(DISPATCH_SITES, "dispatch sites")
    _exact_pinned(DISPATCH_SITES, "dispatch sites")
    _exact_int(HASH_SEED, "hash seed", 1 << 512, -(1 << 512))
    _exact_int(HISTOGRAM_CAPACITY, "histogram capacity", 1 << 512, -(1 << 512))
    _exact_int(HISTOGRAM_COUNT, "histogram count", 1 << 512, -(1 << 512))
    _exact_str(HISTOGRAM_LINE_FORMAT, "histogram line format")
    _exact_int(HIST_RECORD_SIZE, "hist record size", 1 << 512, -(1 << 512))
    _exact_str(LENGTH_ERROR_MESSAGE, "length error message")
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_str(MIN_MAX_FORMAT, "min max format")
    _exact_float(P50_CONST, "p50 const")
    _exact_float(P75_CONST, "p75 const")
    _exact_float(P95_CONST, "p95 const")
    _exact_float(P99_99_CONST, "p99 99 const")
    _exact_float(P99_9_CONST, "p99 9 const")
    _exact_float(P99_CONST, "p99 const")
    _exact_int(PARK_MILLER_MOD, "park miller mod", 1 << 512, -(1 << 512))
    _exact_int(PARK_MILLER_MULT, "park miller mult", 1 << 512, -(1 << 512))
    _exact_float(PCT_DIVISOR, "pct divisor")
    _exact_str(PERCENTILES_FORMAT, "percentiles format")
    _exact_int(SHARD_SIZE, "shard size", 1 << 512, -(1 << 512))
    _exact_dict(SHARED_SLOT_VTABLE_COUNTS, "shared slot vtable counts")
    _exact_pinned(SHARED_SLOT_VTABLE_COUNTS, "shared slot vtable counts")
    _exact_int(SIZEOF_STATISTICS_IMPL, "sizeof statistics impl", 1 << 512, -(1 << 512))
    _exact_dict(SLOT_ROLES, "slot roles")
    _exact_pinned(SLOT_ROLES, "slot roles")
    _exact_dict(SLOT_TARGETS, "slot targets")
    _exact_pinned(SLOT_TARGETS, "slot targets")
    _exact_str(STATISTICS_NAME, "statistics name")
    _exact_str(STATISTICS_NICKNAME, "statistics nickname")
    _exact_int(TICKER_AREA, "ticker area", 1 << 512, -(1 << 512))
    _exact_int(TICKER_CAPACITY, "ticker capacity", 1 << 512, -(1 << 512))
    _exact_int(TICKER_COUNT, "ticker count", 1 << 512, -(1 << 512))
    _exact_str(TICKER_LINE_FORMAT, "ticker line format")
    _exact_int(TYPEINFO, "typeinfo", 1 << 512, -(1 << 512))
    _exact_str(TYPEINFO_NAME, "typeinfo name")
    _exact_int(U64_CEILING, "u64 ceiling", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_BASE, "vtable base", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_STORED, "vtable stored", 1 << 512, -(1 << 512))

def histogram_boundaries():
    """The 109 boundaries, faithful to the generator 0x606bf10.

    Seeds [1, 2] from .rodata 0x453950; cur (a double) *= 1.5 each
    step until cur >= 2**64; each value is truncated toward zero
    to a u64 (with the >= 2**63 path subtracting 2**63 first and
    xoring the sign bit back in); values above 109 are truncated
    to 3 significant digits (divide by 10 while the pre-division
    value exceeds 1099, then scale back up).
    """
    out = [1, 2]
    cur = 2.0
    while True:
        cur = cur * 1.5
        if cur >= 2.0 ** 64:
            break
        if cur >= 2.0 ** 63:
            value = int(cur - 2.0 ** 63) ^ 0x8000000000000000
        else:
            value = int(cur)
        if value > 109:
            quot = value
            scale = 1
            while True:
                prev = quot
                quot //= 10
                scale *= 10
                if prev <= 1099:
                    break
            value = quot * scale
        out.append(value)
    return out


BOUNDARIES = histogram_boundaries()
BUCKET_COUNT = len(BOUNDARIES)


def bucket_index(value):
    """Bucket index for a u64 value, faithful to 0x606afa0.

    At or above the ceiling goes to the last bucket; otherwise the
    first boundary >= value (lower_bound).
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_tables()
    if value >= BOUNDARIES[-1]:
        return len(BOUNDARIES) - 1
    lo, hi = 0, len(BOUNDARIES)
    while lo < hi:
        mid = (lo + hi) // 2
        if BOUNDARIES[mid] >= value:
            hi = mid
        else:
            lo = mid + 1
    return lo


def u64_to_f64(value):
    """A u64 as a double, as the percentile code converts it."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return float(value & MASK64)


def _hash_bytes(data, seed):
    """libstdc++ _Hash_bytes (MurmurHash64A) over data with seed.

    The binary calls it as _Hash_bytes(pthread_self, 8,
    0xc70f6907) to seed the thread-local LCG state. The exact
    output is not byte-verified against a live run (the seed is
    thread-dependent); the algorithm is the documented libstdc++
    one and the model only relies on its determinism and range.
    """
    _exact_image_data(data, "data")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    mask = MASK64
    m = 0xC6A4A7935BD1E995
    r = 47
    h = (seed ^ (len(data) * m)) & mask
    n = len(data)
    i = 0
    while n - i >= 8:
        k = int.from_bytes(data[i:i + 8], "little")
        k = (k * m) & mask
        k ^= k >> r
        k = (k * m) & mask
        h ^= k
        h = (h * m) & mask
        i += 8
    tail = n - i
    if tail:
        k = 0
        for j in range(tail):
            k ^= data[i + j] << (8 * j)
        k = (k * m) & mask
        k ^= k >> r
        k = (k * m) & mask
        h ^= k
    h ^= h >> r
    h = (h * m) & mask
    h ^= h >> r
    return h


class ThreadSeed:
    """One thread's Park-Miller state, per 0x61c4080.

    The state lives in thread-local storage; the first call seeds
    it from _Hash_bytes(pthread_self, 8, 0xc70f6907) & 0x7fffffff,
    or 1 when that is 0. Each fallback shard pick advances it by
    state = state * 16807 mod (2**31 - 1).
    """

    def __init__(self, state):
        if state is not None:
            if type(state) is bool or type(state) is float or (isinstance(state, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(state) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("state must be exact")
        self.state = state & PARK_MILLER_MOD

    @classmethod
    def from_thread_id(cls, thread_id_bytes):
        if type(cls) is bool or type(cls) is float or (isinstance(cls, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cls) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cls must be exact")
        _exact_image_data(thread_id_bytes, "thread_id_bytes")
        hashed = _hash_bytes(thread_id_bytes, HASH_SEED)
        state = hashed & PARK_MILLER_MOD
        if state == 0:
            state = 1
        return cls(state)

    def next_state(self):
        """One Park-Miller step, with the binary's exact reduction.

        x = state * 16807; r = (x & m) + (x >> 31); if r >= m:
        r -= m. For x < 2**62 this equals x % m.
        """
        x = self.state * PARK_MILLER_MULT
        r = (x & PARK_MILLER_MOD) + (x >> 31)
        if r >= PARK_MILLER_MOD:
            r -= PARK_MILLER_MOD
        self.state = r
        return r


def cpu_shard_pick(cpuid_max_leaf, ebx_leaf1):
    """Shard index from CPUID, faithful to 0x60d5cd0.

    Returns -1 when CPUID leaf 0 reports a max leaf of 0
    (CPUID unavailable); otherwise EBX[31:24] of leaf 1 (the
    APIC id, 0..255).
    """
    _exact_int(cpuid_max_leaf, "cpuid_max_leaf", 1 << 512, -(1 << 512))
    _exact_int(ebx_leaf1, "ebx_leaf1", 1 << 512, -(1 << 512))
    if cpuid_max_leaf == 0:
        return -1
    return (ebx_leaf1 >> 24) & 0xFF


class LengthError(Exception):
    """std::length_error from basic_string::_M_replace_aux."""


class HistogramRecord:
    """One 0x3c8-byte HistogramImpl record inside a shard.

    Fields are the inner struct at the record start: min, max,
    count, sum, sum_sq, buckets[109], bucket_count at +0x390.
    """

    def __init__(self):
        self.bucket_count = len(BOUNDARIES)
        self.shared_init()

    def shared_init(self):
        """Shared init 0x606b020: min := ceiling, the rest := 0."""
        self.minimum = U64_CEILING
        self.maximum = 0
        self.count = 0
        self.total = 0
        self.total_sq = 0
        self.buckets = [0] * self.bucket_count

    def locked_init(self):
        """Slot 0x10 (0x606b0c0): lock the record mutex, shared init."""
        self.shared_init()

    def record(self, value):
        """Slot 0x20 (0x606b130): bucket++, min/max, count/sum."""
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        value &= MASK64
        self.buckets[bucket_index(value)] += 1
        if value < self.minimum:
            self.minimum = value
        if value > self.maximum:
            self.maximum = value
        self.count += 1
        self.total = (self.total + value) & MASK64
        self.total_sq = (self.total_sq + value * value) & MASK64

    def merge(self, other):
        """Slot 0x28 (0x606bdf0 -> 0x606b1d0): merge a shard record.

        Only when the other record's name equals this one's
        (both "HistogramImpl"); min/max by comparison, count/sum/
        sum-of-squares/buckets by wrapping u64 addition.
        """
        _exact_obj(other, "other")
        if other.minimum < self.minimum:
            self.minimum = other.minimum
        if other.maximum > self.maximum:
            self.maximum = other.maximum
        self.count = (self.count + other.count) & MASK64
        self.total = (self.total + other.total) & MASK64
        self.total_sq = (self.total_sq + other.total_sq) & MASK64
        for index in range(self.bucket_count):
            self.buckets[index] = (
                self.buckets[index] + other.buckets[index]) & MASK64

    def percentile(self, pct):
        """0x606b260 (vtable slot 0x60, via thunk 0x606b530).

        threshold = count * (pct / 100.0); walk buckets until the
        running total reaches the threshold, then interpolate
        linearly between the neighbouring boundaries and clamp
        the result to [min, max]. An empty bucket contributes its
        lower boundary; running past the last bucket returns max.
        """
        if type(pct) not in (int, float):
            raise ValueError("pct must be an exact number")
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
                    frac = ((threshold - u64_to_f64(previous))
                            / u64_to_f64(bucket_count))
                    value = float(lower) + frac * float(upper - lower)
                return min(max(value, u64_to_f64(self.minimum)),
                           u64_to_f64(self.maximum))
            previous = cumulative
        return u64_to_f64(self.maximum)

    def median(self):
        """0x606b500 (vtable slot 0x58, via thunk 0x606b520)."""
        return self.percentile(P50_CONST)

    def average(self):
        """0x606b540 (vtable slot 0x68, via thunk 0x606b5c0)."""
        if self.count == 0:
            return 0.0
        return u64_to_f64(self.total) / u64_to_f64(self.count)

    def stddev(self):
        """0x606b5d0 (vtable slot 0x70, via thunk 0x606b6b0).

        sqrt(max(0, (count*sumSq - sum*sum) / count*count));
        count == 0 returns 0.0.
        """
        if self.count == 0:
            return 0.0
        count_f = u64_to_f64(self.count)
        variance = (count_f * u64_to_f64(self.total_sq)
                    - u64_to_f64(self.total) * u64_to_f64(self.total))
        variance /= count_f * count_f
        if variance < 0.0:
            variance = 0.0
        return math.sqrt(variance)

    def percentile_struct(self):
        """0x606bce0 (vtable slot 0x78, via thunk 0x606bdd0).

        The 9-field struct the StatisticsImpl::ToString path
        prints: P50, P95, P99, average, stddev, P100 (= max),
        count, sum, min.
        """
        return {
            "p50": self.median(),
            "p95": self.percentile(P95_CONST),
            "p99": self.percentile(P99_CONST),
            "average": self.average(),
            "stddev": self.stddev(),
            "p100": u64_to_f64(self.maximum),
            "count": self.count,
            "sum": self.total,
            "min": u64_to_f64(self.minimum),
        }

    def render(self):
        """0x606b6f0 (vtable slot 0x30, via entry 0x606bc90).

        The Count line, the Min/Median/Max line (literal 0/0 when
        empty), the Percentiles line, the dashes separator, then
        one row per non-empty bucket with a '#' bar of one '#'
        per 5 percent (rounded) and a trailing newline.
        """
        out = ""
        line = COUNT_FORMAT % (self.count, self.average(), self.stddev())
        self._check_append_room(len(out), len(line))
        out += line
        if self.count != 0:
            line = MIN_MAX_FORMAT % (self.minimum, self.median(),
                                     self.maximum)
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
            hashes = "#" * int(round(bucket_pct / 5.0))
            line = BUCKET_FORMAT % (char, lower, upper, bucket,
                                    bucket_pct, cum_pct, hashes)
            self._check_append_room(len(out), len(line))
            out += line
        return out

    def _check_append_room(self, out_len, chunk_len):
        """The renderer's __throw_length_error guard."""
        _exact_int(out_len, "out_len", 1 << 512, -(1 << 512))
        _exact_int(chunk_len, "chunk_len", 1 << 512, -(1 << 512))
        if 0x3FFFFFFFFFFFFFFF - out_len < chunk_len:
            raise LengthError(LENGTH_ERROR_MESSAGE)


class Shard:
    """One 0xce40-byte shard: 179 ticker slots, 53 histogram records."""

    def __init__(self):
        self.tickers = [0] * TICKER_CAPACITY
        self.histograms = [HistogramRecord()
                           for _ in range(HISTOGRAM_CAPACITY)]


class Status:
    """A Status out-param: code 0 is OK (0xe0 writes exactly this)."""

    def __init__(self, code=0):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        self.code = code

    def ok(self):
        return self.code == 0


class StatisticsImpl:
    """A StatisticsImpl object with its delegate chain.

    The constructor mirrors the ctor 0x6071a00: the level byte is
    3 (kExceptDetailedTimers), the shard store is built with the
    given shard_bits, the delegate is moved in from the caller's
    options. The object is destroyed by destroy() (D1, slot 0x00)
    or delete() (D0, slot 0x08, sized delete of 0x70 bytes).
    """

    def __init__(self, shard_bits=3, delegate=None, enabled=3):
        _exact_int(shard_bits, "shard_bits", 1 << 512, -(1 << 512))
        if delegate is not None:
            _exact_obj(delegate, "delegate")
        _exact_int(enabled, "enabled", 1 << 512, -(1 << 512))
        self.enabled = enabled       # +0x20 byte; ctor writes 3
        self.shard_bits = shard_bits  # +0x68 u8
        self.shards = [Shard() for _ in range(1 << shard_bits)]
        self.delegate = delegate     # +0x28 shared_ptr, None if null
        self.lock_depth = 0          # model lock accounting only
        self.lock_acquisitions = 0
        self.destroyed = False

    # -- identity slots --------------------------------------------
    def name(self):
        """Slot 0x70 (0x606fa20): "BasicStatistics"."""
        return STATISTICS_NAME

    def nickname(self):
        """Slot 0x90 (0x5d2ca10): "" (empty string)."""
        return STATISTICS_NICKNAME

    def get_id(self):
        """Slot 0x78 (0x5d32a30): Name() as a std::string."""
        return self.name()

    def is_instance_of(self, candidate):
        """Slot 0x80 (0x5d2e770): Name() or NickName() by length
        then memcmp; else 0."""
        _exact_str(candidate, "candidate")
        if len(candidate) != len(self.name()) and \
                len(candidate) != len(self.nickname()):
            return False
        return candidate == self.name() or candidate == self.nickname()

    def delegate_ptr(self):
        """Slot 0x88 (0x606fa30): the delegate pointer, or None."""
        return self.delegate

    @staticmethod
    def hist_id_valid(hist_id):
        """Slot 0xf8 (0x606fa40): hist_id <= 0x33."""
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        return hist_id <= 0x33

    # -- level inlines (non-virtual; the ctor is the single writer)
    def set_stats_level(self, level):
        """setStatsLevel: write the enable byte at +0x20."""
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        self.enabled = level & 0xFF

    def get_stats_level(self):
        """getStatsLevel: read the enable byte at +0x20."""
        return self.enabled

    # -- shard selection -------------------------------------------
    def _pick_shard(self, cpu, seed):
        """Shared pick for 0xb0/0xd8/0xd0: CPU id, else LCG step."""
        if cpu is not None:
            if type(cpu) not in (list, tuple):
                raise ValueError("cpu must be an exact list or tuple")
        if seed is not None:
            _exact_obj(seed, "seed")
        if cpu is not None:
            picked = cpu_shard_pick(cpu[0], cpu[1])
        else:
            picked = -1
        if picked < 0:
            if seed is None:
                raise ValueError("fallback shard pick needs a ThreadSeed")
            picked = seed.next_state()
        return picked & ((1 << self.shard_bits) - 1)

    def _lock(self):
        self.lock_depth += 1
        self.lock_acquisitions += 1

    def _unlock(self):
        self.lock_depth -= 1

    def _check_alive(self):
        if self.destroyed:
            raise RuntimeError("use of a destroyed StatisticsImpl")

    # -- slot 0x98: locked ticker read ------------------------------
    def get_ticker_count(self, ticker_id):
        """Slot 0x98 (0x6070490): lock, sum all shards, unlock."""
        _exact_int(ticker_id, "ticker_id", 1 << 512, -(1 << 512))
        self._check_alive()
        self._lock()
        try:
            return sum(s.tickers[ticker_id] for s in self.shards)
        finally:
            self._unlock()

    # -- slot 0xa0: locked histogram percentiles --------------------
    def get_histogram_data(self, hist_id):
        """Slot 0xa0 (0x6070610): lock, build a merged temp
        histogram over all shards, fill the 9-field struct."""
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        self._check_alive()
        self._lock()
        try:
            temp = HistogramRecord()
            for shard in self.shards:
                temp.merge(shard.histograms[hist_id])
            return temp.percentile_struct()
        finally:
            self._unlock()

    # -- slot 0xa8: locked histogram text ---------------------------
    def get_histogram_string(self, hist_id):
        """Slot 0xa8 (0x6070700): lock, build a merged temp
        histogram over all shards, render its text form."""
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        self._check_alive()
        self._lock()
        try:
            temp = HistogramRecord()
            for shard in self.shards:
                temp.merge(shard.histograms[hist_id])
            return temp.render()
        finally:
            self._unlock()

    # -- slot 0xb0: lock-free record tick ---------------------------
    def record_tick(self, ticker_id, value, cpu=None, seed=None):
        """Slot 0xb0 (0x606fba0): gate, pick, lock-add, forward."""
        _exact_int(ticker_id, "ticker_id", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        if cpu is not None:
            if type(cpu) not in (list, tuple):
                raise ValueError("cpu must be an exact list or tuple")
        if seed is not None:
            _exact_obj(seed, "seed")
        self._check_alive()
        if not self.enabled or ticker_id > 0xB1:
            return
        shard = self._pick_shard(cpu, seed)
        self.shards[shard].tickers[ticker_id] = (
            self.shards[shard].tickers[ticker_id] + (value & MASK64)
        ) & MASK64
        if self.delegate is not None:
            self.delegate.record_tick(ticker_id, value, cpu, seed)

    # -- unlocked set core 0x6070ac0 ---------------------------------
    def _set_core(self, ticker_id, value):
        """Shard 0 counter := value; every other shard's := 0."""
        _exact_int(ticker_id, "ticker_id", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        value &= MASK64
        self.shards[0].tickers[ticker_id] = value
        for shard in self.shards[1:]:
            shard.tickers[ticker_id] = 0

    # -- slot 0xb8: locked set ticker -------------------------------
    def set_ticker(self, ticker_id, value):
        """Slot 0xb8 (0x6070dc0): lock, set_core, unlock, forward."""
        _exact_int(ticker_id, "ticker_id", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        self._check_alive()
        self._lock()
        try:
            self._set_core(ticker_id, value)
        finally:
            self._unlock()
        if self.delegate is not None and ticker_id <= 0xB1:
            self.delegate.set_ticker(ticker_id, value)

    # -- slot 0xc0: get-and-reset ticker ----------------------------
    def get_and_reset_ticker(self, ticker_id):
        """Slot 0xc0 (0x6070c50): locked sum + zero; reset the chain."""
        _exact_int(ticker_id, "ticker_id", 1 << 512, -(1 << 512))
        self._check_alive()
        total = 0
        self._lock()
        try:
            for shard in self.shards:
                total = (total + shard.tickers[ticker_id]) & MASK64
                shard.tickers[ticker_id] = 0
        finally:
            self._unlock()
        if self.delegate is not None and ticker_id <= 0xB1:
            self.delegate.set_ticker(ticker_id, 0)
        return total

    # -- slot 0xc8: level-3-only histogram forward ------------------
    def measure_time(self, hist_id, value, cpu=None, seed=None):
        """Slot 0xc8 (0x5d48960): level > 2, else return silently;
        then tail-jump to this's slot 0xd8 with the same args."""
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        if cpu is not None:
            if type(cpu) not in (list, tuple):
                raise ValueError("cpu must be an exact list or tuple")
        if seed is not None:
            _exact_obj(seed, "seed")
        self._check_alive()
        if self.enabled <= 2:
            return
        self.record_histogram(hist_id, value, cpu, seed)

    # -- slot 0xd8 / 0xd0: lock-free record histogram ---------------
    def record_histogram(self, hist_id, value, cpu=None, seed=None):
        """Slot 0xd8 (0x606fef0): gate (> 1), pick, record, forward
        to the delegate's slot 0xd8 when hist_id <= 0x33."""
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        if cpu is not None:
            if type(cpu) not in (list, tuple):
                raise ValueError("cpu must be an exact list or tuple")
        if seed is not None:
            _exact_obj(seed, "seed")
        self._check_alive()
        if self.enabled <= 1:
            return
        shard = self._pick_shard(cpu, seed)
        self.shards[shard].histograms[hist_id].record(value)
        if hist_id <= 0x33 and self.delegate is not None:
            self.delegate.record_histogram(hist_id, value, cpu, seed)

    def record_histogram_devirt(self, hist_id, value, cpu=None,
                                seed=None):
        """Slot 0xd0 (0x606ffd0): when this's own slot 0xd8 is the
        local 0x606fef0 the body is inlined; otherwise dispatch
        virtually to the overriding slot 0xd8."""
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        if cpu is not None:
            if type(cpu) not in (list, tuple):
                raise ValueError("cpu must be an exact list or tuple")
        if seed is not None:
            _exact_obj(seed, "seed")
        self._check_alive()
        if type(self).record_histogram is not \
                StatisticsImpl.record_histogram:
            self.record_histogram(hist_id, value, cpu, seed)
            return
        self.record_histogram(hist_id, value, cpu, seed)

    # -- slot 0xe0: reset -------------------------------------------
    def reset(self):
        """Slot 0xe0 (0x6070b30): locked zero + re-init; Status OK."""
        self._check_alive()
        out = Status(0)
        self._lock()
        try:
            for ticker_id in range(TICKER_COUNT):
                self._set_core(ticker_id, 0)
            for hist_id in range(HISTOGRAM_COUNT):
                for shard in self.shards:
                    shard.histograms[hist_id].locked_init()
        finally:
            self._unlock()
        return out

    # -- slot 0xe8: ToString ----------------------------------------
    def to_string(self, ticker_names, hist_names):
        """Slot 0xe8 (0x6070810): one COUNT line per ticker, one
        P50/P95/P99/P100 line per histogram, from the shard sums
        and the merged histogram structs. The caller passes the
        name tables (the ticker-name table at 0x432248 in the
        binary; the histogram names are the caller's)."""
        if type(ticker_names) not in (list, tuple):
            raise ValueError("ticker_names must be an exact list or tuple")
        if type(hist_names) not in (list, tuple):
            raise ValueError("hist_names must be an exact list or tuple")
        self._check_alive()
        out = ""
        self._lock()
        try:
            for ticker_id, name in enumerate(ticker_names):
                total = sum(s.tickers[ticker_id] for s in self.shards)
                out += TICKER_LINE_FORMAT % (name, total)
            for hist_id, name in enumerate(hist_names):
                data = self.get_histogram_data_unlocked(hist_id)
                out += HISTOGRAM_LINE_FORMAT % (
                    name, data["p50"], data["p95"], data["p99"],
                    data["p100"], data["count"], data["sum"])
        finally:
            self._unlock()
        return out

    def get_histogram_data_unlocked(self, hist_id):
        """The slot-0xa0 body without the lock (used by ToString,
        which already holds the mutex)."""
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        temp = HistogramRecord()
        for shard in self.shards:
            temp.merge(shard.histograms[hist_id])
        return temp.percentile_struct()

    # -- slot 0xf0: ticker-map fill ---------------------------------
    def get_ticker_map(self, ticker_names):
        """Slot 0xf0 (0x6076030): lock, fill a name -> value map
        with one entry per ticker (shard-sum getter)."""
        if type(ticker_names) not in (list, tuple):
            raise ValueError("ticker_names must be an exact list or tuple")
        self._check_alive()
        out = {}
        self._lock()
        try:
            for ticker_id, name in enumerate(ticker_names):
                out[name] = sum(s.tickers[ticker_id]
                                for s in self.shards)
        finally:
            self._unlock()
        return out

    # -- slots 0x00 / 0x08: destructors ----------------------------
    def destroy(self):
        """Slot 0x00 D1 (0x6070ea0): reinstall the vptr, destroy
        the histogram records, free the store, destroy the mutex,
        release the delegate shared_ptr, destroy the options
        vector. The model marks the object destroyed."""
        self._check_alive()
        self.shards = []
        self.delegate = None
        self.destroyed = True

    def delete(self):
        """Slot 0x08 D0 (0x6071040): D1, then sized delete of
        0x70 bytes (_ZdlPvm(this, 0x70))."""
        self.destroy()
        return SIZEOF_STATISTICS_IMPL
