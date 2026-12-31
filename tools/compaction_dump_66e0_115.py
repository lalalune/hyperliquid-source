#!/usr/bin/env python3
"""Model of the node #115 compaction-stats dump routine 0x5ef66e0.

The routine (RE-001, work item RE-001-compaction-dump-66e0-115) builds the
whole compaction-stats dump end-to-end and appends it to an output
string: a "Level" header row, one data row per level (plus a "Sum" row),
an "Int" aggregate row, a "Priority" header row, one data row per
priority, blob totals, uptime, flush/addfile lines, cumulative and
interval compaction lines, the "Write Stall" block from sibling
0x5ef6280, and the stats-snapshot consumer block.  The per-level rows
come from the filler 0x5ef1fa0 and the data-row formatter 0x5eed6f0,
modelled in tools/compaction_consumer_a010_115.py and
tools/compaction_data_row_115.py; this module models only the dump
routine's own logic: the label builders, the filler accumulation and
skip rule, the aggregate row, the blob/uptime/flush/addfile/compaction
lines, the stall block, and the update-branch stores.

The decimal conversion (digit-pair table, divide-by-100 and digit-count
dispatch) is the same code as the db-stats consumer
(tools/snapshot_consumer_97b0_115.py, PR #3145): the dump routine's
"L<i>" builder reuses the same thirteen .rodata chunks
(0x451750, 0x453230, 0x456910, 0x453e00, 0x451db0, 0x452ba0, 0x455590,
0x456240, 0x456920, 0x4528d0, 0x456250, 0x453240, 0x454870).

Every u64 -> double conversion in the binary uses the high-bit fixup
(t = (v >> 1) | (v & 1); convert t; double it) when the sign bit is
set; u64_to_double below is that conversion.
"""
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
MAGIC100 = 0x28F5C28F5C28F5C3
MAGIC10000 = 0x346DC5D63886594B

# The two-digit table the binary builds on the stack from thirteen
# .rodata chunks (see the module docstring); verify.py checks the
# binary's chunks assemble to this.
DIGIT_TABLE = b"".join(("%02d" % i).encode("ascii") for i in range(100))

# Priority names assigned by priority_name 0x5fcebc0 (rodata literals
# 0x44fd1a "Bottom", 0x43a5d9 "Low", 0x4409fd "High", 0x4487bb "User",
# 0x432082 "Invalid").
PRIORITY_NAMES = ("Bottom", "Low", "High", "User")

# 192-byte level struct: i64 paddq/psubq lanes (+0x00..+0x3f, +0x50..+0x5f),
# i32 paddd/psubd lanes (+0x40..+0x4f and +0x6c..+0xbb), a u64 scalar (+0x60),
# and an i32 scalar (+0x68).  Bytes 0xbc..0xbf are not touched by the
# accumulation (the last paddd lane ends at 0xbc).
I64_LANES = (0x00, 0x10, 0x20, 0x30, 0x50)
U64_SCALAR = 0x60
I32_SCALAR = 0x68
I32_LANES = (0x40, 0x6C, 0x7C, 0x8C, 0x9C, 0xAC)
STRUCT_SIZE = 192



def _pinned(name, expected):
    # MASK64/MAGIC100/MAGIC10000/DIGIT_TABLE are the u64
    # mask, divide-by-100/10000 magics and digit-pair
    # table, PRIORITY_NAMES/STRUCT_SIZE/the lane offsets
    # and suffix shifts the dump layout: rebound, decimal
    # output, priority labels, struct lanes or a suffixed
    # size spelled another value.
    if type(_get_strict(globals(), name)) is not type(expected) or \
            _get_strict(globals(), name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)


def _pinned_layout():
    _pinned('MASK64', 18446744073709551615)
    _pinned('STRUCT_SIZE', 192)
    _pinned('I64_LANES', (0, 16, 32, 48, 80))
    _pinned('U64_SCALAR', 96)
    _pinned('I32_SCALAR', 104)
    _pinned('I32_LANES', (64, 108, 124, 140, 156, 172))

def u64(v):
    _pinned('MASK64', 18446744073709551615)
    # Exact int only: bool and int subclasses are not qwords -- a
    # subclass could spell a different value through __and__ than
    # its face value when masked below.
    if type(v) is not int:
        raise ValueError("value is not an exact integer")
    return v & MASK64


def i64(v):
    if type(v) is not int:
        raise ValueError("value is not an exact integer")
    v &= MASK64
    return v - (1 << 64) if v >> 63 else v


def u64_to_double(v):
    """The binary's u64 -> double fixup (used whenever the high bit is set)."""
    if type(v) is not int:
        raise ValueError("value is not an exact integer")
    v &= MASK64
    if v >> 63:
        t = (v >> 1) | (v & 1)
        return float(t) * 2.0
    return float(v)


def div100(v):
    """Literal emulation of the binary's divide-by-100 step."""
    _pinned('MAGIC100', 2951479051793528259)
    hi = (((v >> 2) * MAGIC100) & ((1 << 128) - 1)) >> 64
    q = hi >> 2
    rem = v - 20 * ((hi & ~3) + (hi >> 2))
    return q, rem


def digit_count(v):
    """Literal emulation of the binary's digit-count dispatch."""
    _pinned('MAGIC10000', 3777893186295716171)
    if v <= 9:
        return 1
    if v <= 99:
        return 2
    if v <= 999:
        return 3
    if v <= 9999:
        return 4
    n = 1
    cur = v
    while True:
        q = ((cur * MAGIC10000) & ((1 << 128) - 1)) >> 75
        prev = cur
        cur = q
        eax = n
        n += 4
        if prev <= 99999:
            return n
        if prev <= 999999:
            return eax + 5
        if prev <= 9999999:
            return eax + 6
        if prev <= 99999999:
            return eax + 7


def to_decimal(v):
    """Literal emulation of the binary's u64 -> decimal string."""
    _pinned('MASK64', 18446744073709551615)
    _pinned('DIGIT_TABLE', b'00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899')
    if type(v) is not int:
        raise ValueError("value is not an exact integer")
    v &= MASK64
    if v <= 9:
        return chr(ord("0") + v)
    if v <= 99:
        return DIGIT_TABLE[2 * v:2 * v + 2].decode("ascii")
    digits = ["0"] * digit_count(v)
    pos = len(digits)
    while v >= 100:
        v, rem = div100(v)
        pos -= 2
        digits[pos:pos + 2] = DIGIT_TABLE[2 * rem:2 * rem + 2].decode("ascii")
    if v >= 10:
        pos -= 2
        digits[pos:pos + 2] = DIGIT_TABLE[2 * v:2 * v + 2].decode("ascii")
    else:
        pos -= 1
        digits[pos] = chr(ord("0") + v)
    return "".join(digits)


def level_label(index):
    """The "L<i>" label the dump routine builds for level index.

    The index is a signed dword (%edx): 0x5ef6941..0x5ef6953 splits off
    the sign (shr $0x1f) and takes the 32-bit magnitude (neg / cmovs),
    and 0x5ef69e4..0x5ef6a0a fills sign + digits with '-' before the
    digits are written after the sign, so -1 is "L-1"."""
    if type(index) is not int:
        raise ValueError("value is not an exact integer")
    index &= 0xFFFFFFFF
    if index >> 31:
        return "L-" + to_decimal((1 << 32) - index)
    return "L" + to_decimal(index)


def priority_name(index):
    """The priority name assigned by priority_name 0x5fcebc0."""
    # The native index is an exact 32-bit dword (%esi at 0x5fcebc8..0x5fcebeb):
    # True/int-subclass spellings aliased "Low" and 1.0 crashed raw on the
    # tuple index, while exact integers wrap at 32 bits before matching 0..3.
    _pinned('PRIORITY_NAMES', ('Bottom', 'Low', 'High', 'User'))
    if type(index) is not int:
        raise ValueError("priority index is not an exact integer")
    idx32 = index & 0xFFFFFFFF
    if idx32 <= 3:
        return PRIORITY_NAMES[idx32]
    return "Invalid"


def priority_count(begin, end):
    """Number of 192-byte priority structs in [begin, end)."""
    # begin/end are qword pointers: bool/float/subclass spellings
    # invented a count (True..192 -> 0, 0..192.0 -> 1.0) and a
    # reversed range returned a negative struct count.
    _pinned('MASK64', 18446744073709551615)
    _pinned('STRUCT_SIZE', 192)
    if type(begin) is not int or type(end) is not int \
            or not 0 <= begin <= end <= MASK64:
        raise ValueError("priority range is not a qword [begin, end)")
    return (end - begin) // STRUCT_SIZE


def filler_skip(first16_zero, elem_count):
    """The filler's skip rule: skip a level whose first 16 bytes are
    both zero AND whose element count is 0.  (Its elem/flagged counts
    still join the Sum totals; its S and dense do not.)"""
    # first16_zero is an exact bool and elem_count an exact count:
    # "x"/False and 1/0.0 spelled the skip through truthiness and
    # float equality, skipping a level the filler would dump.
    if type(first16_zero) is not bool or type(elem_count) is not int \
            or elem_count < 0:
        raise ValueError("filler skip inputs are not exact bool/count")
    return first16_zero and elem_count == 0


def _add_i64(buf, off, value):
    cur = int.from_bytes(buf[off:off + 8], "little", signed=True)
    buf[off:off + 8] = ((cur + value) & MASK64).to_bytes(8, "little")


def _add_i32(buf, off, value):
    cur = int.from_bytes(buf[off:off + 4], "little", signed=True)
    buf[off:off + 4] = ((cur + value) & 0xFFFFFFFF).to_bytes(4, "little")


def _struct192(value, name, writable=False):
    # The level struct is exactly 192 raw bytes. A short dst was
    # silently extended by slice assignment, a short src read its
    # missing lanes as zero, and a bytearray subclass can spell a
    # length/contents its buffer never held; refuse all of those
    # before any lane lands.
    # Identity, not membership: a metaclass __eq__ returning True
    # would alias a foreign object as an exact bytes/bytearray.
    exact = type(value) is bytearray if writable else \
        type(value) is bytes or type(value) is bytearray
    if not exact or len(value) != STRUCT_SIZE:
        raise ValueError("%s is not an exact %d-byte struct"
                         % (name, STRUCT_SIZE))
    return value


def accumulate_192(dst, src):
    """Lane-wise accumulation of one 192-byte level struct into dst
    (the filler's snapshot accumulation; dst and src are bytearrays of
    192 bytes).  Returns dst."""
    _pinned_layout()
    dst = _struct192(dst, "dst", writable=True)
    src = _struct192(src, "src")
    for off in I64_LANES:
        for lane in (off, off + 8):
            _add_i64(dst, lane, i64(int.from_bytes(src[lane:lane + 8], "little")))
    _add_i64(dst, U64_SCALAR,
             i64(int.from_bytes(src[U64_SCALAR:U64_SCALAR + 8], "little")))
    _add_i32(dst, I32_SCALAR,
             int.from_bytes(src[I32_SCALAR:I32_SCALAR + 4], "little", signed=True))
    for off in I32_LANES:
        for lane in (off, off + 4, off + 8, off + 12):
            _add_i32(dst, lane,
                     int.from_bytes(src[lane:lane + 4], "little", signed=True))
    return dst


def diff_192(cur, prev):
    """Lane-wise difference of two 192-byte structs (the "Int" row's
    aggregate: current snapshot minus the previous snapshot)."""
    _pinned_layout()
    cur = _struct192(cur, "cur")
    prev = _struct192(prev, "prev")
    out = bytearray(STRUCT_SIZE)
    for off in I64_LANES:
        for lane in (off, off + 8):
            a = int.from_bytes(cur[lane:lane + 8], "little", signed=True)
            b = int.from_bytes(prev[lane:lane + 8], "little", signed=True)
            out[lane:lane + 8] = ((a - b) & MASK64).to_bytes(8, "little")
    a = int.from_bytes(cur[U64_SCALAR:U64_SCALAR + 8], "little", signed=True)
    b = int.from_bytes(prev[U64_SCALAR:U64_SCALAR + 8], "little", signed=True)
    out[U64_SCALAR:U64_SCALAR + 8] = ((a - b) & MASK64).to_bytes(8, "little")
    a = int.from_bytes(cur[I32_SCALAR:I32_SCALAR + 4], "little", signed=True)
    b = int.from_bytes(prev[I32_SCALAR:I32_SCALAR + 4], "little", signed=True)
    out[I32_SCALAR:I32_SCALAR + 4] = ((a - b) & 0xFFFFFFFF).to_bytes(4, "little")
    for off in I32_LANES:
        for lane in (off, off + 4, off + 8, off + 12):
            a = int.from_bytes(cur[lane:lane + 4], "little", signed=True)
            b = int.from_bytes(prev[lane:lane + 4], "little", signed=True)
            out[lane:lane + 4] = ((a - b) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out)


def struct_i64(buf, off):
    # off is an exact field offset into an exact byte buffer: a
    # bool/float offset, a negative offset wrapping to the tail, or
    # a short buffer zero-extending the i64 invents a field value.
    if (type(buf) is not bytes and type(buf) is not bytearray) \
            or type(off) is not int \
            or not 0 <= off <= len(buf) - 8:
        raise ValueError("struct_i64 field is not in an exact buffer")
    return int.from_bytes(buf[off:off + 8], "little", signed=True)


def sum_s(elements):
    """The filler's S_i (0x5f6c300 -> 0x5da4de0): sum of *(element + 0x10)
    as i64 over the leading run of non-null elements, stopping immediately
    at the first null pointer (sum_vec.txt 0x5da4e0d..0x5da4e19).
    elements is a list of (is_null, value_at_plus_0x10)."""
    # elements is an exact list of exact (bool, i64) tuples: a
    # string element unpacked as (is_null, value), a bool value
    # summed as 1, and truthy spellings dropped live elements.
    if type(elements) is not list:
        raise ValueError("elements is not an exact list")
    total = 0
    for entry in elements:
        if type(entry) is not tuple or len(entry) != 2 \
                or type(entry[0]) is not bool \
                or type(entry[1]) is not int:
            raise ValueError("element is not an exact (bool, int) tuple")
        is_null, value = entry
        if is_null:
            break
        total = (total + value) & MASK64
    return i64(total)


def ratio_for_level(level, index, owner_flush_cum, owner_addfile_cum):
    """The filler's per-level ratio.

    CORRECTED vs open PR #3164 (which claims "0.0 for level 0"): the
    level-0 denominator is owner+0x90 + owner+0x98, not zero.  The
    branch at filler 0x5ef22a2 only skips reloading the denominator
    from L+0x20+L+0x10; the division still runs when the owner sum is
    nonzero.  For level i != 0 the denominator is L+0x20+L+0x10.
    The numerator is L+0x30+L+0x28 in both cases; 0.0 when the
    denominator is 0.
    """
    numer = u64(struct_i64(level, 0x30) + struct_i64(level, 0x28))
    if index == 0:
        denom = u64(owner_flush_cum + owner_addfile_cum)
    else:
        denom = u64(struct_i64(level, 0x20) + struct_i64(level, 0x10))
    if denom == 0:
        return 0.0
    return u64_to_double(numer) / u64_to_double(denom)


def sum_ratio(snapshot, owner_flush_cum, owner_addfile_cum):
    """The filler's Sum-node ratio: (snap+0x30+snap+0x28) /
    (owner+0x90+owner+0x98), or 0.0 when that sum is 0."""
    numer = u64(struct_i64(snapshot, 0x30) + struct_i64(snapshot, 0x28))
    denom = u64(owner_flush_cum + owner_addfile_cum)
    if denom == 0:
        return 0.0
    return u64_to_double(numer) / u64_to_double(denom)


def aggregate_ratio(agg, flush_interval, addfile_interval):
    """The "Int" row's ratio: (agg+0x30+agg+0x28) /
    (1 + flush_interval + addfile_interval).  The denominator is
    always >= 1, so there is no zero guard here."""
    numer = u64(struct_i64(agg, 0x30) + struct_i64(agg, 0x28))
    denom = u64(1 + flush_interval + addfile_interval)
    return u64_to_double(numer) / u64_to_double(denom)


def blob_line(count, total, garbage):
    """The blob totals line (format 0x957c88):
    "\\nBlob file count: %zu, total size: %.1f GB, garbage size: %.1f GB,
    space amp: %.1f\\n\\n".  space amp is total/(total-garbage) when
    u64(garbage) < u64(total), else 0.0."""
    count = u64(count)
    total = u64(total)
    garbage = u64(garbage)
    total_gb = u64_to_double(total) * 2.0 ** -30
    garbage_gb = u64_to_double(garbage) * 2.0 ** -30
    if garbage < total:
        space_amp = u64_to_double(total) / u64_to_double(u64(total - garbage))
    else:
        space_amp = 0.0
    return ("\nBlob file count: %d, total size: %.1f GB, "
            "garbage size: %.1f GB, space amp: %.1f\n\n"
            % (count, total_gb, garbage_gb, space_amp))


def uptime_line(now_us, prev_total_us, owner700):
    """The uptime line (format 0x9621a8):
    "Uptime(secs): %.1f total, %.1f interval\\n".  total_secs is
    u64_to_double(u64(now - prev_total)) / 1e6 (0x5ef7451..0x5ef7468 +
    0x5ef7c6e unsigned fixup); interval_secs is total_secs - owner+0x700."""
    total_secs = u64_to_double(u64(now_us - prev_total_us)) / 1e6
    interval_secs = total_secs - owner700
    return "Uptime(secs): %.1f total, %.1f interval\n" % (total_secs, interval_secs)


def flush_line(cum, prev):
    """The flush line (format 0x95a548):
    "Flush(GB): cumulative %.3f, interval %.3f\\n"."""
    return ("Flush(GB): cumulative %.3f, interval %.3f\n"
            % (u64_to_double(cum) * 2.0 ** -30,
               u64_to_double(u64(cum - prev)) * 2.0 ** -30))


def addfile_gb_line(cum, prev):
    """The AddFile(GB) line (format 0x9661b0)."""
    return ("AddFile(GB): cumulative %.3f, interval %.3f\n"
            % (u64_to_double(cum) * 2.0 ** -30,
               u64_to_double(u64(cum - prev)) * 2.0 ** -30))


def addfile_count_line(kind, cum, prev):
    """The AddFile(Total Files) / (L0 Files) / (Keys) lines
    (formats 0x964030, 0x95cf78, 0x9590d0):
    "AddFile(<kind>): cumulative %lu, interval %lu\\n".  The interval
    is a u64 subtraction, so it wraps when cum < prev."""
    return ("AddFile(%s): cumulative %d, interval %d\n"
            % (kind, u64(cum), u64(cum - prev)))


def compaction_lines(write_total, read_total, secs_total, uptime_total,
                     write_prev, read_prev, secs_prev, interval_secs):
    """The cumulative and interval compaction lines (formats 0x964aa8
    and 0x964b10).  Each MB/s divisor uses `comisd %xmm0, 0.001; ja`
    (0x5ef773f / 0x5ef77f9), substituting 0.001 only when 0.001 > uptime
    so NaN propagates rather than clamping to 0.001.  Both cumulative and
    interval microsecond totals convert via unsigned u64->double
    (0x5ef76cd/0x5ef7c99 and 0x5ef7788/0x5ef7b98)."""
    cum_div = 0.001 if 0.001 > uptime_total else uptime_total
    int_div = 0.001 if 0.001 > interval_secs else interval_secs
    cumulative = ("Cumulative compaction: %.2f GB write, %.2f MB/s write, "
                  "%.2f GB read, %.2f MB/s read, %.1f seconds\n"
                  % (u64_to_double(write_total) * 2.0 ** -30,
                     (u64_to_double(write_total) * 2.0 ** -20) / cum_div,
                     u64_to_double(read_total) * 2.0 ** -30,
                     (u64_to_double(read_total) * 2.0 ** -20) / cum_div,
                     u64_to_double(secs_total) / 1e6))
    interval = ("Interval compaction: %.2f GB write, %.2f MB/s write, "
                "%.2f GB read, %.2f MB/s read, %.1f seconds\n"
                % (u64_to_double(u64(write_total - write_prev)) * 2.0 ** -30,
                   (u64_to_double(u64(write_total - write_prev)) * 2.0 ** -20) / int_div,
                   u64_to_double(u64(read_total - read_prev)) * 2.0 ** -30,
                   (u64_to_double(u64(read_total - read_prev)) * 2.0 ** -20) / int_div,
                   u64_to_double(u64(secs_total - secs_prev)) / 1e6))
    return cumulative, interval


_PARSE_U64_SUFFIX_SHIFTS = {
    "K": 10, "k": 10,
    "M": 20, "m": 20,
    "G": 30, "g": 30,
    "T": 40, "t": 40,
}


def parse_u64(text):
    """The decimal-string -> u64 parser 0x61d1540 (strlen + __isoc23_strtoull
    base 10 + K/M/G/T suffix shift table at 0x61d1630..0x61d1714).

    Raises ValueError on no digits (0x61d15f4..0x61d15f7 -> 0x61d1756
    __throw_invalid_argument) and OverflowError on u64 overflow / ERANGE
    (0x61d15fd..0x61d1602 -> 0x61d1719 __throw_out_of_range), matching
    the binary instead of returning 0 or clamping."""
    _pinned('MASK64', 18446744073709551615)
    _pinned('_PARSE_U64_SUFFIX_SHIFTS',
            {'K': 10, 'k': 10, 'M': 20, 'm': 20,
             'G': 30, 'g': 30, 'T': 40, 't': 40})
    if type(text) is not str:
        raise ValueError("parse_u64 text must be an exact string")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("parse_u64 text is not valid UTF-8")
    # 0x61d1588: strlen stops the strtoull copy at the first embedded NUL.
    cstr = text.split("\x00", 1)[0]
    i = 0
    n = len(cstr)
    while i < n and cstr[i] in " \t\n\v\f\r":
        i += 1
    sign = 1
    if i < n and cstr[i] in "+-":
        if cstr[i] == "-":
            sign = -1
        i += 1
    value = 0
    any_digit = False
    overflow = False
    while i < n and "0" <= cstr[i] <= "9":
        any_digit = True
        digit = ord(cstr[i]) - ord("0")
        if not overflow:
            if value > (MASK64 - digit) // 10:
                overflow = True
            else:
                value = value * 10 + digit
        i += 1
    if not any_digit:
        raise ValueError("stoull: invalid_argument (no digits converted)")
    if overflow:
        raise OverflowError("stoull: out_of_range (ERANGE)")
    if sign < 0:
        value = (-value) & MASK64
    # 0x61d1630..0x61d1714: single suffix char at orig_str[consumed].
    if i < len(text):
        shift = _get_strict(_PARSE_U64_SUFFIX_SHIFTS, text[i])
        if shift is not None:
            value = (value << shift) & MASK64
    return value


def stall_sum(stops_text, delays_text):
    """The stall total: parse_u64("total-stops") + parse_u64("total-delays")."""
    return u64(parse_u64(stops_text) + parse_u64(delays_text))


def stall_interval_line(total, prev):
    """The sibling 0x5ef6280 interval line, appended only when the
    64-bit stall total is nonzero (0x5ef63c6..0x5ef63cc):
    "interval: <total - prev> total count\\n"."""
    total = u64(total)
    if total == 0:
        return ""
    return "interval: %d total count\n" % u64(total - prev)
