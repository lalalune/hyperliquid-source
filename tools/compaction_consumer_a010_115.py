"""Python model of node #115 routines 0x5efa010 (main), 0x5ef1fa0 (filler),
0x5ef1630 (metric insert) and 0x5ef5d40 (summary consumer) (RE-001 work
item).

Behaviour (see research/work-items/RE-001-compaction-consumer-a010-115/):
the main routine takes (owner, out_map).  It calls the filler, which
builds an outer map<std::map<int, std::map<int, double>>> keyed by level
marker (one entry per level plus a "Sum" entry with key -1) whose inner
maps hold 21 per-level compaction metrics (ids 1..21, inserted by
0x5ef1630), then walks the outer map and writes, for every (level,
metric) pair, out["compaction." + label + "." + name] = "%f" % value,
where label is "Sum" for marker -1 else "L" + decimal(marker) and name
is the metric's internal name from the global pair map at 0x6503a00
(keys 1..21, built by the static initializer 0x5efbd80).  It then calls
the summary consumer 0x5ef5d40, which writes ten further entries
(six tag-selected counters from the nested i in 0..2, ebp in 0..1 loop
at 0x5ef5d8b..0x5ef6038, plus two ongoing-compaction counters and
the total-stops / total-delays aggregates) as decimal strings.

The decimal conversion is emulated literally from the binary: the
digit-count dispatch, the divide-by-100 magic (0x28f5c28f5c28f5c3) with
the (hi & ~3) + (hi >> 2) adjustment, and the two-digit table (the same
table and magics the summary consumer's own u64->string helper 0x5d4f970
uses).  The u64-to-double conversion is emulated literally too (the
(v >> 1) | (v & 1) fixup, convert, double).  Both are tested against
Python's own str() / float() on large random samples.
"""

import math

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
MAGIC100 = 0x28F5C28F5C28F5C3
MAGIC10000 = 0x346DC5D63886594B
K2_30 = 9.313225746154785e-10  # 2**-30, .rodata 0x459c48
K2_20 = 9.5367431640625e-07    # 2**-20, .rodata 0x459638
ONE_MILLION = 1000000.0        # .rodata 0x4599a0

# The global pair map at 0x6503a00: std::map<int, std::pair<std::string,
# std::string>>, keys 1..21, built by the static initializer 0x5efbd80
# (see derive_names.py in the packet).  The main routine reads the FIRST
# string (the internal name) through map::at; the sibling formatter
# 0x5eedda0 reads the SECOND string (the display name) for its columns.
PAIR_TABLE = [
    (1, "NumFiles", "Files"),
    (2, "CompactedFiles", "CompactedFiles"),
    (3, "SizeBytes", "Size"),
    (4, "Score", "Score"),
    (5, "ReadGB", "Read(GB)"),
    (6, "RnGB", "Rn(GB)"),
    (7, "Rnp1GB", "Rnp1(GB)"),
    (8, "WriteGB", "Write(GB)"),
    (9, "WnewGB", "Wnew(GB)"),
    (10, "MovedGB", "Moved(GB)"),
    (11, "WriteAmp", "W-Amp"),
    (12, "ReadMBps", "Rd(MB/s)"),
    (13, "WriteMBps", "Wr(MB/s)"),
    (14, "CompSec", "Comp(sec)"),
    (15, "CompMergeCPU", "CompMergeCPU(sec)"),
    (16, "CompCount", "Comp(cnt)"),
    (17, "AvgSec", "Avg(sec)"),
    (18, "KeyIn", "KeyIn"),
    (19, "KeyDrop", "KeyDrop"),
    (20, "RblobGB", "Rblob(GB)"),
    (21, "WblobGB", "Wblob(GB)"),
]
PAIR_FIRST = {k: first for k, first, _ in PAIR_TABLE}
PAIR_SECOND = {k: second for k, _, second in PAIR_TABLE}

# The two-digit table the binary builds on the stack from thirteen
# .rodata chunks (0x451750, 0x453230, 0x456910, 0x453e00, 0x451db0,
# 0x452ba0, 0x455590, 0x456240, 0x456920, 0x4528d0, 0x456250, 0x453240,
# 0x454870); verify.py checks the binary's chunks assemble to this.
DIGIT_TABLE = b"".join(("%02d" % i).encode("ascii") for i in range(100))

# Level-struct fields used by the metric insert, by offset from the
# struct base (owner+0x138 + level*0xc0).  The snapshot accumulates the
# same fields lane-wise (paddq for the i64 lanes, paddd for the i32 at
# +0x68); the model keeps the snapshot as a dict of the same shape.
LEVEL_FIELDS = ("f00", "f08", "f10", "f18", "f20", "f28", "f30", "f38",
                "f50", "f58", "f60", "f68")
I32_FIELDS = ("f68",)


def s32(v):
    """Interpret the low 32 bits as a signed 32-bit int."""
    v = _exact_int(v, "value") & MASK32
    return v - (1 << 32) if v >= (1 << 31) else v


def s64(v):
    """Interpret the low 64 bits as a signed 64-bit int."""
    v = _exact_int(v, "value") & MASK64
    return v - (1 << 64) if v >= (1 << 63) else v


def div100(v):
    """Literal emulation of the binary's divide-by-100 step.

    hi = ((v >> 2) * MAGIC100) >> 64; q = hi >> 2;
    rem = v - 20 * ((hi & ~3) + (hi >> 2)).  Returns (q, rem).
    """
    v = _exact_int(v, "value")
    hi = (((v >> 2) * MAGIC100) & ((1 << 128) - 1)) >> 64
    q = hi >> 2
    rem = v - 20 * ((hi & ~3) + (hi >> 2))
    return q, rem


def _exact_int(v, name):
    # The modelled operands are native words/doubles: bool, an int
    # subclass or a float must not alias the qword (True formatted
    # as "1", 1.0 crashed raw on the mask) any more than a str may.
    if type(v) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return v


def digit_count(v):
    """Literal emulation of the binary's digit-count dispatch.

    Thresholds 9/99/999/9999, then repeated divide-by-10000 steps
    (magic 0x346dc5d63886594b, >> 75) adding 4 per step, with the
    999999/9999999/99999999 cut-offs adding 5/6/7 to the running count.
    """
    v = _exact_int(v, "value")
    if not 0 <= v <= MASK64:
        raise ValueError("value must be an unsigned 64-bit integer")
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
    """Literal emulation of the binary's u64 -> decimal string.

    Small values take the direct paths (1 digit written outright, 2
    digits from the table); larger values run the divide-by-100 loop
    writing digit pairs from the end of the buffer backwards, then the
    leading one or two digits.
    """
    v = _exact_int(v, "value") & MASK64
    if v <= 9:
        return chr(ord("0") + v)
    if v <= 99:
        return DIGIT_TABLE[2 * v:2 * v + 2].decode("ascii")
    n = digit_count(v)
    buf = bytearray(n)
    idx = n - 1
    cur = v
    while True:
        q, rem = div100(cur)
        buf[idx] = DIGIT_TABLE[2 * rem + 1]
        buf[idx - 1] = DIGIT_TABLE[2 * rem]
        idx -= 2
        pre = cur
        cur = q
        if pre <= 9999:
            break
    if pre > 999:
        buf[0] = DIGIT_TABLE[2 * cur]
        buf[1] = DIGIT_TABLE[2 * cur + 1]
    else:
        buf[0] = ord("0") + cur
    return buf.decode("ascii")


def u64_to_double(v):
    """Literal emulation of the binary's unsigned u64 -> double.

    Non-negative as signed (v < 2**63): plain cvtsi2sd.  Negative as
    signed: the standard fixup (t = (v >> 1) | (v & 1), convert t,
    double it).  Both paths equal float(v) on their own domain.
    """
    v = _exact_int(v, "value") & MASK64
    if v < (1 << 63):
        return float(v)
    t = (v >> 1) | (v & 1)
    return float(t) * 2.0


def format_f(x):
    """C printf("%f") of a double: 6 digits after the point.

    Python's "%.6f" matches C except for NaN: C prints "-nan" for the
    negative (sign-bit-set) QNaN that x86 DIVSD produces, while Python
    prints "nan" for any NaN.
    """
    if type(x) is not float:
        raise ValueError("value must be an exact float")
    if math.isnan(x):
        return "-nan" if math.copysign(1.0, x) < 0 else "nan"
    if math.isinf(x):
        return "inf" if x > 0 else "-inf"
    return "%.6f" % x


def div_double(a, b):
    """x86 DIVSD semantics: a / b, with a / 0.0 yielding signed inf
    (sign(a) XOR sign(b)) for nonzero a, a sign-bit-set QNaN for
    0.0 / 0.0, and preserving an input NaN dividend."""
    # DIVSD operands are doubles: exact int/float only, so a
    # bool/str spelling cannot alias or crash raw on the compare.
    if type(a) is not int and type(a) is not float:
        raise ValueError("dividend must be an exact number")
    if type(b) is not int and type(b) is not float:
        raise ValueError("divisor must be an exact number")
    a = float(a)
    b = float(b)
    if b == 0.0:
        if math.isnan(a):
            return a
        if a == 0.0:
            return math.copysign(float("nan"), -1.0)
        return math.copysign(
            float("inf"),
            math.copysign(1.0, a) * math.copysign(1.0, b),
        )
    return a / b


def map_at(registry, i):
    """std::map::at(i): the key must exist, else out_of_range ("map::at")."""
    if type(registry) is not dict or type(i) is not int:
        raise ValueError("map::at")
    if i not in registry:
        raise ValueError("map::at")
    return registry[i]


def insert_or_assign(out, key, value):
    """The out-map insert-or-assign (lower_bound + map_node_create
    0x5ef3ed0 on a miss, string move-assign 0x5eebb20 into node+0x40).
    In dict terms this is plain assignment; a miss creates the entry."""
    out[key] = value


def scalar_sum(entries):
    """0x5f6c300 -> 0x5da4de0: sum of +0x10 over the leading run of
    non-null pointers in [begin, end).  entries is a list of
    (is_null, plus10_value).

    The leaf loads each pointer in turn and jumps back to add only
    when it is non-null; a null pointer falls through to the
    return, so the walk stops at the first null and entries after
    it are never read -- the same walk the level-stats model pins
    for this leaf (tools/level_stats_formatter_115.py leaf_sum).
    Skipping a null and resuming would sum pointers the binary
    never reaches."""
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list/tuple")
    total = 0
    for entry in entries:
        if type(entry) not in (list, tuple) or len(entry) != 2:
            raise ValueError("entry must be an exact pair")
        is_null, value = entry
        if type(is_null) is not bool:
            raise ValueError("is_null must be an exact bool")
        if is_null:
            break
        total = (total + _exact_int(value, "plus10 value")) & MASK64
    return total


def level_skip(level, elem_count):
    """The filler's per-level skip (filler.txt 0x5ef2197..0x5ef21aa):
    a level is skipped (no snapshot accumulation, no metric insert, no
    outer-map node) when its first 16 bytes are both zero and it has no
    elements.  Its elem/flagged counts still join the Sum totals."""
    # 0x5ef219b..0x5ef21aa: ORs two 64-bit qwords (f00 | f08), then tests
    # signed 32-bit %edx with test %edx,%edx; jle.
    f00 = _exact_int(level["f00"], "f00") & MASK64
    f08 = _exact_int(level["f08"], "f08") & MASK64
    return (f00 | f08) == 0 and s32(_exact_int(elem_count, "elem_count")) <= 0


def ratio_for_level(level, level_index, owner90=0, owner98=0):
    """The filler's per-level ratio (filler.txt 0x5ef20c0..0x5ef20d0,
    0x5ef22c4..0x5ef2329): for level 0, rax keeps (owner+0x90 +
    owner+0x98) instead of reloading (L+0x20 + L+0x10); returns 0.0
    when the denominator is 0, else (double)(L+0x30 + L+0x28) /
    (double)den."""
    if type(level_index) is not int:
        raise ValueError("level_index must be an exact integer")
    if level_index == 0:
        den = (_exact_int(owner90, "owner90")
               + _exact_int(owner98, "owner98")) & MASK64
    else:
        if type(level) is not dict:
            raise ValueError("level must be an exact dict")
        den = (_exact_int(level["f20"], "f20")
               + _exact_int(level["f10"], "f10")) & MASK64
    if den == 0:
        return 0.0
    if type(level) is not dict:
        raise ValueError("level must be an exact dict")
    num = (_exact_int(level["f30"], "f30")
           + _exact_int(level["f28"], "f28")) & MASK64
    return u64_to_double(num) / u64_to_double(den)


def metric_values(level, elem_count, flagged_count, s_value, dense,
                  ratio):
    """0x5ef1630: the 21 metric values for one level struct.

    level is a dict of the LEVEL_FIELDS (i64 values, f68 an i32);
    elem_count / flagged_count are the i32 counts; s_value is the
    0x5f6c300 sum as a double; dense is the dense double; ratio is the
    filler ratio.  Returns {metric_id: float} for ids 1..21.
    """
    if type(level) is not dict:
        raise ValueError("level must be an exact dict")
    for _name, _value in (("s_value", s_value), ("dense", dense),
                          ("ratio", ratio)):
        if type(_value) is not int and type(_value) is not float:
            raise ValueError("%s must be an exact number" % _name)
    s_value = float(s_value)
    dense = float(dense)
    ratio = float(ratio)
    f = level
    rdx_total = (_exact_int(f["f10"], "f10")
                 + _exact_int(f["f18"], "f18")
                 + _exact_int(f["f20"], "f20")) & MASK64
    r14_total = (_exact_int(f["f28"], "f28")
                 + _exact_int(f["f30"], "f30")) & MASK64
    base = u64_to_double((_exact_int(f["f00"], "f00") + 1) & MASK64) / ONE_MILLION
    f68 = s32(f["f68"])
    return {
        1: float(s32(elem_count)),
        2: float(s32(flagged_count)),
        3: s_value,
        4: dense,
        5: u64_to_double(rdx_total) * K2_30,
        6: u64_to_double(f["f10"]) * K2_30,
        7: u64_to_double(f["f18"]) * K2_30,
        8: u64_to_double(f["f28"]) * K2_30,
        # 0x5ef184b..0x5ef1875: sub %r15,%r13; cvtsi2sd %r13,%xmm0 has no
        # sign test or high-bit fixup, so this difference is signed.
        9: float(s64(_exact_int(f["f28"], "f28")
                     - _exact_int(f["f18"], "f18"))) * K2_30,
        10: u64_to_double(f["f38"]) * K2_30,
        11: ratio,
        12: div_double(u64_to_double(rdx_total) * K2_20, base),
        13: div_double(u64_to_double(r14_total) * K2_20, base),
        14: u64_to_double(f["f00"]) / ONE_MILLION,
        15: u64_to_double(f["f08"]) / ONE_MILLION,
        16: float(f68),
        17: 0.0 if f68 == 0 else
            div_double(u64_to_double(f["f00"]) / ONE_MILLION, float(f68)),
        18: u64_to_double(f["f50"]),
        19: u64_to_double(f["f58"]),
        20: u64_to_double(f["f20"]) * K2_30,
        21: u64_to_double(f["f30"]) * K2_30,
    }


def snapshot_add(snapshot, level):
    """Lane-wise accumulation of one level struct into the snapshot
    (filler.txt 0x5ef21b0..0x5ef229b): paddq for the i64 lanes, paddd
    for the i32 at +0x68.  Returns a new snapshot dict."""
    if type(snapshot) is not dict or type(level) is not dict:
        raise ValueError("snapshot/level must be exact dicts")
    out = {}
    for field in LEVEL_FIELDS:
        total = (_exact_int(snapshot[field], field)
                 + _exact_int(level[field], field))
        if field in I32_FIELDS:
            out[field] = s32(total)
        else:
            out[field] = total & MASK64
    return out


def zero_level():
    """An all-zero level struct / snapshot."""
    return {field: 0 for field in LEVEL_FIELDS}


def sum_ratio(snapshot, owner90, owner98):
    """The Sum node's ratio (filler.txt 0x5ef251a..0x5ef2565): 0.0 when
    (owner+0x90 + owner+0x98) is 0, else (double)(snap+0x30 +
    snap+0x28) / (double)(owner+0x90 + owner+0x98)."""
    den = (_exact_int(owner90, "owner90")
           + _exact_int(owner98, "owner98")) & MASK64
    if den == 0:
        return 0.0
    if type(snapshot) is not dict:
        raise ValueError("snapshot must be an exact dict")
    num = (_exact_int(snapshot["f30"], "f30")
           + _exact_int(snapshot["f28"], "f28")) & MASK64
    return u64_to_double(num) / u64_to_double(den)


def fill_outer(levels, per_level, owner90, owner98):
    """The filler 0x5ef1fa0 (normal path): builds the outer map
    {marker: {metric_id: float}}.

    levels is the list of level structs (dicts of LEVEL_FIELDS);
    per_level is the parallel list of (elem_count, flagged_count,
    s_value, dense); owner90/owner98 are the owner u64s at +0x90/+0x98.
    A level is skipped by level_skip; the Sum node (marker -1) is
    inserted unconditionally, its metrics computed from the accumulated
    snapshot with the summed elem/flagged/S totals and dense 0.0.
    """
    if type(levels) not in (list, tuple) \
            or type(per_level) not in (list, tuple):
        raise ValueError("levels/per_level must be exact lists/tuples")
    if len(levels) != len(per_level):
        raise ValueError("levels and per_level must be parallel")
    outer = {}
    snapshot = zero_level()
    elem_total = 0
    flagged_total = 0
    s_total = 0.0
    for index, (level, (elem, flagged, s_value, dense)) in enumerate(
            zip(levels, per_level)):
        elem_total = (elem_total + s32(elem)) & MASK32
        flagged_total = (flagged_total + s32(flagged)) & MASK32
        if level_skip(level, elem):
            continue
        snapshot = snapshot_add(snapshot, level)
        if type(s_value) is not int and type(s_value) is not float:
            raise ValueError("s_value must be an exact number")
        s_total += float(s_value)
        outer[index] = metric_values(
            level, elem, flagged, s_value, dense,
            ratio_for_level(level, index, owner90, owner98))
    # The Sum node: totals, snapshot, dense 0.0 (filler.txt 0x5ef251a..).
    outer[-1] = metric_values(
        snapshot, s32(elem_total), s32(flagged_total), s_total, 0.0,
        sum_ratio(snapshot, owner90, owner98))
    return outer


def label_for(marker):
    """The main routine's level label (main.txt 0x5efa12d..0x5efa353):
    "Sum" for marker -1, else "L" + signed 32-bit decimal(marker)."""
    # 0x5efa12d loads the key as a dword and 0x5efa130 compares that dword
    # with -1.  0x5efa139..0x5efa144 (shr $0x1f; neg; cmovs) take the sign
    # and the 32-bit magnitude; 0x5efa1dd..0x5efa200 put '-' before the
    # digits when the sign bit is set.
    marker = s32(_exact_int(marker, "marker"))
    if marker == -1:
        return "Sum"
    sign = "-" if marker < 0 else ""
    return "L" + sign + to_decimal(abs(marker))


def compaction_key(label, metric_name):
    """The out-map key: "compaction." + label + "." + name."""
    return "compaction." + label + "." + metric_name


def emit_compaction_stats(outer, name_map=None):
    """The main routine 0x5efa010: outer map -> out map.

    outer is {marker: {metric_id: float}}; name_map is the metric-id ->
    internal-name table (defaults to the global pair map's first
    strings).  Returns the out map (dict of str -> str), values
    formatted with "%f" (6 decimal places)."""
    names = PAIR_FIRST if name_map is None else name_map
    out = {}
    for marker in sorted(outer):
        label = label_for(marker)
        for metric_id in sorted(outer[marker]):
            name = map_at(names, metric_id)
            key = compaction_key(label, name)
            insert_or_assign(out, key,
                             format_f(outer[marker][metric_id]))
    return out


def tag_index(i, ebp):
    """0x5fc9e20: the (i, ebp) -> tag table.  Returns 0xe (skip) for
    out-of-range inputs."""
    # 0x5fc9e24..0x5fc9e86 compares 32-bit %edi and %esi.
    i32 = _exact_int(i, "i") & MASK32
    ebp32 = _exact_int(ebp, "ebp") & MASK32
    if i32 == 0:
        return 0 if ebp32 == 0 else 1 if ebp32 == 1 else 0xE
    if i32 == 1:
        return 2 if ebp32 == 0 else 3 if ebp32 == 1 else 0xE
    if i32 == 2:
        return 4 if ebp32 == 0 else 5 if ebp32 == 1 else 0xE
    return 0xE


def part_a(i):
    """0x5fc9960: the first half of a summary name, for i in {0,1,2,4}."""
    names = {
        0: "memtable-limit",
        1: "l0-file-count-limit",
        2: "pending-compaction-bytes",
        4: "write-buffer-manager-limit",
    }
    if i not in names:
        raise ValueError("part_a undefined for %d" % i)
    return names[i]


def part_b(ebp):
    """0x5fc9ce0: the second half of a summary name, for ebp in {0,1}."""
    if ebp == 0:
        return "delays"
    if ebp == 1:
        return "stops"
    raise ValueError("part_b undefined for %d" % ebp)


def name_builder(i, ebp):
    """0x5fca2d0: part_a(i) + "-" + part_b(ebp), defined only when the
    gates (unsigned 32-bit i <= 2 or i == 4) and (32-bit ebp in {0, 1})
    pass; else ""."""
    # 0x5fc9eb4 (cmp $0x2,%edi; setbe %al) and 0x5fc9ec4 (cmp $0x4,%edi;
    # sete %al) are unsigned 32-bit comparisons on %edi, and 0x5fc9d19/
    # 0x5fc9d1d test 32-bit %ebx.
    i32 = _exact_int(i, "i") & MASK32
    ebp32 = _exact_int(ebp, "ebp") & MASK32
    if not (i32 <= 2 or i32 == 4):
        return ""
    if ebp32 not in (0, 1):
        return ""
    return part_a(i32) + "-" + part_b(ebp32)


def final_summary(owner):
    """The summary consumer 0x5ef5d40: owner fields -> the ten
    trailing out-map entries.

    owner is a dict keyed by offset: 0xb8, 0xc0, 0xc8, 0xd0, 0xd8,
    0xe0 (tag-selected counters: owner+0xb8 + tag*8 for tags 0..5
    across the nested loop i in 0..2, ebp in 0..1 at
    0x5ef5d8b..0x5ef6038), plus 0xe8, 0xf0 (ongoing-compaction
    counters).  Returns the out map (dict of str -> str), values as
    decimal strings."""
    out = {}
    delays_total = 0
    stops_total = 0
    for i in range(3):
        for ebp in (0, 1):
            tag = tag_index(i, ebp)
            if tag == 0xE:
                continue
            value = owner[0xB8 + tag * 8]
            insert_or_assign(out, name_builder(i, ebp), to_decimal(value))
            if ebp == 0:
                delays_total = (delays_total + value) & MASK64
            else:
                stops_total = (stops_total + value) & MASK64
    insert_or_assign(
        out, "cf-l0-file-count-limit-delays-with-ongoing-compaction",
        to_decimal(owner[0xE8]))
    insert_or_assign(
        out, "cf-l0-file-count-limit-stops-with-ongoing-compaction",
        to_decimal(owner[0xF0]))
    insert_or_assign(out, "total-stops", to_decimal(stops_total))
    insert_or_assign(out, "total-delays", to_decimal(delays_total))
    return out


def build_map(levels, per_level, owner90, owner98, owner_fields):
    """The whole behaviour end to end: filler + main emission + the
    summary consumer.  Returns the merged out map."""
    outer = fill_outer(levels, per_level, owner90, owner98)
    out = emit_compaction_stats(outer)
    out.update(final_summary(owner_fields))
    return out
