"""Model of node #115 group-report formatter 0x5f6c320 (RE-001, work item
RE-001-group-report-formatter-115).

Window (digest-verified node #115 binary, see the work-item packet):
  formatter 0x5f6c320 -- whole 439-byte function, end to end.

Layout pinned by the disassembly:
  obj+0xa90  flag byte; nonzero skips the base-level prefix line
  obj+0x10   signed 32-bit group count
  obj+0xaf8  double level multiplier (special-branch gate)
  obj+0xaf0  signed 32-bit base level (special-branch %d)
  obj+0x18   pointer to a qword array, indexed by the signed base
             level for the special-branch %lu
  obj+0xa98  24-byte group entries: begin qword, end qword, third
             qword never read; elements are 8-byte pointers in
             [begin, end)
  obj+0xf38  pointer to the double printed as the max score
  obj+0xbd0, obj+0xbc8, obj+0xb38  qwords feeding the compaction
             count: ((bd0 - bc8) >> 4, arithmetic) + b38, wrapping
             at 64 bits, printed as %zu

Format literals pinned by the disassembly (rodata addresses in the
packet's records):
  "base level %d level multiplier %.2f max bytes base %lu " (0x96c108)
  "files[" (0x43408a)
  "%d " (0x44b345)
  "] max score %.2f" (0x4446c7)
  " (%zu files need compaction)" (0x443873)

The function writes into a 1000-byte caller buffer and returns the
buffer pointer. This model returns the buffer text. It covers the
non-truncating regime only: every test keeps the total output well
under 1000 bytes, so the native snprintf truncation arms (a group
line whose return is negative or reaches the remaining space, which
breaks the group loop) are not pinned here; they are recorded as an
unknown in the packet.
"""

MASK = (1 << 64) - 1
BUFFER_BYTES = 1000


def _within_buffer(out):
    # The caller buffer is 1000 bytes, so at most 999 characters
    # plus the NUL fit. This model covers the non-truncating
    # regime only (see the module docstring): a rendering that
    # reaches the buffer size would take the native snprintf
    # truncation arms, which are not pinned here, so refuse it
    # instead of returning text no run of the window can leave
    # in the buffer.
    if len(out) >= BUFFER_BYTES:
        raise ValueError(
            "group report does not fit the %d-byte buffer"
            % BUFFER_BYTES)
    return out


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _u64(value):
    return _exact(value, "qword") & MASK


def _s64(value):
    value = _exact(value, "64-bit value") & MASK
    return value - (1 << 64) if value >= (1 << 63) else value


def _s32(value):
    value = _exact(value, "32-bit value") & 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def _c_percent_d(value64):
    """C %d of a 64-bit register value: the low 32 bits, signed."""
    return _s32(value64)


def _group_element_count(begin, end):
    """(end - begin) >> 3, arithmetic shift on the wrapped 64-bit
    difference, as the formatter's group loop computes it."""
    return _s64((_u64(end) - _u64(begin)) & MASK) >> 3


def _compaction_count(bd0, bc8, b38):
    """((bd0 - bc8) >> 4, arithmetic) + b38, wrapping at 64 bits."""
    return _u64((_s64((_u64(bd0) - _u64(bc8)) & MASK) >> 4) + _u64(b38))


def _double(value, name):
    # A double field holds a binary double: an exact int past
    # the double range has no such spelling, so refuse it with
    # the model's ValueError instead of float()'s bare
    # OverflowError.
    # Identity, not membership: a metaclass __eq__ can lie and
    # pass a `type(value) in (int, float)` check for a foreign
    # object spelling the double through __float__.
    if type(value) is not int and type(value) is not float:
        raise ValueError("%s must be an exact number" % name)
    try:
        return float(value)
    except OverflowError:
        raise ValueError("%s is outside the double range" % name)


def _field(obj, name):
    # A str-subclass key hash-equals the field name without being
    # it, so a plain lookup spells the documented record through a
    # key nobody modelled. Only an exact str key is the field;
    # anything else is the missing field already refused here.
    if not any(type(key) is str and key == name for key in obj):
        raise ValueError("obj is missing field %r" % name)
    return obj[name]


def _fmt_double_2(value):
    """C %.2f of a double. Python's format uses the same binary-double
    value and the same round-half-even rule glibc printf applies."""
    return format(_double(value, "double"), ".2f")


def format_group_report(obj, groups):
    """Render the formatter's output string.

    obj is a dict with keys: flag_a90 (byte), count (signed 32-bit
    int), af8 (float), af0 (signed 32-bit int), arr18 (sequence of
    qwords indexed by af0), max_score (float, the double at
    [obj+0xf38]), bd0, bc8, b38 (qwords).
    groups is a list of (begin, end) pairs; only groups[:count] are
    read, and only when count > 0.
    """
    # Read both fields at native width: the flag is the byte at
    # obj+0xa90 (cmpb $0,0xa90 at 0x5f6c338), so 256 is flag 0, and
    # the count is the signed 32-bit field at obj+0x10 (cmpl $1 at
    # 0x5f6c341; mov/test/jle at 0x5f6c380), so a raw dword with
    # the sign bit set is negative and bits above bit 31 are not
    # part of the count.
    if type(obj) is not dict:
        raise ValueError("obj must be an exact dict")
    flag = _exact(_field(obj, "flag_a90"), "flag") & 0xFF
    count = _s32(_field(obj, "count"))
    # Special branch: flag == 0, count > 1, and af8 != 0.0. The native
    # test is ucomisd against +0.0 with jp/jne to the special branch,
    # so NaN also takes it (NaN != 0.0 in Python too) and -0.0 does
    # not (it compares equal to +0.0).
    af8 = _double(_field(obj, "af8"), "af8")
    special = flag == 0 and count > 1 and af8 != 0.0
    out = ""
    if special:
        level = _s32(_field(obj, "af0"))
        # The native index is the sign-extended i32 into the qword
        # array at obj+0x18: a negative level reads before the array,
        # it does not wrap to the last element as Python indexing
        # would. Guard it like the past-the-end case (IndexError).
        # Exact list/tuple only: a dict {0: 7} or b"\x07" would
        # alias the qword array through key/byte indexing.
        arr18 = _field(obj, "arr18")
        if type(arr18) is not list and type(arr18) is not tuple:
            raise ValueError("arr18 must be an exact list or tuple")
        if level < 0 or level >= len(arr18):
            raise IndexError("base level %d outside arr18" % level)
        base = arr18[level]
        out += ("base level %d level multiplier %s max bytes base %d "
                % (level, _fmt_double_2(af8), _u64(base)))
        _within_buffer(out)
    out += "files["
    # Tracked offset ebp: special length + 6, then one "%d " line per
    # group. In the non-truncating regime ebp == len(out) throughout,
    # so the strip below (ebp -= 1 when ebp > 0) drops the last
    # character of the text built so far.
    ebp = len(out)
    if count > 0:
        # Exact list/tuple of exact (begin, end) pairs only:
        # unpacking alone accepts a dict group as its two keys
        # ({0: 0, 8: 8} reads as begin 0, end 8), a 2-byte bytes
        # group as its byte values, and a dict `groups` keyed by
        # index. Groups stay unread when count <= 0.
        # Identity, not membership, for groups/pair too: a
        # metaclass __eq__ lie must not alias the group array.
        if type(groups) is not list and type(groups) is not tuple:
            raise ValueError("groups must be an exact list or tuple")
        if count > len(groups):
            raise ValueError("count exceeds the groups supplied")
        for i in range(count):
            pair = groups[i]
            if (type(pair) is not list and type(pair) is not tuple) \
                    or len(pair) != 2:
                raise ValueError(
                    "group must be an exact (begin, end) pair")
            begin, end = pair
            cnt64 = _group_element_count(begin, end)
            out += "%d " % _c_percent_d(cnt64)
            _within_buffer(out)
            ebp += len("%d " % _c_percent_d(cnt64))
    if ebp > 0:
        out = out[:-1]
        ebp -= 1
    out += "] max score %s" % _fmt_double_2(_field(obj, "max_score"))
    need = _compaction_count(_field(obj, "bd0"), _field(obj, "bc8"), _field(obj, "b38"))
    if need != 0:
        # C %zu prints the unsigned 64-bit value; Python %d of the
        # already-unsigned value renders the same decimal text.
        out += " (%d files need compaction)" % need
    return _within_buffer(out)
