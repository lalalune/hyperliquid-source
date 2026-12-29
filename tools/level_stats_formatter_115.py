"""Node #115 level-stats formatter 0x5eecbb0 with its group sum 0x5f6c300
and leaf 0x5da4de0.

RE-001 work item. The getter at 0x5eecbb0 takes an outer object in rdi
and an output string in rsi, and returns 1 unconditionally. It reads
the member object at [outer + 0x788] and its sub-object at
[member + 0x30], then formats that sub-object's level groups into the
output string:

    output += "Level Files Size(MB)\\n--------------------\\n"
    count = signed32([outer + 0x778])
    for i in range(count):
        output += "%3d %8d %8.0f\\n" % (i, element_count(i), size_mb(i))

where, for level i, the group entry is the 24-byte record at
[sub + 0xad8] + i * 24 (its third qword is never read):

    element_count(i) = (entry.end - entry.begin) >> 3   (arithmetic shift
        on the wrapped 64-bit difference; for a well-formed range this is
        the number of 8-byte element pointers in the range)
    group_sum(i) = sum of [element + 0x10] over the leading run of
        non-null element pointers in that range, wrapping at 64 bits
        (0x5f6c300 selects the entry and tail-jumps to the leaf
        0x5da4de0, which does the walk; the walk stops at the first
        null pointer, which ends the sum rather than being skipped)
    size_mb(i) = (double)(unsigned group_sum(i)) * 2**-20

The double constant at rodata 0x459638 is exactly 2**-20 (1 MiB), and
the format string at rodata 0x436160 is "%3d %8d %8.0f\\n". The header
is built on the stack from three rodata chunks (0x456960, 0x4555c0,
0x456c70, the third overwriting at offset 27) and is exactly
"Level Files Size(MB)\\n--------------------\\n" (20 dashes). Appending
past the output string's maximum length throws a length error in the
native code; the model raises OverflowError there instead of
inventing a truncated result. A group range whose end precedes its
begin is refused with ValueError: the native leaf loop would run
unbounded there, so no result is claimed for it.

The model takes plain data: a group is {"elements": [element | None,
...]} where an element is {"size_field": int} for its +0x10 field.
The domain meaning of the levels is not claimed; only the formatting
rule and the group-sum walk are.
"""

HEADER = "Level Files Size(MB)\n--------------------\n"

FORMAT = "%3d %8d %8.0f\n"

GETTER = 0x5EECBB0
GROUP_SUM = 0x5F6C300
LEAF = 0x5DA4DE0

_MASK64 = (1 << 64) - 1
MAX_STRING_SIZE = 0x3FFFFFFFFFFFFFFF


def _exact(value, bits, name):
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


def _signed32(value):
    value = _exact(value, 32, "value")
    return value - (1 << 32) if value >= (1 << 31) else value


def _exact_field(mapping, name):
    # A str-subclass key hash-equals the field name without being
    # it, so a plain lookup spells the documented record through
    # a key nobody modelled. Only an exact str key is the field;
    # anything else is the missing field the plain lookup already
    # refused with KeyError.
    if not any(type(key) is str and key == name for key in mapping):
        raise KeyError(name)
    return mapping[name]


def _elements(group):
    # A group is the documented {"elements": [...]} record: a
    # dict `elements` would be walked by its keys and a dict
    # `groups` read by integer key, neither of which is the
    # level array / element range the binary walks.
    if type(group) is not dict:
        raise ValueError("group must be an exact dict")
    elements = _exact_field(group, "elements")
    if type(elements) not in (list, tuple):
        raise ValueError("elements must be an exact list/tuple")
    return elements


def leaf_sum(group):
    """The leaf 0x5da4de0: sum [element + 0x10] over the leading run.

    `group` is {"elements": [...]}. The native loop loads each pointer
    in turn and jumps back to add only when it is non-null; a null
    pointer falls through to the return, so the sum covers the leading
    non-null run and stops at the first null. The result wraps at 64
    bits, exactly like the native add loop, and is unsigned: the getter
    sends a sum with bit 63 set through the unsigned conversion
    (0x5eecd09..0x5eecd27).
    """
    total = 0
    for element in _elements(group):
        if element is None:
            break
        if type(element) is not dict:
            raise ValueError("element must be an exact dict")
        total = (total + _exact(
            _exact_field(element, "size_field"), 64, "size_field")) & _MASK64
    return total


def group_sum(group):
    """The wrapper 0x5f6c300: select a level's entry, then the leaf."""
    return leaf_sum(group)


def level_line(index, group):
    """One "%3d %8d %8.0f\\n" line for level `index`."""
    count = len(_elements(group))
    total = group_sum(group)
    size_mb = float(total & _MASK64) * (2.0 ** -20)
    # %3d prints the %ebx loop index and %8d the low 32 bits of the
    # sar result: both are signed 32-bit reads.
    return "%3d %8d %8.0f\n" % (_signed32(index), _signed32(count),
                                 size_mb)


def _append_checked(out, cur_len, chunk):
    """Model basic_string::_M_append with the 0x3fffffffffffffff guard
    at 0x5eecc35..0x5eecc4b and 0x5eeccc4..0x5eecce1."""
    chunk_len = len(chunk.encode("utf-8"))
    if MAX_STRING_SIZE - cur_len < chunk_len:
        raise OverflowError("basic_string::append")
    return out + chunk, cur_len + chunk_len


def format_levels(count, groups, out="", out_len=None):
    """The getter 0x5eecbb0: append header plus one line per level to `*out`.

    `count` is the signed 32-bit bound at [outer + 0x778]; `groups`
    is the level array at [sub + 0xad8]. `out` is the caller's initial
    output string (default `""`) and `out_len` overrides its starting
    byte length for testing the `0x3fffffffffffffff` `_M_append` guard
    (`0x5eecbb6`, `0x5eecc35..0x5eecc3f`, `0x5eeccc4..0x5eeccce`,
    `0x5eecd5a..0x5eecd74`). A non-positive count appends the header
    alone. A missing group raises IndexError, mirroring the native
    code's unchecked array access without inventing data.
    """
    # HEADER and MAX_STRING_SIZE are the formatter's pinned
    # rodata/guard constants: a rebound HEADER printed a title
    # the binary never writes, and a rebound guard let appends
    # past the native maximum (or refused valid ones).
    if globals().get("HEADER") != \
            "Level Files Size(MB)\n--------------------\n" or \
            type(globals().get("MAX_STRING_SIZE")) is not int or \
            globals().get("MAX_STRING_SIZE") != 0x3FFFFFFFFFFFFFFF:
        raise ValueError("formatter constants are not the pinned values")
    if type(out) is not str:
        raise ValueError("out must be an exact str")
    if out_len is None:
        cur_len = len(out.encode("utf-8"))
    else:
        if type(out_len) is not int or not (0 <= out_len <= MAX_STRING_SIZE):
            raise ValueError("out_len must be an exact int in 0..MAX_STRING_SIZE")
        cur_len = out_len
    out, cur_len = _append_checked(out, cur_len, HEADER)
    # mov 0x778(%r14),%edi; test %edi,%edi; jle -- the bound is a
    # signed 32-bit read, and the loop compares %ebx against it.
    count = _signed32(count)
    if count <= 0:
        return out
    if type(groups) not in (list, tuple):
        # Checked after the non-positive arm, which reads no
        # group: a dict `groups` would be read by integer key
        # instead of as the level array at [sub + 0xad8].
        raise ValueError("groups must be an exact list/tuple")
    for i in range(count):
        line = level_line(i, groups[i])
        out, cur_len = _append_checked(out, cur_len, line)
    return out
