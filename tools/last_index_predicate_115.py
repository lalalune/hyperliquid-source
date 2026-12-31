"""Python model of node #115's last-index predicate at 0x5f6afa0.

RE-001 work item: research/work-items/RE-001-last-index-predicate-115/.
The predicate takes (obj, index, flag) in (rdi, esi, dl) and returns
0 or 1. All arithmetic below is 32-bit, matching the native code:
the index test is signed, the count-minus-one wraps mod 2**32, and
the final comparison is on 32-bit patterns.
"""


def _exact_int(value, label):
    # Link/flag bytes and the index/count dwords are native-width
    # integers: mask genuine ints at the read site, but refuse
    # bool/non-integer inputs instead of letting True alias 1 or
    # crashing with TypeError on float/str/None.
    if type(value) is not int:
        raise ValueError("%s is not an integer value: %r" % (label, value))
    return value


def _s32(value):
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value >= 0x80000000 else value


def _u32(value):
    # Only an exact int spells a dword: True masked to 1, so a
    # bool index compared equal to the last index, and an int
    # subclass could lie through __and__ (cf. the sibling
    # _dword/_u32 helpers, e.g. slot_lookup_append_115._u32).
    if type(value) is not int:
        raise ValueError("dword field must be an exact integer")
    return value & 0xFFFFFFFF


def last_index_predicate(link_byte, index, flag_byte, count):
    """Return the predicate result for the given inputs.

    link_byte: the byte at [obj+0x10]+0x654 (0..255).
    index: the signed 32-bit index argument.
    flag_byte: the low byte of the rdx argument (upper bits ignored).
    count: the signed 32-bit value at obj+0x54.
    """
    if (_exact_int(link_byte, "link_byte") & 0xFF) == 0:
        return 0
    index = _exact_int(index, "index")
    if not (_s32(index) > 0
            or (_exact_int(flag_byte, "flag_byte") & 0xFF) != 0):
        return 0
    if _u32(_exact_int(count, "count") - 1) == _u32(index):
        return 1
    return 0


def predicate_from_obj(obj, index, flag_byte):
    """Read the predicate inputs from an obj mapping.

    obj must carry "link_byte" (the byte at [obj+0x10]+0x654),
    which the routine reads first, and "count" (the signed 32-bit
    value at obj+0x54), which it reads only for the final
    last-index comparison. A missing link byte raises KeyError at
    once; a missing count raises KeyError only when the link byte
    is nonzero and the index/flag gate passes, because the early
    returns never read the count.
    """
    # Exact dict only: a dict subclass can spell the link byte
    # and count through __contains__/__getitem__, and a
    # non-mapping faults raw on the membership test. Field keys
    # must likewise be exact str: a str-subclass key hashes and
    # compares equal to the field name, so plain membership would
    # read a field stored under a key that is not the field name.
    if type(obj) is not dict:
        raise ValueError("obj must be a dict")
    if not any(type(key) is str and key == "link_byte" for key in obj):
        raise KeyError("obj is missing link_byte")
    link_byte = obj["link_byte"]
    if (_exact_int(link_byte, "link_byte") & 0xFF) == 0:
        return 0
    index = _exact_int(index, "index")
    if not (_s32(index) > 0
            or (_exact_int(flag_byte, "flag_byte") & 0xFF) != 0):
        return 0
    if not any(type(key) is str and key == "count" for key in obj):
        raise KeyError("obj is missing count")
    return last_index_predicate(link_byte, index, flag_byte,
                                 obj["count"])
