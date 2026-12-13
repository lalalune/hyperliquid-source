"""Python model of node #115's last-index predicate at 0x5f6afa0.

RE-001 work item: research/work-items/RE-001-last-index-predicate-115/.
The predicate takes (obj, index, flag) in (rdi, esi, dl) and returns
0 or 1. All arithmetic below is 32-bit, matching the native code:
the index test is signed, the count-minus-one wraps mod 2**32, and
the final comparison is on 32-bit patterns.
"""


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _s32(value):
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value >= 0x80000000 else value


def _u32(value):
    return value & 0xFFFFFFFF


def last_index_predicate(link_byte, index, flag_byte, count):
    """Return the predicate result for the given inputs.

    link_byte: the byte at [obj+0x10]+0x654 (0..255).
    index: the signed 32-bit index argument.
    flag_byte: the low byte of the rdx argument (upper bits ignored).
    count: the signed 32-bit value at obj+0x54.
    """
    # Fields are read in native order, so a malformed field on an arm
    # that never reads it stays unread: index/flag/count after a zero
    # link byte, flag when the signed index already passes the gate,
    # and count when the gate fails.
    link_byte = _exact_int(link_byte, "link_byte")
    if (link_byte & 0xFF) == 0:
        return 0
    index = _exact_int(index, "index")
    if not (_s32(index) > 0
            or (_exact_int(flag_byte, "flag_byte") & 0xFF) != 0):
        return 0
    count = _exact_int(count, "count")
    if _u32(count - 1) == _u32(index):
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
    if "link_byte" not in obj:
        raise KeyError("obj is missing link_byte")
    link_byte = _exact_int(obj["link_byte"], "link_byte")
    if (link_byte & 0xFF) == 0:
        return 0
    index = _exact_int(index, "index")
    if not (_s32(index) > 0
            or (_exact_int(flag_byte, "flag_byte") & 0xFF) != 0):
        return 0
    if "count" not in obj:
        raise KeyError("obj is missing count")
    return last_index_predicate(link_byte, index, flag_byte,
                                 obj["count"])
