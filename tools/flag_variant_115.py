"""Python model of node #115's flag-variant index leaf at 0x5f6b740.

RE-001 work item: research/work-items/RE-001-flag-variant-115/.
The leaf takes an object pointer in rdi and a flag in rsi, of which
only the low byte participates. It reads the dword at obj+0x10 and
returns, modulo 2**32, that dword minus 2 plus 1 when the flag low
byte is zero, plus 0 when it is nonzero. It makes no call and
writes nothing. No meaning for the field or the flag beyond that
rule is claimed.

The site disposition helper models the sole call site at 0x5df5bff
only: the caller compares the leaf's return against ebx, jumps to
0x5df4ad0 on mismatch, otherwise runs the virtual call (slot
+0x200) and rejoins 0x5df4ad0 when that call's signed 32-bit
result is less than or equal to zero. Only a leaf match plus a
positive virtual result continues past the site.
"""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _require_int(name, value, mask):
    # Exact native word: an int subclass is not a dword/qword
    # spelling -- its __and__ could flip the flag low byte or the
    # leaf/ebx comparison -- so refuse it like bool/non-int.
    if type(value) is not int:
        raise ValueError("%s must be an integer" % name)
    # Native-width read: the field/leaf/ebx/virtual values are
    # dwords and the flag arrives in rsi (only its low byte is
    # tested), so bits above the native width never participate.
    return value & mask


def _pinned(name, expected):
    # MASK32 is the dword width of the obj+0x10 field, the leaf result
    # and the site ebx/virtual compare, and MASK64 the qword width the
    # flag arrives in before its low byte is tested: rebound or deleted,
    # another field or flag width passed as the recorded 0x5f6b740 leaf.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK32', 0xffffffff)
    _pinned('MASK64', 0xffffffffffffffff)

def flag_variant(obj, flag):
    """Apply the 0x5f6b740 rule.

    ``obj`` maps field offsets to values; only 0x10 is read.
    ``flag`` is the caller's flag value; only its low byte is
    used. Raises ValueError when the field the leaf reads is
    absent, so a caller cannot silently model a partially known
    record. Returns the 32-bit result.
    """
    # The object is the documented plain dict keyed by field
    # offset: a dict subclass spells the field through
    # __contains__/__getitem__, a list/string crashes raw on the
    # membership read, and a float key (16.0) hash-equals offset
    # 0x10 without being it.
    _pinned_constants()
    if type(obj) is not dict or not any(
            type(key) is int and key == 0x10 for key in obj):
        raise ValueError("obj is missing field 0x10")
    field = _require_int("field 0x10", obj[0x10], MASK32)
    flag = _require_int("flag", flag, MASK64)
    bonus = 1 if (flag & 0xFF) == 0 else 0
    return (field - 2 + bonus) & MASK32


def site_disposition(leaf_result, ebx, virtual_result):
    """Model the 0x5df5bff site's result disposition.

    Returns "away" when the caller reaches 0x5df4ad0 (leaf
    mismatch, or a virtual result less than or equal to zero
    signed) and "continue" only when the leaf matches ebx and
    the virtual result is positive. ``virtual_result`` is the
    signed 32-bit value the virtual call returned.
    """
    _pinned_constants()
    leaf_result = _require_int("leaf_result", leaf_result, MASK32)
    ebx = _require_int("ebx", ebx, MASK32)
    if leaf_result != ebx:
        return "away"
    virtual_result = _require_int(
        "virtual_result", virtual_result, MASK32)
    virtual = virtual_result & MASK32
    if virtual >= 0x80000000:
        virtual -= 1 << 32
    if virtual <= 0:
        return "away"
    return "continue"
