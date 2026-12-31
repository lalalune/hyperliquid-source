

def _exact_mask(value, mask):
    # -1 & 0xff is 255 and True & 0xff is 1, so a negative
    # or bool field wraps through the mask into the unsigned
    # range instead of refusing like any other out-of-range
    # field. Evidence values are exact non-negative integers.
    if type(value) is not int or value < 0 or type(mask) is not int or mask < 0:
        raise ValueError('value is not an exact non-negative integer')
    return value & mask

"""Python model of node #115's lazy-init 0x605e860 and its callback
0x606a110.

Implements the semantics pinned by
research/work-items/RE-001-lazy-init-callback-115. The lazy-init was
mapped by #2244 only as far as its call site to this callback; this
packet closes that callee and models the two functions end to end,
from the holder through the flag gate to the callback's store.

State shapes (all plain dicts, no binary layout):

- A holder is ``{"inner": inner_or_None, "cb_arg": value,
  "flag10": int}``: ``inner`` mirrors [holder], ``cb_arg`` the qword
  at holder + 0x08, ``flag10`` the byte at holder + 0x10.
- An inner object is ``{"first": value_or_None, "field20": int,
  "field18": int}``: ``first`` mirrors [inner] (None stands for the
  qword 0), ``field20`` the qword at inner + 0x20, ``field18`` the
  qword at inner + 0x18 that the callback subtracts from.

The flag is the byte at holder +0x10 and field20 the qword at
inner +0x20, so both are read at native width: a raw flag 256 is
byte 0 and a raw field20 of 2**64 is qword 0. The binary would
fault on a dangling pointer; a missing field raises KeyError,
mirroring that fault.
"""

MASK64 = (1 << 64) - 1


def _flag_byte(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an integer: %r" % (name, value))
    return _exact_mask(value, 0xFF)


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an integer: %r" % (name, value))
    return value & MASK64


def _exact_dict(value, name, keys=()):
    # Holder/inner are the documented plain dicts: a dict subclass
    # spells the fields through __getitem__ and can swallow the
    # flag10/field18 stores through __setitem__, a non-mapping
    # crashes raw on the field loads, and a missing field crashed
    # with KeyError instead of refusing. Only the fields the
    # caller actually reads are required, so unread arms (null
    # inner, set flag, both-zero skip) stay unread.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    for key in keys:
        if not any(type(k) is str and k == key for k in value):
            raise ValueError("%s is missing field %s" % (name, key))
    return value


def _is_null_qword(value):
    """[holder] and [inner] both test the low 64 bits for zero.

    None also represents a null pointer. Opaque object tokens stay live.
    """
    # A bool/int-subclass spelling of the qword is not an opaque
    # token: False/P(0) hash-equal the null qword yet read as live
    # (the exact-int test misses them), so the callback subtracted
    # on a null [inner]. Refuse them like the other qword fields.
    if isinstance(value, int) and type(value) is not int:
        raise ValueError("pointer qword is not an exact integer: %r"
                         % (value,))
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def callback(inner, amount):
    """Callback 0x606a110.

    If [inner] == 0, returns at once with no store; otherwise
    atomically subtracts ``amount`` from [inner + 0x18] (64-bit
    wrapping, the ``lock sub``). Returns void either way.
    """
    _exact_dict(inner, "inner", ("first",))
    if _is_null_qword(inner["first"]):
        return
    # field18/amount are read only on the subtract arm.
    _exact_dict(inner, "inner", ("field18",))
    field18 = _qword(inner["field18"], "field18")
    inner["field18"] = (field18 - _qword(amount, "amount")) & MASK64


def lazy_init(holder):
    """Lazy-init 0x605e860, end to end including its callback.

    Inner null returns at once, flag untouched; flag [holder + 0x10]
    != 0 returns at once, flag untouched; otherwise the callback
    runs exactly when [inner] != 0 or [inner + 0x20] != 0, then the
    flag is set to 1 whether or not the callback ran. Note the
    callback's own null arm is reachable exactly through the
    [inner] == 0 and [inner + 0x20] != 0 arm: the callback re-reads
    [inner] and returns without storing.
    """
    _exact_dict(holder, "holder", ("inner",))
    inner = holder["inner"]
    if _is_null_qword(inner):
        return
    _exact_dict(holder, "holder", ("flag10",))
    if _flag_byte(holder["flag10"], "flag10") != 0:
        return
    _exact_dict(inner, "inner", ("first",))
    # field20 is read only when [inner] is null (short-circuit).
    # cb_arg is passed through unvalidated: on the [inner] == 0 arm
    # the callback returns without reading its amount, so a
    # malformed cb_arg there must stay unread (and the flag still
    # set); the callback validates it on the subtract arm.
    if not _is_null_qword(inner["first"]):
        _exact_dict(holder, "holder", ("cb_arg",))
        callback(inner, holder["cb_arg"])
    elif _qword(_exact_dict(inner, "inner", ("field20",))["field20"],
                "field20") != 0:
        # [inner] == 0 on this arm, so the callback returns
        # without reading its amount: cb_arg stays unread.
        callback(inner, 0)
    holder["flag10"] = 1
