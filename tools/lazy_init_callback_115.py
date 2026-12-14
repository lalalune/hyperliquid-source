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


def _exact_record(value, name):
    """Reject containers aliasing a documented plain-dict record.

    The holder/inner shapes above are plain dicts.  Without this
    gate a dict subclass whose __getitem__ answers the fields and
    whose __setitem__ swallows stores is read as the record: the
    callback subtracts, the flag store at holder + 0x10 vanishes,
    and a second lazy-init subtracts again instead of taking the
    flag-set return.  A list/str/None record crashed with a bare
    TypeError instead of refusing cleanly.
    """
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _flag_byte(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an integer: %r" % (name, value))
    return value & 0xFF


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an integer: %r" % (name, value))
    return value & MASK64


def callback(inner, amount):
    """Callback 0x606a110.

    If [inner] == 0, returns at once with no store; otherwise
    atomically subtracts ``amount`` from [inner + 0x18] (64-bit
    wrapping, the ``lock sub``). Returns void either way.
    """
    _exact_record(inner, "inner object")
    if inner["first"] is None:
        return
    # field18/amount are read only on the subtract arm.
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
    _exact_record(holder, "holder object")
    inner = holder["inner"]
    if inner is None:
        return
    if _flag_byte(holder["flag10"], "flag10") != 0:
        return
    # The inner record is dereferenced only past the flag gate, so
    # its shape is read exactly here and stays unread on the
    # null-inner and flag-set returns above.
    _exact_record(inner, "inner object")
    # field20 is read only when [inner] is null (short-circuit), and
    # cb_arg only on the arm that actually calls the callback.
    if inner["first"] is not None or _qword(inner["field20"], "field20") != 0:
        callback(inner, _qword(holder["cb_arg"], "cb_arg"))
    holder["flag10"] = 1
