"""Python model of node #115's two-flag lazy-init variant 0x605e8a0,
its wrapper 0x605e8f0 and its callback 0x606a890.

Implements the semantics pinned by
research/work-items/RE-001-two-flag-lazy-init-115. The first-flag
lazy-init (0x605e860, mapped by #2244) is taken as an injected
callable rather than re-implemented, because it is mapped elsewhere;
the callback's call target 0x606a170 and tail-jump target 0x606a650
are likewise injected, because they are by contract only in this
packet.

State shapes (all plain dicts, no binary layout):

- A holder is ``{"inner": inner_or_None, "cb_arg": value,
  "flag10": int, "flag11": int}``: ``inner`` mirrors [holder],
  ``cb_arg`` the qword at holder + 0x08, ``flag10`` the byte at
  holder + 0x10, ``flag11`` the byte at holder + 0x11.
- An inner object is ``{"first": value_or_None, "field20": int,
  "field10": int}``: ``first`` mirrors [inner] (None stands for the
  qword 0), ``field20`` the qword at inner + 0x20, ``field10`` the
  qword at inner + 0x10 that the callback subtracts from.

The flag fields are bytes at holder +0x10/+0x11, so they are read
at native byte width: a raw 256 is byte 0 and a raw -1 is byte
0xff. The binary would fault on a dangling pointer; a missing
field raises KeyError, mirroring that fault.
"""

from decimal import Decimal
from fractions import Fraction

MASK64 = (1 << 64) - 1


def _is_null_ptr(value, name):
    # Pointer slots are qwords: a wide-zero integer spelling is
    # the null arm; dict/object tokens are non-null. A bool, an
    # int subclass, or a float/complex/Decimal/Fraction spelling
    # is not a pointer token: 0.0, Decimal(0) and an int-subclass
    # 0 hash/compare as the null qword yet were read as a live
    # pointer, so the callback subtracted and the variant called
    # back on a null slot.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("%s is not a pointer value" % name)
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _flag_byte(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an integer" % name)
    return value & 0xFF


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an integer" % name)
    return value & MASK64


def _exact_dict(value, name):
    # State shapes are documented plain dicts: a dict subclass can
    # answer a field differently from what it holds, or drop the
    # flag11/field10 store the routine makes.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _field(record, name):
    # Only an exact dict is the documented record: a dict
    # subclass can lie through __getitem__/__iter__ about the
    # fields it spells (cf. hourly_line_framing_115 and
    # slow_abci_block_sender_115 _exact_field, and the
    # _exact_dict helpers in sibling models).
    if type(record) is not dict:
        raise ValueError('record must be an exact dict')
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript would read flag/inner/callback fields from a
    # field stored under a key that is not the field name. Only an
    # exact str key spells the field; a missing one keeps KeyError,
    # and fields on unread arms stay unread.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def _check_store_key(record, name):
    # A pre-existing respelled key would keep the flag/field store
    # under that spelling (the exact-key store lands in the same
    # slot), including when a callee respells it while it runs.
    if any(key == name and type(key) is not str for key in record):
        raise ValueError("%s key is not an exact str" % name)


def _callee(fn, name):
    if not callable(fn):
        raise ValueError("%s must be callable" % name)
    return fn


def callback(obj, amount, on_170, delegate):
    """Refcount-style callback 0x606a890.

    If [object + 0x20] != 0, calls ``on_170`` and skips the subtract;
    else if [object] == 0, skips the subtract; else atomically
    subtracts ``amount`` from [object + 0x10] (64-bit wrapping).
    Every path ends by calling ``delegate`` with the object, mirroring
    the tail jump to 0x606a650.
    """
    _exact_dict(obj, "obj")
    if _qword(_field(obj, "field20"), "field20") != 0:  # cmpq $0,0x20(%rdi) @0x606a895
        # Both callees are checked before either runs, so a refused
        # delegate cannot leave on_170 already called.
        _callee(on_170, "on_170")
        _callee(delegate, "delegate")
        on_170(obj)
    elif not _is_null_ptr(_field(obj, "first"), "first"):
        # Delegate is checked before the subtract, so a refused
        # delegate cannot leave field10 already decremented.
        _callee(delegate, "delegate")
        # field10/amount are read only on the subtract arm.
        field10 = _qword(_field(obj, "field10"), "field10")
        _check_store_key(obj, "field10")
        obj["field10"] = (field10 - _qword(amount, "amount")) & MASK64
    else:
        _callee(delegate, "delegate")
    delegate(obj)


def variant_init(holder, lazy_init, callback_fn):
    """Two-flag lazy-init variant 0x605e8a0.

    ``lazy_init`` is the first-flag function 0x605e860 (mapped by
    #2244); ``callback_fn`` is ``callback`` above (or a recording
    stand-in with the same signature in tests). The inner pointer is
    re-read after the lazy-init call, exactly as in the binary.
    """
    _exact_dict(holder, "holder")
    flag10 = _flag_byte(_field(holder, "flag10"), "flag10")
    if flag10 == 0:
        _callee(lazy_init, "lazy_init")
        lazy_init(holder)
    # Both loads follow the first initializer (0x605e8e5 -> 0x605e8ae).
    inner = _field(holder, "inner")
    if _is_null_ptr(inner, "inner"):
        return
    if _flag_byte(_field(holder, "flag11"), "flag11") != 0:
        return
    # field20 is read only when [inner] is null (short-circuit), and
    # cb_arg only on the arm that actually calls the callback.
    _exact_dict(inner, "inner")
    if not _is_null_ptr(_field(inner, "first"), "first") or _qword(_field(inner, "field20"), "field20") != 0:  # cmpq @0x605e8c8
        _callee(callback_fn, "callback_fn")
        callback_fn(inner, _qword(_field(holder, "cb_arg"), "cb_arg"))
    _check_store_key(holder, "flag11")
    holder["flag11"] = 1


def wrapper(holder, lazy_init, callback_fn):
    """Forwarding wrapper 0x605e8f0: forwards the holder unchanged."""
    variant_init(holder, lazy_init, callback_fn)
