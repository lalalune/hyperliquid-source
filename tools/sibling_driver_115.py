"""Python model of node #115's sibling drain driver 0x5f140c0, its
wrapper 0x5f14090, its pre-call 0x5f127b0 and its lazy-init callee
0x605e860.

Implements the semantics pinned by
research/work-items/RE-001-sibling-driver-115. The prepare (0x5f13f90,
mapped by #2242), the drain (0x5f14000, mapped by #2236), the refresh
(0x5f13450, mapped by #2242) and the aggregate (0x5f0e2d0, mapped by
#2046) are taken as injected callables rather than re-implemented,
because they are mapped elsewhere; the dispatch slot callee, the
lazy-init callback (0x606a110) and the list hook are likewise
injected, because they are by contract only in this packet.

State shapes (all plain dicts, no binary layout):

- An outer object is ``{"inner": inner, "counter": int,
  "first_flag": int, "flag": int}``: ``inner`` mirrors [outer + 0x08],
  ``counter`` the signed 32-bit counter at outer + 0x10, ``first_flag``
  the byte at outer + 0x00, ``flag`` the byte at outer + 0x01.
- An inner object for the pre-call is ``{"position": object,
  "counter": int, "sum": int}``: ``position`` mirrors [inner],
  ``counter`` the qword at inner + 0x10, ``sum`` the qword pointed to
  by [inner + 0x48].
- A collection object is ``{"dispatch_object": obj,
  "lazy": lazy_arg}``: ``dispatch_object`` mirrors [collection +
  0xa50], ``lazy`` the lazy-init argument at collection + 0x80.
- A dispatch object is ``{"slot": slot}``: ``slot`` mirrors the qword
  at [dispatch_object + 0x50]; ``DEFAULT_SLOT`` stands for the
  function at 0x5f04d50, the runtime value of the .got sentinel.
- A lazy-init argument is ``{"inner": inner_or_None, "cb_arg": value,
  "flag": int}``: ``inner`` mirrors [arg], ``cb_arg`` the qword at
  arg + 0x08, ``flag`` the byte at arg + 0x10. Its inner object is
  ``{"first": value_or_None, "field20": int}`` mirroring [inner] and
  [inner + 0x20].

The flag fields are bytes (outer +0x00/+0x01, lazy arg +0x10) and
the lazy inner's field20 is a qword, so they are read at native
width: a raw flag 256 is byte 0 and 257 is byte 1. The binary
would fault on a dangling pointer; a missing field raises
KeyError, mirroring that fault.
"""

from decimal import Decimal
from fractions import Fraction

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
DEFAULT_SLOT = "default-0x5f04d50"
DEFAULT_SLOT_ADDR = 0x5F04D50

def _require_constants():
    # MASK64/MASK32/DEFAULT_SLOT/DEFAULT_SLOT_ADDR are the routine's
    # pinned widths and .got sentinel: rebound, the counter wraps at
    # a foreign width or a foreign slot value reads as the default
    # and dispatch is silently skipped; deleted, they crashed raw.
    pinned = (("MASK64", (1 << 64) - 1), ("MASK32", (1 << 32) - 1),
              ("DEFAULT_SLOT_ADDR", 0x5F04D50))
    for name, expected in pinned:
        if type(globals().get(name)) is not int or \
                globals().get(name) != expected:
            raise ValueError("%s constant is not the pinned value" % name)
    if type(globals().get("DEFAULT_SLOT")) is not str or \
            globals().get("DEFAULT_SLOT") != "default-0x5f04d50":
        raise ValueError("DEFAULT_SLOT constant is not the pinned value")


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value



def _is_null_qword(value):
    """True when a modelled qword pointer reads as null.

    The lazy arg's ``inner`` mirrors [arg] and its ``first``
    mirrors [inner], so a plain integer 0 (or a wide spelling
    wrapping to it) is the same null the binary tests, not only
    ``None``; opaque non-integer tokens stay live.
    """
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque token: False, 0.0 and Decimal(0)
    # hash/compare as the null qword yet read as live, so the
    # lazy-init callback ran on a null [inner] slot. Refuse them
    # like the sibling lazy-init models.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("pointer qword is not an exact integer: %r"
                         % (value,))
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _flag_byte(value, name):
    if type(value) is not int:
        # Static refusal: formatting the rejected value would let
        # an exploding __repr__ replace this ValueError with its
        # own exception.
        raise ValueError("%s is not an integer" % name)
    return value & 0xFF


def _exact_dict(value, name):
    # The state shapes are plain dicts: a dict subclass spells
    # its fields through __getitem__ (answering a different
    # inner/counter/slot on a later read), and a list/string
    # record crashed raw on its first field read.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _callable(value, name):
    # An injected callee that is not callable crashed raw where
    # the model calls it, after earlier callees/stores had run.
    if not callable(value):
        raise ValueError("%s must be callable" % name)
    return value

def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript would read the field from a key that is not the
    # field name. Only an exact str key spells the field; a missing
    # one keeps KeyError, and fields on unread arms stay unread.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def _check_store_key(record, name):
    # A pre-existing respelled key would keep the store under that
    # spelling (the exact-key store lands in the same slot),
    # including when a callback respells it while it runs.
    if any(key == name and type(key) is not str for key in record):
        raise ValueError("%s key is not an exact str" % name)


def pre_call(inner, collection, aggregate, hook):
    """List-append pre-step 0x5f127b0.

    Allocates a fresh node holding ``collection``, hooks it with the
    position [inner] (recorded through ``hook``), increments the
    inner counter at +0x10, and adds the aggregate of the collection
    into the sum pointed to by [inner + 0x48]. Returns the node.
    The exception-path cold block is not modelled.
    """
    _require_constants()
    _exact_dict(inner, "inner")
    _callable(aggregate, "aggregate")
    _callable(hook, "hook")
    counter = _exact(_field(inner, "counter"), "inner counter") & MASK64
    total = _exact(_field(inner, "sum"), "inner sum") & MASK64
    # Validate the aggregate before any hook/store, so a refused
    # result leaves the inner object and hook untouched.
    added = _exact(aggregate(collection), "aggregate result") & MASK64
    node = {"collection": collection}
    hook(node, _field(inner, "position"))
    _check_store_key(inner, "counter")
    _check_store_key(inner, "sum")
    inner["counter"] = (counter + 1) & MASK64
    inner["sum"] = (total + added) & MASK64
    return node


def wrapper(inner, collection, predicate_arg, pre_call_fn, drain):
    """Wrapper 0x5f14090: pre-call, then the drain with arg 0.

    The driver's predicate argument never reaches the drain: the
    wrapper replaces it with 0. Returns the drain's result.
    """
    _callable(pre_call_fn, "pre_call_fn")
    _callable(drain, "drain")
    pre_call_fn(inner, collection)
    return drain(inner, collection, 0)


def lazy_init(arg, callback):
    """Once-flag lazy init 0x605e860.

    Returns without touching the flag when the inner pointer is null
    or the flag is already nonzero. Otherwise calls ``callback`` with
    (inner, cb_arg) exactly when the inner's first qword is non-null
    or its +0x20 qword is nonzero, then sets the flag to 1 whether
    or not the callback ran.
    """
    _require_constants()
    _exact_dict(arg, "lazy arg")
    inner = _field(arg, "inner")
    if _is_null_qword(inner):
        return
    if _flag_byte(_field(arg, "flag"), "lazy flag") != 0:
        return
    _exact_dict(inner, "lazy inner")
    if not _is_null_qword(_field(inner, "first")) or \
            _exact(_field(inner, "field20"), "field20") & MASK64 != 0:
        _callable(callback, "callback")
        callback(inner, _field(arg, "cb_arg"))
    _check_store_key(arg, "flag")
    arg["flag"] = 1


def drive(outer, collection, predicate_arg, prepare, wrapper_fn,
          dispatch, refresh, callback):
    """Sibling drain driver 0x5f140c0. Returns 1 unconditionally.

    Sequence: prepare (args forwarded unchanged); re-read the inner
    pointer (prepare may have replaced it); wrapper on the fresh
    inner; dispatch check on [collection + 0xa50] (call the slot
    unless it is the default, return ignored); lazy-init on
    collection + 0x80; wrapping 32-bit counter increment at
    outer + 0x10, setting the byte at outer + 0x00 exactly when the
    incremented counter equals 1; refresh; conditional clear of the
    byte at outer + 0x01 iff it is exactly 1.
    """
    _require_constants()
    _exact_dict(outer, "outer")
    _exact_dict(collection, "collection")
    _callable(prepare, "prepare")
    _callable(wrapper_fn, "wrapper_fn")
    _callable(refresh, "refresh")
    prepare(outer, collection, predicate_arg)
    inner = _field(outer, "inner")
    wrapper_fn(inner, collection, predicate_arg)
    dispatch_object = _exact_dict(_field(collection, "dispatch_object"),
                                  "dispatch_object")
    slot = _field(dispatch_object, "slot")
    # The slot is the qword at [dispatch_object + 0x50], compared
    # against the .got default 0x5f04d50: an integer spelling of
    # that address (wide bits included) is the default, exactly
    # like the DEFAULT_SLOT token, and skips the indirect call.
    # Only the exact token spells the default: a str subclass
    # or an object with a lying __eq__ must not skip dispatch.
    is_default = (type(slot) is str and slot == DEFAULT_SLOT) or (
        type(slot) is int and slot & MASK64 == DEFAULT_SLOT_ADDR)
    if not is_default:
        _callable(dispatch, "dispatch")
        dispatch(dispatch_object)
    lazy_init(_field(collection, "lazy"), callback)
    outer["counter"] = ((_exact(_field(outer, "counter"), "outer counter")
                         & MASK32) + 1) & MASK32
    # 0x5f14168 only stores +0. The +1 byte is tested after refresh.
    if _field(outer, "counter") == 1:
        _check_store_key(outer, "first_flag")
        outer["first_flag"] = 1
    refresh(outer)
    if _flag_byte(_field(outer, "flag"), "outer flag") == 1:
        outer["flag"] = 0
    return 1
