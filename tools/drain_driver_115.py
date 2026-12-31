

def _exact_mask(value, mask):
    # -1 & 0xff is 255 and True & 0xff is 1, so a negative
    # or bool field wraps through the mask into the unsigned
    # range instead of refusing like any other out-of-range
    # field. Evidence values are exact non-negative integers.
    if type(value) is not int or value < 0 or type(mask) is not int or mask < 0:
        raise ValueError('value is not an exact non-negative integer')
    return value & mask

"""Python model of node #115's drain driver 0x5f14180, its prepare
callee 0x5f13f90 and its refresh callee 0x5f13450.

Implements the semantics pinned by
research/work-items/RE-001-drain-driver-115. The drain (0x5f14000,
mapped by #2236) and the aggregate (0x5f13130, mapped by #2182) are
taken as injected callables rather than re-implemented, because they
are mapped elsewhere; the move helper (0x5f12840) and the init helper
(0x5f12a00) are likewise injected, because they are by contract only
in this packet.

State shapes (all plain dicts, no binary layout):

- An outer object is ``{"inner": inner, "flag": int, "agg": int,
  "nonempty": int}``: ``inner`` mirrors [outer + 0x08], ``flag`` the
  byte at outer + 0x01, ``agg`` [outer + 0x20], ``nonempty`` the byte
  at outer + 0x28.
- An inner object is ``{"refcount": int, "list": [...]}``: ``refcount``
  mirrors [inner + 0x40], ``list`` the list headed at inner + 0x18
  (first-to-last order; empty means the header points at itself).

Model-side guards (not binary behavior, stated explicitly): the
binary would fault on a dangling pointer. The flag is the byte at
outer + 0x01, so ``drive`` reads it at byte width: bits above bit 7
are not in the object, a flag of 0x101 is the byte 1 (cleared after
refresh) and a flag of 0x100 is the byte 0 (left as 0). A
non-integer flag raises ValueError. Bool is rejected for both the
flag byte and the refcount: it is not a modelled byte/count, and
reading ``True`` as 1 would take the flag-clear / refcount fast
path on a value the object never held. Int subclasses are rejected
for the same reason: a subclass ``__and__`` could spell one
byte/count and report another at the masking read. The injected
aggregate/drain results are read the same way: the aggregate value
stored at outer + 0x20 and the drain result in EAX are exact
integers at native width, so a bool/subclass spelling is refused
instead of aliasing 1 or corrupting the mask; non-integer results
still pass through unchanged.
"""


def _exact_dict(value, name, keys=()):
    # State shapes are documented plain dicts: a dict subclass
    # spells the inner/refcount/list it yields (and can drop the
    # outer["inner"]/agg/nonempty stores through __setitem__), a
    # list/string crashes raw on the field read, and a missing
    # field crashed with KeyError instead of refusing. Only the
    # fields the caller actually reads are required.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    for key in keys:
        if not any(type(k) is str and k == key for k in value):
            raise ValueError("%s is missing field %s" % (name, key))
    return value


def _signed_count(value):
    if type(value) is not int:
        raise ValueError("refcount must be an integer")
    bits = _exact_mask(value, 0xffffffff)
    return bits - (1 << 32) if bits >= (1 << 31) else bits


def prepare(outer, move, init):
    """Copy-on-write prepare 0x5f13f90.

    Returns the inner object the driver must drain: the original one
    when its refcount is exactly 1, otherwise a fresh inner produced
    by the injected ``move``/``init`` pair, with the old inner
    released (its refcount decremented; the destroy-on-zero path is
    the caller's ``release`` bookkeeping, recorded on the old inner
    as ``released`` when it reaches zero).
    """
    _exact_dict(outer, "outer", ("inner",))
    inner = _exact_dict(outer["inner"], "inner", ("refcount",))
    if _signed_count(inner["refcount"]) == 1:
        return inner
    # Refuse a non-callable move/init before either runs: init is
    # called only after move and the outer["inner"] swap, so a bad
    # init otherwise lands the swap and strands the old refcount.
    if not callable(move) or not callable(init):
        raise ValueError("move and init must be callable")
    new = move(outer, inner)
    # The fresh inner takes the same exact-dict shape as every
    # other state record: a list/string move result was swapped
    # into outer["inner"] unchecked (and the old refcount still
    # decremented), and a dict subclass could spell the fields
    # later reads see. Refuse before the swap, init, or release
    # bookkeeping lands; init may still fill the fields in.
    _exact_dict(new, "new inner")
    outer["inner"] = new  # 0x5f13fcf precedes the init call.
    init(new)
    inner["refcount"] = _signed_count(
        _signed_count(inner["refcount"]) - 1)
    if inner["refcount"] == 0:
        inner["released"] = True
    return new


def refresh(outer, aggregate):
    """Aggregate cache + nonempty byte 0x5f13450."""
    _exact_dict(outer, "outer", ("inner",))
    _exact_dict(outer["inner"], "inner", ("list",))
    if not callable(aggregate):
        raise ValueError("aggregate must be callable")
    value = aggregate(outer["inner"])
    if isinstance(value, int):
        if type(value) is not int:
            raise ValueError("aggregate result must be an exact integer")
        value &= 0xffffffffffffffff
    # 0x5f13465 reloads the pointer after calling aggregate. The
    # reloaded inner/list are read here, so they take the same
    # exact shapes: a string/dict list spelled nonempty through
    # truthiness, and a list subclass through __bool__/__len__.
    # Validate the reload before either store lands: storing
    # agg first left a half-refreshed outer (new agg, stale
    # nonempty) behind the refusal.
    inner = _exact_dict(outer["inner"], "inner", ("list",))
    if type(inner["list"]) is not list:
        raise ValueError("inner list must be an exact list")
    nonempty = 1 if inner["list"] else 0
    outer["agg"] = value
    outer["nonempty"] = nonempty


def _flag_byte(value):
    if type(value) is not int:
        raise ValueError("flag byte must be an integer")
    return value & 0xFF


def drive(outer, collection, pred_arg, prepare_fn, drain_fn, refresh_fn):
    """Driver 0x5f14180 end to end.

    Sequence, exactly as in the binary: prepare, reload the (possibly
    swapped) inner, drain, refresh, conditional flag clear, return
    the drain's result. The flag byte is cleared iff it is exactly 1;
    any other value is left unchanged (the binary's cmpxchg stack
    byte is dead and is not modelled).
    """
    # Refuse non-callable callbacks before the flag store: a bad
    # drain/refresh is otherwise discovered only after prepare
    # (and drain) mutations have already landed.
    if not (callable(prepare_fn) and callable(drain_fn)
            and callable(refresh_fn)):
        raise ValueError("driver callbacks must be callable")
    _exact_dict(outer, "outer", ("flag", "inner"))
    outer["flag"] = _flag_byte(outer["flag"])
    prepare_fn(outer)
    inner = _exact_dict(outer["inner"], "inner")
    popped = drain_fn(inner, collection, pred_arg)
    # EBP saves the dword from EAX across the refresh call.
    if isinstance(popped, int):
        if type(popped) is not int:
            raise ValueError("drain result must be an exact integer")
        popped &= 0xffffffff
    refresh_fn(outer)
    # 0x5f141cf compares the current byte after refresh (0x5f141be).
    flag = _flag_byte(outer["flag"])
    outer["flag"] = 0 if flag == 1 else flag
    return popped
