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


def _exact_dict(value, name):
    # State shapes are plain dicts: a dict subclass can fabricate
    # field reads and discard stores (flag clear, agg/nonempty,
    # inner swap, refcount decrement/release), reporting effects
    # that never landed in the record that was spelled.
    if type(value) is not dict:
        raise ValueError("%s is not a plain dict: %r" % (name, value))
    return value


def _exact_inner(value, name="inner"):
    _exact_dict(value, name)
    # The inner list is a plain list; a subclass can spell nonempty
    # for an empty list through __bool__/__len__. Only checked when
    # the list field is present: prepare/drive arms that never read
    # it keep accepting the partial inners the tests pin.
    if "list" in value and type(value["list"]) is not list:
        raise ValueError("%s list is not a plain list: %r"
                         % (name, value["list"]))
    return value


def _callable(value, name):
    if not callable(value):
        raise ValueError("%s is not callable: %r" % (name, value))
    return value


def _signed_count(value):
    if type(value) is not int:
        raise ValueError("refcount must be an integer")
    bits = value & 0xffffffff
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
    _exact_dict(outer, "outer")
    inner = _exact_inner(outer["inner"])
    if _signed_count(inner["refcount"]) == 1:
        return inner
    # Validate both callees before move runs or anything is
    # published: a non-callable init must not leave the swap (or a
    # move side effect) behind. The fast path above keeps accepting
    # placeholder callees it never calls.
    _callable(move, "move")
    _callable(init, "init")
    new = _exact_inner(move(outer, inner), "new inner")
    outer["inner"] = new  # 0x5f13fcf precedes the init call.
    init(new)
    inner["refcount"] = _signed_count(
        _signed_count(inner["refcount"]) - 1)
    if inner["refcount"] == 0:
        inner["released"] = True
    return new


def refresh(outer, aggregate):
    """Aggregate cache + nonempty byte 0x5f13450."""
    _exact_dict(outer, "outer")
    _callable(aggregate, "aggregate")
    value = aggregate(_exact_inner(outer["inner"]))
    if isinstance(value, int):
        if type(value) is not int:
            raise ValueError("aggregate result must be an exact integer")
        value &= 0xffffffffffffffff
    # 0x5f13465 reloads the pointer after calling aggregate; the
    # reloaded record is checked before either store lands.
    reloaded = _exact_inner(outer["inner"])
    outer["agg"] = value
    outer["nonempty"] = 1 if reloaded["list"] else 0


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
    _exact_dict(outer, "outer")
    _callable(prepare_fn, "prepare_fn")
    _callable(drain_fn, "drain_fn")
    _callable(refresh_fn, "refresh_fn")
    outer["flag"] = _flag_byte(outer["flag"])
    prepare_fn(outer)
    inner = _exact_inner(outer["inner"])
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
