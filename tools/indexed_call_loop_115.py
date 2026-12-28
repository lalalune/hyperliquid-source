"""Node #115 indexed call loop (0x5f6b520), the driver that calls its
callee once per index.

RE-001 work item. This is a complete behavior, not a lone-window
fragment: the whole 97-byte driver is modelled end to end, with its
sole caller site (0x5d607a9) recorded in the packet and its callee
0x5f6b000 taken as an oracle. The driver is the loop's only
observable effect: the sequence of callee calls it makes.

Native layout (all offsets from the disassembly of
work/hl-node-115.bin, bound to provenance/artifacts.json digest
a6e2897c...5301):

  indexed_call_loop(obj, a, b, c, flag, callee):
    count = signed32(obj + 0x54), read at entry.
    If count <= 0: return at once. No callee call, no other field
    read.
    Otherwise loop with index starting at 0:
      call callee(obj, a, b, c, flag, index) at site 0x5f6b565.
      The same obj, a, b, c and flag go to every call; only the
      index changes, in order 0, 1, 2, .... The flag passed is the
      low byte of the incoming flag only (movzbl %r8b at entry),
      so upper bits are ignored.
      Increment the index, re-read count from obj + 0x54, and
      continue exactly while the re-read count is strictly
      greater than the incremented index (signed comparison).
    With a stable count N > 0 this makes exactly N calls, indices
    0..N-1. Because the count is re-read after every call, a
    callee that raises the count extends the run and a callee
    that lowers it to at most the next index ends the run early;
    the model reproduces this because the callee receives the
    mutable object.

Assumptions recorded explicitly:
  * The object is a dict carrying "count" (the signed 32-bit field
    at +0x54); a missing field raises ValueError instead of
    faulting, which is model-only.
  * The callee callable stands in for 0x5f6b000; its own
    semantics are not claimed here, and neither are the meanings
    of a, b, c, the flag byte, or the count field beyond the loop
    bound.
  * The model does not reproduce register saves, the stack frame,
    or the two `ret` paths; the return is void in native code,
    and the model likewise returns None.
"""

MASK32 = 0xFFFFFFFF


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact integer")
    return value


def _signed32(value):
    value = _exact_int(value, "count") & MASK32
    return value - (1 << 32) if value >= (1 << 31) else value


def _count(obj):
    # The +0x54 field is re-read after every call, so the shape
    # check must hold on every read: a callee that deletes the
    # field (or swaps in a non-dict spelling) refuses with the
    # same ValueError as a missing count at entry, not a KeyError
    # or TypeError after calls have already been made. The field
    # key must be the exact str "count": a str-subclass key
    # hash/eq-matches it, so plain membership accepted a key
    # that is not the field name as the +0x54 field, at entry
    # and on the re-read alike.
    if type(obj) is not dict or not any(
            type(key) is str and key == "count" for key in obj):
        raise ValueError("obj must carry 'count' (field at +0x54)")
    return _signed32(obj["count"])


def indexed_call_loop(obj, a, b, c, flag, callee):
    """Run the driver. Returns None; the callee records the calls."""
    if type(obj) is not dict or not any(
            type(key) is str and key == "count" for key in obj):
        raise ValueError("obj must carry 'count' (field at +0x54)")
    # Pin the count re-read locally: a rebound _count must not
    # extend or shorten the loop past the +0x54 field.
    def read_count():
        if type(obj) is not dict or not any(
                type(key) is str and key == "count" for key in obj):
            raise ValueError("obj must carry 'count' (field at +0x54)")
        return _signed32(obj["count"])
    # movzbl %r8b at entry: the flag byte is read before the count
    # check, so a malformed flag refuses even on the no-call arm.
    flag = _exact_int(flag, "flag") & 0xFF
    if read_count() <= 0:
        return None
    # The callee stands in for 0x5f6b000 and is only reached on
    # this arm: a non-callable would otherwise crash with a raw
    # TypeError at the first call site, unlike every other
    # malformed model input here, which refuses with ValueError.
    # The no-call arm above never touches it, so it stays
    # unchecked there. The callable probe must also resolve
    # __call__, contained: callable() alone only checks the
    # slot exists, so a callee whose metaclass __call__
    # property raises on access passed the gate and leaked
    # that raw exception at the first call site instead of
    # this refusal.
    try:
        is_callable = callable(callee)
        if is_callable:
            callee.__call__
    except Exception:
        is_callable = False
    if not is_callable:
        raise ValueError("callee is not callable")
    index = 0
    while True:
        callee(obj, a, b, c, flag, index)
        index += 1
        if not (read_count() > index):
            return None
