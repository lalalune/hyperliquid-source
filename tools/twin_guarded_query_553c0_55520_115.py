"""Python model of the node #115 twin guarded queries (RE-001).

Routines: 0x5d553c0 (inner query 0x61b21f0) and 0x5d55520 (inner query
0x61b2760). The two bodies are instruction-identical except for their
branch/call targets and the inner callee, so one model covers both; the
inner query is a model input, not a claim, exactly as the evidence packet
describes it by call shape only.

Semantics pinned from the binary (see
research/work-items/RE-001-twin-guarded-query-553c0-55520-115/):

  1. The output record is zeroed at entry (int 0, tag 0, pointer null),
     unconditionally, before the flag check. An incoming pointer in the
     output slot is overwritten, not freed.
  2. Holder +0x650 null -> return the zeroed output: no mutex operation,
     no inner query call.
  3. Otherwise acquire the holder +0x658 mutex, re-read +0x650; a null
     re-read releases the mutex and returns the zeroed output.
  4. Otherwise call the inner query into a stack temp record, then move
     the temp into the output (int and tag copied, pointer moved; the
     temp slots are cleared). The code's conditional delete[] of the
     pre-move output pointer never fires, because step 1 zeroed that
     slot; the model records that the conditional free did not fire.
  5. Release the mutex and return the output pointer. Disposal of the
     returned pointer belongs to the caller (see probe_call).
  6. On an inner-query exception, the cleanup path releases the mutex
     (post-acquire region) and rethrows; the output stays zeroed.

Pointers are opaque tokens in this model; only identity (None vs a
token, and which token) is modelled, never addresses. A pointer slot
holding the qword 0 is null however spelled (0 or a wide value
wrapping to it), for the holder flag and for the returned pointer
alike: probe_call frees nothing for such a spelling.
"""


class Triple:
    """A 16-byte record: int32 code, uint16 tag, pointer."""

    def __init__(self, code=0, tag=0, ptr=None):
        self.code = code
        self.tag = tag
        self.ptr = ptr

    def zero(self):
        self.code = 0
        self.tag = 0
        self.ptr = None


_UNSET = object()


def _is_null(value):
    # A pointer slot holding the qword 0 is null, however spelled.
    return value is None or (type(value) is int
                             and value & ((1 << 64) - 1) == 0)


def _code(value):
    # Exact int only: an int subclass can lie through __and__
    # about the int32 that moves into the output.
    if type(value) is not int:
        raise ValueError("code is not an int32: %r" % (value,))
    value &= (1 << 32) - 1
    return value - (1 << 32) if value >= (1 << 31) else value


def _tag(value):
    if type(value) is not int:
        raise ValueError("tag is not a uint16: %r" % (value,))
    return value & ((1 << 16) - 1)


def _check_holder_out(holder, out):
    """Exact modelled shapes before the entry zeroing lands.

    A fake holder/out spelling flag/zero/ops otherwise drives
    the twin unchecked, and a tuple ops/freed or a pre-locked
    holder dies part-way (after the zeroing, or masking the
    inner result from the release path).
    """
    if type(holder) is not Holder:
        raise ValueError("holder is not an exact modelled holder")
    if type(out) is not Triple:
        raise ValueError("out is not an exact modelled triple")
    # Sentinel getattr: a deleted attribute is a respelling that
    # refuses here, not a raw AttributeError past the gate.
    if type(getattr(holder, "ops", _UNSET)) is not list \
            or type(getattr(holder, "freed", _UNSET)) is not list:
        raise ValueError("holder ops/freed must be exact lists")
    if getattr(holder, "locked", _UNSET) is not False:
        raise ValueError("holder mutex is not in the unlocked state")
    if getattr(holder, "flag", _UNSET) is _UNSET \
            or getattr(holder, "flag_at_reread", _UNSET) is _UNSET:
        raise ValueError("holder flag slots are missing")


class Holder:
    """The holder object: flag slot (+0x650) and mutex (+0x658).

    ``flag`` is the value read at entry; ``flag_at_reread`` is the value
    the twin sees after acquiring the mutex (defaults to ``flag``; pass
    None explicitly to model a null re-read).
    ``ops`` records mutex/inner-query events in order; ``freed``
    records pointers passed to operator delete[] by this model.
    """

    def __init__(self, flag, flag_at_reread=_UNSET):
        self.flag = flag
        self.flag_at_reread = flag if flag_at_reread is _UNSET else flag_at_reread
        self.locked = False
        self.ops = []
        self.freed = []


def guarded_query(holder, out, inner, key_struct, caller_arg, key16, pair16):
    """Run one twin guarded query. ``inner`` is the inner query callable.

    ``inner`` receives (flag_value, key_struct, caller_arg, key16,
    pair16) and returns a Triple. Returns ``out``.
    """
    _check_holder_out(holder, out)
    out.zero()  # step 1: unconditional entry zeroing
    if _is_null(holder.flag):  # step 2
        return out
    holder.locked = True
    holder.ops.append("acquire")  # step 3
    try:
        flag = holder.flag_at_reread
        if _is_null(flag):  # step 4: re-read null
            return out
        # The inner query is read only on this arm: a
        # non-callable inner on the null-flag arms above stays
        # unread, as pinned, and refuses here instead of
        # crashing raw with the mutex held.
        if not callable(inner):
            raise ValueError("inner query is not callable")
        # Snapshot the modelled state the move reads after the
        # call: the inner query must not respell it. Mutating
        # out.ptr made the conditional delete[] below fire on a
        # pointer the entry zeroing never held (the binary's
        # free never fires), replacing holder.freed crashed raw
        # after the move stores, and forging holder.ops rewrote
        # the recorded mutex sequence.
        ops_list, freed_list = holder.ops, holder.freed
        ops_before, freed_before = list(ops_list), list(freed_list)
        temp = inner(flag, key_struct, caller_arg, key16, pair16)
        # Sentinel getattr: an inner that deletes holder.ops or
        # out.ptr respells the state exactly like replacing it, so
        # deletion takes the same ValueError-and-restore path
        # instead of leaking a raw AttributeError.
        out_code = getattr(out, "code", _UNSET)
        out_tag = getattr(out, "tag", _UNSET)
        if getattr(holder, "ops", _UNSET) is not ops_list \
                or getattr(holder, "freed", _UNSET) is not freed_list \
                or ops_list != ops_before or freed_list != freed_before \
                or getattr(holder, "locked", _UNSET) is not True \
                or type(out_code) is not int or out_code != 0 \
                or type(out_tag) is not int or out_tag != 0 \
                or getattr(out, "ptr", _UNSET) is not None:
            ops_list[:] = ops_before
            freed_list[:] = freed_before
            holder.ops, holder.freed = ops_list, freed_list
            holder.locked = True
            out.code, out.tag, out.ptr = 0, 0, None
            raise ValueError("inner query broke the holder/output state")
        holder.ops.append("inner")  # step 5
        # The temp is the stack record the move reads: a fake
        # spelling code/tag/ptr/zero, or the output itself
        # (whose zeroing after the move would erase the moved
        # record), refuses before either store.
        if type(temp) is not Triple or temp is out:
            raise ValueError("inner query did not return an exact temp triple")
        # An int/str subclass pointer spells a qword/token it is
        # not (an __and__ override aliases the null test in
        # probe_call); exact int/str and opaque tokens pass.
        if isinstance(temp.ptr, (int, str, float, complex)) \
                and type(temp.ptr) is not int \
                and type(temp.ptr) is not str:
            raise ValueError("temp pointer is not a pointer token/qword")
        old_ptr = out.ptr  # always None after step 1: the conditional
        # delete[] in the binary never fires on this path.
        # The record copy reads code as int32 and tag as uint16;
        # validate both before either store (or clearing the temp).
        code = _code(temp.code)
        tag = _tag(temp.tag)
        out.code = code
        out.tag = tag
        out.ptr = temp.ptr
        temp.zero()
        if old_ptr is not None:  # unreachable given step 1; kept for shape
            holder.freed.append(old_ptr)
        return out
    finally:
        # Normal path releases here; the exception path releases via the
        # cleanup fragment and rethrows (the output stays zeroed).
        if getattr(holder, "locked", _UNSET) is True:
            holder.locked = False
            ops_now = getattr(holder, "ops", _UNSET)
            if type(ops_now) is list:
                ops_now.append("release")


def probe_call(holder, out, inner, key_struct, caller_arg, key16, pair16):
    """Mirror one observed consumer call site (0x5ea300a / 0x5ea877a).

    Calls the twin with a stack output slot, then frees the returned
    pointer field when non-null (operator delete[]) without zeroing the
    slot afterwards, exactly as the callers do. Returns the freed
    pointer token, or None when nothing was freed.
    """
    guarded_query(holder, out, inner, key_struct, caller_arg, key16, pair16)
    if not _is_null(out.ptr):
        freed = out.ptr
        holder.freed.append(freed)
        return freed
    return None
