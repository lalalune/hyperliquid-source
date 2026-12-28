"""Python model of node #115's pipeline dispatcher at 0x5f88550.

RE-001 work item: research/work-items/RE-001-pipeline-dispatch-115/.
The dispatcher takes (obj, arg, flag) in (rdi, rsi, rdx) and returns
whatever the prologue returns. Only the low byte of rdx participates
in the branch: a zero flag byte goes straight to the prologue, a
nonzero flag byte runs the two-phase filtered accumulation scan first
and then the prologue. The scan takes only the object pointer (its own
semantics are the RE-001-two-phase-filtered-accum-115 item, not
re-claimed here); the prologue is the RE-001-pipeline-trim-115 item's
0x5f884b0 function, likewise referenced, not re-claimed.
"""

MASK64 = (1 << 64) - 1


def _qword(name, value):
    if type(value) is not int:
        # Static refusal: formatting the rejected value with %r
        # invoked its __repr__, so a raising repr replaced this
        # ValueError with its own exception (and any repr side
        # effect ran on the refusal path itself).
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def dispatch(obj, arg, flag_value, scan, prologue):
    """Route one pipeline object through the scan and the prologue.

    obj: a mapping with the qword at obj+0x10, keyed by the integer
    offset 0x10. Raises ValueError when that field is absent, so a
    caller cannot silently model a partially known object.
    arg: the dispatcher's second argument, passed through to the
    prologue unchanged as its third argument.
    flag_value: the dispatcher's third argument; only its low byte
    decides the branch, matching the native test of dl.
    scan: a callable taking obj, standing for the 0x5f77330 scan;
    called exactly once, before the prologue, when the flag byte is
    nonzero, and never otherwise. Its return value is discarded.
    prologue: a callable taking (obj, obj_delta, arg2, arg), where
    obj_delta is 0x40 (the prologue's object base is obj+0x40) and
    arg2 is (obj[0x10] + 0x368) mod 2**64. Its return value is the
    dispatcher's return value.
    """
    # Exact dict only: a subclass lying through __contains__/
    # __getitem__ could spell the obj+0x10 qword the object does
    # not hold, feeding a bogus arg2 to the prologue.
    if type(obj) is not dict:
        raise ValueError("obj must be an exact dict")
    # The field is keyed by the exact integer offset 0x10: a
    # float 16.0 or int-subclass key hashes/compares equal to
    # 0x10, so ``0x10 in obj`` accepted a non-integer spelling
    # of the native offset as the obj+0x10 qword.
    if not any(type(key) is int and key == 0x10 for key in obj):
        raise ValueError("obj is missing field 0x10")
    # The flag register reads before the scan; obj+0x10 reads after
    # it, in the modelled order, so a scan that updates the field is
    # honoured and a malformed field refuses only after the scan.
    flag = _qword("flag_value", flag_value)
    # The prologue is called on every arm, so refuse a
    # non-callable one before the scan side effect; the scan
    # must be callable only on the nonzero arm that calls it
    # and stays unread on the zero arm.
    # callable() alone only checks the __call__ slot exists:
    # a callee whose metaclass __call__ property raises on
    # access passed the gate and leaked that raw exception at
    # the call site instead of this refusal. Resolve it here.
    def _is_callable(fn):
        try:
            if callable(fn):
                fn.__call__
                return True
        except Exception:
            pass
        return False
    if not _is_callable(prologue):
        raise ValueError("prologue is not callable")
    if flag & 0xFF != 0:
        if not _is_callable(scan):
            raise ValueError("scan is not callable")
        scan(obj)
    # Re-check after the scan: it may have replaced the exact
    # offset key with a float/subclass spelling before the read.
    if not any(type(key) is int and key == 0x10 for key in obj):
        raise ValueError("obj is missing field 0x10")
    field = _qword("obj[0x10]", obj[0x10])
    arg2 = (field + 0x368) & MASK64
    return prologue(obj, 0x40, arg2, arg)
