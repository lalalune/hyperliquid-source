"""Node #115 lazy-materialize predicate (0x5f77190), the match rule of
the two-phase filtered accumulation scan (0x5f77330, PR #2362).

RE-001 work item. This is a complete behavior, not a lone-window
fragment: the 406-byte predicate is the scan's only match test in
both phases (its two direct call sites are the scan's phase-1 site
0x5f773ae and phase-2 site 0x5f774ed), and it decides, per element,
whether the scan accumulates it. The scan tests the returned byte
and skips the element on zero, so a return of 1 is exactly a match.

Native layout (all offsets from the disassembly of
work/hl-node-115.bin, bound to provenance/artifacts.json digest
a6e2897c...5301):

  lazy_materialize_predicate(obj, element):
    flag = element + 0xb5 (byte); p78 = element + 0x78 (qword).
    If flag is nonzero: return 0 at once. No oracle call, no field
    read besides the flag, no mutation. A previously attempted
    element never matches again.
    If flag is zero and p78 is nonzero: return 0 at once, flag
    left at zero. No oracle call. A later call retries the init.
    Otherwise call the materializer oracle 0x5f76a00 with
    (output struct at a stack slot, obj, element, 0); the oracle
    writes a status byte and, on success, a result object pointer
    plus two buffers. The oracle itself is NOT modelled: the model
    takes it as a callable returning (status_byte, result or None).
    Compare the status byte to zero, then set flag = 1 before
    branching on the comparison. Success, error and null result
    all mark the element attempted.
    If status is nonzero (error path): report through callee
    0x5fcf060 with code 3, the target at [obj + 0x1020] + 0xd0
    + 0x30, the element's +0x08 field masked with
    0x3fffffffffffffff, and the oracle's message string; the
    report's effect on the target is NOT claimed, only the call
    itself is recorded. Free the oracle's buffers and return 0.
    If status is zero and the result pointer is null: free the
    buffers and return 0 (flag stays 1).
    If status is zero and the result pointer is non-null: copy
    result + 0x58 -> element + 0x80, result + 0x68 ->
    element + 0x88, result + 0x48 -> element + 0x98,
    result + 0x40 -> element + 0x90, result + 0x78 ->
    element + 0xa0; free the buffers; return 1.

  The trailing stubs at 0x5f77302..0x5f77326 inside the FDE range
  are landing-pad stubs (each: endbr64, mov exception to rbx, jump
  to a shared resume path below the predicate); they are not
  predicate instructions and carry no predicate behavior.

Assumptions recorded explicitly:
  * Element dictionaries must carry the fields the predicate reads
    (flag, p78, p08) and, on the success path, the five fields the
    copy writes (f80, f88, f90, f98, fa0); a missing field raises
    ValueError instead of faulting, which is model-only.
  * The oracle callable stands in for 0x5f76a00; its argument
    registers and its own semantics are not claimed here.
  * The error-report call's destination effect is not claimed;
    the model records the call (code, target, masked field,
    status) in the optional error_calls list.
  * The model does not reproduce the stack canary check or the
    operator-delete calls; freed buffers have no observable
    effect on the return value or the element fields.
"""

MASK64 = (1 << 64) - 1
MASK_P08 = 0x3FFFFFFFFFFFFFFF
ERROR_CODE = 3

# Element fields the predicate reads or writes, by native offset.
FLAG_FIELD = "flag"      # +0xb5, byte
P78_FIELD = "p78"       # +0x78, qword
P08_FIELD = "p08"       # +0x08, qword (error path, masked)
COPY_FIELDS = (("f58", "f80"), ("f68", "f88"), ("f48", "f98"),
               ("f40", "f90"), ("f78", "fa0"))


def _need(mapping, field):
    # Element/result are the documented plain field dicts: a
    # list/str/int container otherwise crashes the membership
    # test or the lookup with TypeError instead of refusing as
    # a malformed model object, and a dict subclass spells the
    # fields it yields (a lying flag reads as attempted, a
    # no-op __setitem__ swallows the attempt store so the
    # element retries forever, a lying result copies values
    # never stored).
    if type(mapping) is not dict:
        raise ValueError("field container must be an exact dict: %s" % field)
    # The field name itself is a plain str key: a str-subclass key
    # hashes/compares equal to it, so membership alone would let a
    # respelled key alias the documented field (and the flag store
    # would then land beside it, leaving the subclass key reading
    # as unattempted). Require the exact key.
    if not any(type(key) is str and key == field for key in mapping):
        raise ValueError("missing field: %s" % field)
    return mapping[field]


def _int_field(name, value):
    # Raw byte/qword fields are native-width integers: only an
    # exact int models one. Bool must not alias 1/0, an int
    # subclass must not alias the plain field (its overridden
    # operators could respell the value), and a float/str/None
    # must refuse, not crash in the mask.
    if type(value) is not int:
        raise ValueError("%s must be an integer field" % name)
    return value


def lazy_materialize_predicate(obj, elt, oracle, error_calls=None):
    """Model the predicate 0x5f77190. Returns 1 for a match, 0 else.

    obj: dict; only obj.get("error_target") is read, for the
        error-report call record (the native target is
        [obj + 0x1020] + 0xd0 + 0x30).
    elt: dict with flag, p78, p08; mutated in place (flag set to 1
        on any attempt; the five copy fields written on success).
    oracle: callable(obj, elt) -> (status_byte, result or None),
        where result is a dict with f58, f68, f48, f40, f78.
    error_calls: optional list; each error-path report appends a
        dict with code, target, masked_p08 and status.
    """
    flag = _int_field(FLAG_FIELD, _need(elt, FLAG_FIELD))
    if int.__and__(flag, 0xFF) != 0:
        return 0
    # cmpq $0x0,0x78(%rsi) at 0x5f771c0: p78 is a qword, so only
    # its low 64 bits decide whether the attempt arm runs.
    p78 = int.__and__(_int_field(P78_FIELD, _need(elt, P78_FIELD)),
                      MASK64)
    if p78 != 0:
        return 0
    # The flag and five copy destinations are plain str
    # fields: a pre-existing str-subclass key hash/eq-matches
    # the name, so the store lands in that slot and the
    # documented field stays spelled by a key that is not the
    # field name. Refuse before the attempt, while the
    # element can still be repaired and retried.
    for _dst in (FLAG_FIELD,) + tuple(dst for _src, dst in COPY_FIELDS):
        if any(key == _dst and type(key) is not str for key in elt):
            raise ValueError("destination key is not an exact str: %s" % _dst)
    if not callable(oracle):
        raise ValueError("oracle is not callable")
    raw = oracle(obj, elt)
    # The oracle writes a status byte plus a result pointer: only
    # an exact (status, result) tuple models that pair. A list
    # aliases it, a two-byte bytes unpacks to byte values and a
    # two-key dict to its keys. The attempt already happened, so
    # the element is marked attempted before refusing, exactly as
    # on the error/null arms below.
    if type(raw) is not tuple or len(raw) != 2:
        elt[FLAG_FIELD] = 1
        raise ValueError("oracle must return a (status, result) tuple")
    status, result = raw
    # The status is a native byte: only an exact int models it,
    # so bool and int subclasses refuse like any non-integer.
    if type(status) is not int:
        elt[FLAG_FIELD] = 1
        raise ValueError("status must be an integer byte")
    # The native compare (0x5f77214) runs before the attempt
    # store below, so compare through the status value first;
    # the branch itself is decided by the byte's face value,
    # masked through int.__and__ like the raw fields above.
    failed = (status & 0xFF) != 0  # 0x5f77214
    status = int.__and__(status, 0xFF)
    failed = status != 0
    elt[FLAG_FIELD] = 1   # 0x5f77219 preserves the comparison flags
    if failed:            # 0x5f77220
        if error_calls is not None:
            # Only this arm reads obj/error_calls, so only here are
            # their shapes refused: a tuple error_calls otherwise
            # crashes append and a non-dict obj crashes get, after
            # the attempt flag is already set.
            if type(error_calls) is not list:
                raise ValueError("error_calls must be an exact list")
            if type(obj) is not dict:
                raise ValueError("obj must be an exact dict")
            error_calls.append({
                "code": ERROR_CODE,
                "target": (obj["error_target"] if any(
                    type(key) is str and key == "error_target"
                    for key in obj) else None),
                "masked_p08": int.__and__(
                    _int_field(P08_FIELD, _need(elt, P08_FIELD)),
                    MASK_P08),
                "status": status,
            })
        return 0
    # 0x5f77222 mov (%rsp),%rax; 0x5f77226 test %rax,%rax; 0x5f77229 je:
    # zero 64-bit result pointer qword is null.
    if result is None or (type(result) is int and (result & MASK64) == 0):
        return 0
    # Read every copy source before writing any element field: a
    # result missing a later source (the model-only
    # missing-field guard) otherwise left the earlier fields
    # already overwritten on an element whose flag is set, so the
    # half-copied values
    # stuck and no retry could repair them. Each copy is a qword
    # mov (0x5f7722b..0x5f77260), so the stored value is the
    # source's low 64 bits.
    copies = [(int.__and__(_int_field(src, _need(result, src)),
                           MASK64), dst)
              for src, dst in COPY_FIELDS]
    for value, dst in copies:
        elt[dst] = value
    return 1
