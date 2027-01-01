

def _exact_membership_container(key, container, op):
    # 'a' in 'ab' is a substring test and 'a' in {'a': 1}
    # is a key test, so a text or record spelling reads as
    # the row collection it does not hold instead of
    # refusing like any other non-record.
    if type(container) in (str, bytes, bytearray, dict):
        raise TypeError('record is not a list of rows')
    if op == 'In':
        return key in container
    return key not in container

"""Model of node #115 instrumented acquire, 0x606ca40..0x606cc6a (RE-001).

The routine takes one object pointer (rdi) and returns void. It acquires
the object's lock through the stub at 0x606ca00 (mapped in PR #2588),
optionally surrounded by perf-gated instrumentation. Only the ordering,
gates and argument lists below are pinned; the callees 0x606dd10 and
0x5fe2680, the TLS perf-level accessor and the virtual slots are opaque
here -- their internals are not claimed, only when they are called.

Object layout used by the routine (offsets from the object pointer):
  +0x28  context pointer (r12); null means ungated.
  +0x30  nonzero flag; the gate needs this AND a non-null context.
  +0x38  type code (r15d); 0x34 selects the virtual-timer path.
Context layout: byte at +0x20, compared unsigned against 4.
TLS layout: byte at (thread pointer - 0x10b0), compared unsigned
against 4; counter at (thread pointer - 0x350 + 0x1b8).
Stack record passed to 0x5fe2680 (address rsp+0x10):
  +0x00  record flag byte (the TLS byte > 4 result),
  +0x01  zero byte,
  +0x04  type code (int).
The record's +0x10 slot (rsp+0x20) holds the first timer result; the
cleanup block disposes the record through 0x606c94c only when that
slot is nonzero, then resumes unwinding.
"""

PERF_BYTE_LIMIT = 4
TIMER_TYPE = 0x34
MASK64 = (1 << 64) - 1


def _exact(value, mask, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _exact_dict(value, name):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _exact_keys(value, name, allowed):
    # Documented plain-dict shape only: an undocumented extra key
    # (or a non-str key aliasing one) hides beside the shape the
    # packet pins, so the record read is not the documented one.
    # Missing keys keep their existing refusal below.
    if any(type(key) is not str or _exact_membership_container(key, allowed, 'NotIn') for key in value):
        raise ValueError("%s carries undocumented keys" % name)
    return value


def _field(container, name):
    # A str-subclass key hash-equals the field name without being
    # it, so a plain lookup spells the documented record (obj,
    # hooks, or ctx) through a key nobody modelled, the same gap
    # the exact-dict check above closes for the container itself.
    # Only an exact str key is the field; a missing/non-exact key
    # is refused with ValueError instead of a raw KeyError.
    if not any(type(key) is str and key == name for key in container):
        raise ValueError("missing field %r" % name)
    return container[name]


def _get(container, name, default=None):
    # _field for the optional reads: a non-exact key is absent,
    # so the documented default applies.
    if not any(type(key) is str and key == name for key in container):
        return default
    return container[name]


OBJ_KEYS = {"ctx", "flag_nonzero", "type_code"}
HOOK_KEYS = {"prologue", "tls_getter", "begin", "now", "lock",
             "observe", "counter", "tls_byte", "global_nonzero"}


class NullObjectError(ValueError):
    """Raised when the routine's object pointer is null."""


def acquire(obj, hooks):
    """Run the instrumented acquire over a fake object.

    obj is None for a null pointer, otherwise a dict with keys:
      ctx (None or a dict with key 'byte', the +0x20 byte),
      flag_nonzero (bool, the +0x30 field),
      type_code (int, the +0x38 field).
    hooks is a dict of callables/lists the model records into:
      prologue: called once, no pinned arguments (callee 0x606dd10).
      tls_getter: called only when hooks['global_nonzero'] is true.
      begin: called with the stack record dict (callee 0x5fe2680).
      now: called for each virtual slot 0xa0 read; returns an int.
      lock: called for the stub at 0x606ca00 (the actual lock).
      observe: called with (ctx, type_code, elapsed) for slot 0xb0.
      counter: a one-element list holding the TLS counter value.
      tls_byte: int, the byte at (thread pointer - 0x10b0).
      global_nonzero: bool, the qword at 0x64ed2b0.
    Returns a dict with the ordered event names, the record flag,
    whether the cleanup guard would dispose the record on unwind,
    and the final counter value.
    """
    if obj is None:
        raise NullObjectError("instrumented acquire on a null object")
    # Exact shapes only: a dict subclass lying through get() could
    # spell the gate fields or the hooks themselves.
    _exact_dict(obj, "obj")
    if any(key not in OBJ_KEYS for key in obj):
        raise ValueError("obj carries undocumented keys")
    _exact_keys(_exact_dict(hooks, "hooks"), "hooks", HOOK_KEYS)
    events = []

    def emit(name, *args):
        fn = _get(hooks, name)
        if fn is not None and not callable(fn):
            # A present-but-non-callable hook must not be silently
            # skipped while the trace still reports the call (the
            # lock above all).
            raise ValueError("hook %s is not callable" % name)
        events.append(name)
        if callable(fn):
            return fn(*args)
        return None

    # The object fields and the context byte are loaded before the
    # prologue call (0x606ca55, 0x606ca59, 0x606ca6d, 0x606ca85), so
    # snapshot them here; they are still validated after it.
    entry = dict(obj)
    entry_ctx = _get(entry, "ctx")
    if type(entry_ctx) is dict:
        entry_ctx = dict(entry_ctx)
    # (1) Opaque prologue, called on every path, return value unused.
    emit("prologue")
    # (2) Global gate for the TLS accessor; its return value is unused.
    global_nonzero = _get(hooks, "global_nonzero", False)
    if type(global_nonzero) is not bool:
        raise ValueError("global_nonzero must be an exact bool")
    if global_nonzero:
        emit("tls_getter")
    # The gate fields are first validated here, after the prologue: a
    # str-subclass spelling of one (a ctx that would otherwise read
    # as absent included) is refused at this point.
    _exact_keys(entry, "obj", OBJ_KEYS)
    ctx = _get(entry, "ctx")
    flag_nonzero = _get(entry, "flag_nonzero")
    if type(flag_nonzero) is not bool:
        raise ValueError("flag_nonzero must be an exact bool")
    # 0x606ca76 tests the full ctx qword (test %r12,%r12): an exact
    # integer whose low 64 bits are zero is the null context.
    if type(ctx) is int and not ctx & MASK64:
        ctx = None
    if flag_nonzero and ctx is not None:
        _exact_keys(_exact_dict(entry_ctx, "ctx"), "ctx", {"byte"})
    gated = flag_nonzero and ctx is not None
    # Both perf fields are single bytes and the type code lives in
    # r15d, so read each at its native width: 0x100 is the byte 0
    # (not above the limit) and 0x34 + 2**32 is the dword 0x34.
    tls_flag = _exact(_get(hooks, "tls_byte", 0), 0xFF,
                      "tls_byte") > PERF_BYTE_LIMIT
    type_code = _exact(_field(entry, "type_code"), 0xFFFFFFFF,
                       "type_code")
    # Fast path: gated and the context byte is above the limit.
    # Fallback path: the context and the gate flag are zeroed, so the
    # observe step can never run there; only the TLS flag decides
    # whether the begin/timer path is taken.
    # The context byte is read only on the gated arm.
    fast = gated and _exact(_field(entry_ctx, "byte"), 0xFF,
                            "context byte") > PERF_BYTE_LIMIT
    observe_allowed = fast
    begin_called = fast or tls_flag
    # The counter is returned on every path and added to on the
    # timer path: read it as an exact one-element list holding an
    # exact qword, before begin/lock, instead of letting a float,
    # bool or lying list spell the reported total.
    counter = _get(hooks, "counter")

    def load_counter():
        if type(counter) is not list or len(counter) != 1:
            raise ValueError("counter must be an exact one-element list")
        return _exact(counter[0], MASK64, "counter")

    load_counter()
    record = {
        "flag": tls_flag,
        "zero_byte": 0,
        "type_code": type_code,
    }
    if begin_called:
        emit("begin", record)
    guard_dispose = False
    # 0x606cafd reloads object+0x38 from memory after the begin call;
    # the record and the observe call keep the entry load in r15d.
    if begin_called and _exact(_field(obj, "type_code"), 0xFFFFFFFF,
                               "type_code") == TIMER_TYPE:
        # Timer results and the TLS counter are qwords: read each at
        # native width (exact int only), so 2**64 is the qword 0 and
        # skips the arm, elapsed wraps mod 2**64, and the counter
        # add wraps instead of growing past the qword.
        first = _exact(emit("now"), MASK64, "timer result")
        emit("lock")
        if first:
            second = _exact(emit("now"), MASK64, "timer result")
            elapsed = (second - first) & MASK64
            if tls_flag:
                # 0x606cc50 is add %rbx,0x1b8(%rax): the qword is read
                # at the add, after the begin/lock/timer calls, so an
                # update made by one of them is kept.
                counter[0] = (load_counter() + elapsed) & MASK64
            if observe_allowed:
                emit("observe", ctx, type_code, elapsed)
            guard_dispose = True
        # A zero first timer result skips the second read, the
        # counter add and the observe call, and leaves the record
        # slot zero, so the cleanup guard would not dispose it.
    else:
        emit("lock")
    return {
        "events": events,
        "record_flag": tls_flag,
        "guard_dispose_on_unwind": guard_dispose,
        "counter": load_counter(),
    }
