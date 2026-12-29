"""Model of node #115 routine 0x5d58810: timestamp guard.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes three arguments: an out Status pointer in rdi,
a factory pointer in rsi, and an object pointer in rdx. It returns
the out Status. End to end, in order:

1. Resolve. When the object (rdx) is non-null it is used as-is
   and the factory is never read. When it is null, the factory
   vtable slot 0x3e8 is read: when the slot equals the default
   getter 0x5d48510 (``mov 0x740(%rdi),%rax; ret``), the object
   is *(factory+0x740) (the load is inlined); otherwise the slot
   is called with the factory and its return is the object.
2. Describe. The virtual method at vtable slot 0x28 of the
   object is called; its result P is read at +0x28.
3. Gate. When P+0x28 is null the routine writes an empty OK
   status (code 0, subcode 0, no message) and returns. No
   message is built and the name slot is never called.
4. Name. The virtual method at vtable slot 0x10 of the object
   is called; it returns a pointer to a {ptr:+0, len:+8} view.
5. Message. An ostringstream assembles
   "cannot call this method on column family " + name +
   " that enables timestamp", copied into a temp string.
6. Build. Helper 0x61cf670 writes the status: code 4
   (InvalidArgument), subcode 0, message pointer at +0x08 to a
   new heap buffer holding the first view, plus ": " and the
   second view only when the second view is non-empty; the old
   message buffer is freed with delete[] when non-null. The
   second view here is {ptr 0x4376fd, len 0}: the byte at
   0x4376fd is 0x00 and the oneshot.rs path text that follows at
   +1 is never copied, so the message is exactly the first view.

The routine's landing-pad entries at 0x5d58aa5, 0x5d58aae and
0x5d58ab4 dispose the temp string and/or the ostringstream and
resume unwinding; the exception path is recorded, not modelled
as a normal return. The builder's cleanup block at 0x61cf650
frees the old message buffer and resumes unwinding.

NOT modelled: what the describe result P or its +0x28 field
denote, what the factory's +0x740 object denotes, which
concrete column-family names occur, or behaviour on dangling
pointers. A null object pointer raises, matching the binary's
unconditional vtable read; a null describe result raises too.
Status bytes +0x06..+0x07 are never written by either path and
are not modelled.
"""

import numbers

PREFIX = "cannot call this method on column family "
SUFFIX = " that enables timestamp"
CODE_OK = 0
CODE_INVALID_ARGUMENT = 4
SUBCODE = 0
RESOLVE_SLOT = 0x3E8
DESCRIBE_SLOT = 0x28
NAME_SLOT = 0x10
FACTORY_FIELD = 0x740
DESCRIBE_FIELD = 0x28
DEFAULT_GETTER = 0x5D48510
SECOND_VIEW_PTR = 0x4376FD


def _is_null_pointer(value, name):
    """True for a null pointer spelling: None or a qword zero.

    Integer pointers are read at qword width, so 0 and 1 << 64
    are both the null pointer the native tests compare against.
    A bool is not a pointer spelling and is refused. Opaque
    non-integer tokens are non-null pointers, unchanged.
    """
    if value is None:
        return True
    if isinstance(value, bool):
        raise ValueError("%s must not be a bool" % name)
    if isinstance(value, float):
        # 0.0 is not the null qword and 1.0 hashes/compares
        # equal to pointer 1: a float spelling names no slot.
        raise ValueError("%s must not be a float" % name)
    if isinstance(value, int):
        if type(value) is not int:
            # An int subclass masks through its own __and__, so
            # its face value is not the pointer being tested.
            raise ValueError("%s must be an exact integer" % name)
        return value & ((1 << 64) - 1) == 0
    if isinstance(value, numbers.Number):
        # Decimal/Fraction/complex spellings compare equal to
        # the integer pointer they alias exactly as floats do:
        # Decimal(0)/Fraction(0)/0j are not the null qword, yet
        # used to pass as a live obj/factory/gate pointer (a
        # Decimal(0) field_0x28 built the error message instead
        # of taking the null OK arm) instead of refusing.
        raise ValueError("%s must not be a %s"
                         % (name, type(value).__name__))
    return False


def _field(mapping, name, label):
    """Read a documented dict field by its exact str key.

    A missing factory/describe field crashed with a raw KeyError,
    and a str-subclass key hash-equal to slot_0x3e8/field_0x740/
    field_0x28 spelled a slot nobody stored under that name.
    Only the field on the arm actually read goes through here.
    """
    if type(mapping) is dict:
        for key in mapping:
            if type(key) is str and key == name:
                return mapping[key]
    raise ValueError("%s is missing field %r" % (label, name))


class Status:
    """A 16-byte status: code at +0x00, subcode at +0x01,
    message pointer at +0x08 (None when there is no message)."""

    def __init__(self, code, subcode, msg):
        # Code at +0x00 and subcode at +0x01 are single bytes.
        for name, byte in (("code", code), ("subcode", subcode)):
            if type(byte) is not int:
                raise ValueError("%s must be an exact integer byte" % name)
        self.code = code & 0xFF
        self.subcode = subcode & 0xFF
        # The message slot holds exact text or None (no message),
        # matching the builder's exact-string views: an int/bytes/
        # list/bool or str-subclass msg otherwise builds a Status
        # whose message no native {ptr, len} view can spell.
        if msg is not None and type(msg) is not str:
            raise ValueError("msg must be an exact string or None")
        self.msg = msg

    def __eq__(self, other):
        return (isinstance(other, Status) and self.code == other.code
                and self.subcode == other.subcode
                and self.msg == other.msg)

    def __repr__(self):
        return "Status(%d, %d, %r)" % (self.code, self.subcode, self.msg)


def build_status(view1, view2):
    """The 0x61cf670 builder: code 4, subcode 0, message is view1,
    plus ': ' and view2 only when view2 is non-empty."""
    # Both views are {ptr, len} text: exact strings only. A None
    # first view otherwise builds an InvalidArgument status whose
    # message is None (the OK status's no-message spelling), a
    # falsy non-string second view (0, False, []) is silently
    # treated as the empty view, and a truthy bytes/int second
    # view crashes the join with TypeError.
    for label, view in (("view1", view1), ("view2", view2)):
        if type(view) is not str:
            raise ValueError("%s must be an exact string view" % label)
        # A {ptr, len} view is bytes: a lone surrogate is
        # exact str yet encodes to no UTF-8 byte string, so
        # the built message could never be written out --
        # it only crashed later, at encode time, far from
        # the view that spelled it.
        try:
            view.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError(
                "%s must be encodable text" % label) from None
    if view2:
        msg = view1 + ": " + view2
    else:
        msg = view1
    return Status(CODE_INVALID_ARGUMENT, SUBCODE, msg)


def timestamp_guard(factory, obj, describe, name, events):
    """Run the pinned behaviour.

    factory: dict with "slot_0x3e8" ("default" or a callable
    taking the factory) and "field_0x740" (the object the
    default getter returns). Only read when obj is None.
    obj: the object, or None to take the resolve path.
    describe: callable(obj) -> dict with "field_0x28"
    (None or an opaque non-null marker).
    name: callable(obj) -> str, the column-family name view.
    events: list the model appends observable steps to, in order.

    Returns the Status; the event list is what distinguishes
    the paths.
    """
    # describe is always called and events always appended, so
    # refuse a non-callable describe / non-list events before the
    # resolve path's observable slot call and event appends. The
    # name slot is only consulted on the non-null gate arm, so it
    # is checked there, not here.
    if not callable(describe):
        raise ValueError("describe is not callable")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    if _is_null_pointer(obj, "obj"):
        if _is_null_pointer(factory, "factory"):
            raise ValueError("null object and null factory")
        if type(factory) is not dict:
            raise ValueError("factory must be an exact dict")
        slot = _field(factory, "slot_0x3e8", "factory")
        if isinstance(slot, bool):
            raise ValueError("slot_0x3e8 must not be a bool")
        # Only the exact "default" spelling (or the exact
        # getter address) is the default getter: an object
        # whose __eq__ answers True to "default", or a str
        # subclass, otherwise spells the inlined
        # *(factory+0x740) load without holding that slot.
        if (type(slot) is str and slot == "default") or (type(slot) is int and
                                 slot & ((1 << 64) - 1)
                                 == DEFAULT_GETTER):
            obj = _field(factory, "field_0x740", "factory")
            events.append("resolve: default getter *(factory+0x740)")
        elif callable(slot):
            obj = slot(factory)
            events.append("resolve: vtable slot 0x3e8 called")
        else:
            # A non-default slot that is not callable (a stray
            # address int, a string) is not a vtable entry the
            # model can call; refuse instead of TypeError.
            raise ValueError("slot_0x3e8 is neither the default "
                             "getter nor callable")
        if _is_null_pointer(obj, "resolved obj"):
            raise ValueError("resolve returned null object")
    target = describe(obj)
    events.append("describe called (vtable slot 0x28)")
    if _is_null_pointer(target, "describe result"):
        raise ValueError("describe returned null")
    if type(target) is not dict:
        raise ValueError("describe result must be a dict with field_0x28")
    if _is_null_pointer(_field(target, "field_0x28", "describe result"),
                        "field_0x28"):
        events.append("gate: +0x28 null, OK status")
        return Status(CODE_OK, SUBCODE, None)
    if not callable(name):
        raise ValueError("name is not callable")
    events.append("gate: +0x28 non-null, building message")
    family = name(obj)
    events.append("name called (vtable slot 0x10)")
    # The name slot returns a {ptr, len} text view: a bytes/int
    # return otherwise crashes the message join with TypeError
    # after the name event, instead of refusing cleanly.
    if type(family) is not str:
        raise ValueError("name must return an exact string view")
    message = PREFIX + family + SUFFIX
    events.append("message assembled")
    return build_status(message, "")
