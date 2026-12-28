"""Model of node #115 routine 0x5d52020: statistics emit.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes one argument: an object pointer in rdi. It
returns void. End to end, in order:

1. Gate: read the pointer at object +0x548. When it is null
   the routine returns at once: no produce call, no emit call,
   no disposal.
2. Produce: call the virtual method at vtable slot 0xe8 of the
   +0x548 object, with the stack temp slot as the hidden
   string-result slot and the +0x548 pointer as the object
   argument. The callee is opaque; the model takes it as a
   caller-supplied callable that fills a 32-byte string-shaped
   temp (pointer at +0x00, capacity-or-inline-buffer at +0x10).
3. Emit: call 0x5fcf060 with (1, object +0x360 by address,
   "[%s:774] STATISTICS:\\n %s", "db/db_impl/db_impl.cc",
   temp pointer). The callee is opaque; only the argument list
   and order are pinned.
4. Temp disposal, std::string SSO rule: if the temp pointer
   differs from the temp's own +0x10 slot address (heap form),
   delete it with size capacity + 1; inline form frees nothing.
   The temp size field at +0x08 is never read.

The routine's landing-pad entry at 0x5d520b5 jumps to the
cleanup block at 0x5d51fec, which disposes the temp string and
resumes unwinding. The exception path is modelled for the
emit call: a throwing emit disposes the temp and the
exception propagates. A throwing produce returns no temp
to dispose.

NOT modelled: what the produce or emit callees do with their
arguments, what the +0x548 object or the +0x360 sink denote,
or behaviour on dangling pointers. A null object raises,
matching the binary's unconditional read of +0x548.
"""

from decimal import Decimal
from fractions import Fraction

FORMAT_STRING = "[%s:774] STATISTICS:\n %s"
FILE_STRING = "db/db_impl/db_impl.cc"
EMIT_LEVEL = 1
FIELD_OFFSET = 0x548
EMIT_FIELD_OFFSET = 0x360
VTABLE_SLOT = 0xE8
MASK64 = (1 << 64) - 1


class TempString:
    """A 32-byte string-shaped temp: pointer, capacity, inline flag."""

    def __init__(self, pointer, capacity, inline):
        self.pointer = pointer
        self.capacity = capacity
        self.inline = inline

    @property
    def slot_address(self):
        # The temp's own +0x10 slot address; only its identity
        # matters: inline means pointer == slot address.
        return "temp+0x10"


def _is_null_field(value):
    # The +0x548 slot is a qword pointer: a plain integer 0 (or
    # 2**64 wrapping to it) is the null that returns at once,
    # exactly like None. Opaque tokens stay live.
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _pointer(value, name):
    """Read a pointer qword exactly.

    An exact integer is masked to 64 bits (a wide zero is the
    null pointer); opaque tokens pass through unchanged. A
    bool/float/complex/Decimal/Fraction or int/str-subclass
    spelling must not alias a pointer value: False/0.0/
    Decimal(0)/Fraction(0) compared as a live
    +0x548 slot and reached produce, and a wide integer
    reached produce/emit with bits above bit 63 intact.
    """
    if value is None:
        return None
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    if isinstance(value, (int, str, float, complex, Decimal,
                          Fraction)) \
            and type(value) is not str:
        raise ValueError("%s must be an exact qword pointer: %r"
                         % (name, value))
    return value


def _temp_field(temp, name):
    # A deleted field crashed raw with AttributeError; the fields
    # disposal/emit actually read refuse as ValueError instead,
    # like every other guard in this model.
    if name not in temp.__dict__:
        raise ValueError("temp is missing field %r" % name)
    return temp.__dict__[name]


def _delete_size(temp):
    if _pointer(_temp_field(temp, "pointer"),
                "temp pointer") == temp.slot_address:
        return None
    if type(_temp_field(temp, "capacity")) is not int:
        raise ValueError("temp capacity must be an exact integer")
    return ((temp.__dict__["capacity"] & MASK64) + 1) & MASK64


def _dispose_temp(temp, events):
    # Exact TempString only: a subclass can spell the pointer,
    # capacity or slot address through properties, so disposal
    # would skip (or invent) the free the events report.
    if type(temp) is not TempString:
        raise ValueError("temp must be an exact TempString")
    size = _delete_size(temp)
    if size is not None:
        events.append("delete temp pointer size %d" % size)
    else:
        events.append("temp inline: no free")


def stats_emit(obj, produce, emit, events):
    """Run the pinned behaviour.

    obj: dict with "ptr_0x548" (opaque/None) and "field_0x360"
    (opaque).
    produce: callable(temp_slot, field_obj) -> TempString.
    emit: callable(level, field_addr, fmt, file, temp_ptr).
    events: list the model appends observable steps to, in order.

    Returns "returned" on every normal path; the event list is
    what distinguishes the paths.
    """
    # The object pointer is the rdi qword: a wide-zero spelling
    # is the null object, exactly as _is_null_field already
    # reads the +0x548 slot in this model.
    if _is_null_field(obj):
        raise ValueError("null object pointer")
    # Exact obj/events only: a dict subclass lying through
    # __getitem__ could spell the +0x548 slot, and a list
    # subclass could swallow the trace this routine reports.
    if type(obj) is not dict:
        raise ValueError("obj must be an exact dict")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    if "ptr_0x548" not in obj:
        # A missing slot crashed raw with KeyError; the gate read
        # refuses as ValueError, like the other guards here. The
        # +0x360 field is passed by address and never read, so it
        # stays unrequired, as before.
        raise ValueError("obj is missing field 'ptr_0x548'")
    field = _pointer(obj["ptr_0x548"], "+0x548 pointer")
    if field is None:
        events.append("early-return: +0x548 slot null")
        return "returned"
    # Produce/emit are read only on the proceed path: a
    # non-callable must refuse before either runs, while the
    # null-slot arm above leaves both unread.
    if not callable(produce) or not callable(emit):
        raise ValueError("produce and emit must be callable")
    temp = produce("temp-slot", field)
    if type(temp) is not TempString:
        raise ValueError("produce must return an exact TempString")
    # The temp pointer is the qword emit receives: refuse a
    # non-exact spelling and mask a wide one before emit, the
    # same read _delete_size applies at disposal.
    temp_pointer = _pointer(_temp_field(temp, "pointer"),
                            "temp pointer")
    events.append("produce called (vtable slot 0xe8)")
    try:
        emit(EMIT_LEVEL, "object+0x360", FORMAT_STRING, FILE_STRING,
             temp_pointer)
    except BaseException:
        # Landing pad 0x5d520b5 -> cleanup 0x5d51fec: dispose
        # the temp, then resume unwinding. The pad runs on every
        # unwind, not only Exception subclasses: a
        # KeyboardInterrupt/SystemExit from emit leaked the temp.
        _dispose_temp(temp, events)
        raise
    events.append("emit called")
    _dispose_temp(temp, events)
    return "returned"
