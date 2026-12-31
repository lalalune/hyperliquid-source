

def _exact_mask(value, mask):
    # -1 & 0xff is 255 and True & 0xff is 1, so a negative
    # or bool field wraps through the mask into the unsigned
    # range instead of refusing like any other out-of-range
    # field. Evidence values are exact non-negative integers.
    if type(value) is not int or value < 0 or type(mask) is not int or mask < 0:
        raise ValueError('value is not an exact non-negative integer')
    return value & mask

"""Model of node #115 routine 0x5d51d80: conditional record reset.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes two arguments: an object pointer in rdi and a
record pointer in rsi. It proceeds only when BOTH gates pass:

1. the byte at record +0x00 is non-zero (zero returns at once;
   the object flag is never read on this path), and
2. the byte at object +0x333 is zero (non-zero returns at once).

On the proceed path, end to end, in order:

1. Build: call 0x61cfed0 with (stack temp slot, record). The
   callee is opaque here; the model takes it as a caller-supplied
   callable that fills a 32-byte string-shaped temp (pointer at
   +0x00, capacity-or-inline-buffer at +0x10).
2. Emit: call 0x5fcf060 with (2, object +0x360 by address,
   "[%s:755] Ignoring error %s", "db/db_impl/db_impl.cc",
   temp pointer). The callee is opaque; only the argument list
   and order are pinned.
3. Temp disposal, std::string SSO rule: if the temp pointer
   differs from the temp's own +0x10 slot address (heap form),
   delete it with size capacity + 1; inline form frees nothing.
4. Record reset: save the pointer at record +0x08, then write
   zero to record +0x00 (4 bytes), +0x04 (2 bytes) and +0x08
   (8 bytes).
5. If the saved +0x08 pointer was non-null, delete[] it (the
   binary reaches delete[] through a tail jump; the observable
   effect is identical).

The routine never reads the record past +0x0f, never reads any
object offset other than +0x333 (the gate byte) and +0x360
(whose address, not contents, is passed to the emit call), and
writes nothing besides the record reset above. Its landing-pad
entry at 0x5d51e62 jumps to the cleanup block at 0x5d51d54,
which disposes the temp string and resumes unwinding. The
exception path is modelled for the emit call: a throwing
emit disposes the temp and the exception propagates, with
the record reset not run. A throwing build returns no temp
to dispose.

NOT modelled: what the build or emit callees do with their
arguments, what the object/record denote, or behaviour on
dangling pointers. A null record raises, matching the binary's
unconditional read of record +0x00. A null object raises only
when the record gate byte is non-zero: the object is first read
at 0x5d51da1, after the zero-gate return.
"""

FORMAT_STRING = "[%s:755] Ignoring error %s"
FILE_STRING = "db/db_impl/db_impl.cc"
EMIT_LEVEL = 2
OBJECT_FLAG_OFFSET = 0x333
OBJECT_EMIT_FIELD_OFFSET = 0x360
RECORD_GATE_OFFSET = 0x00
RECORD_POINTER_OFFSET = 0x08
MASK64 = (1 << 64) - 1


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _byte(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return _exact_mask(value, 0xFF)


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
        return "temp+0x10" if self.inline else "heap-buffer"


def _dispose_temp(temp, events):
    # Exact TempString only: a subclass can spell the inline flag
    # or capacity through properties, so the disposal would skip
    # (or invent) the temp free the events report.
    if type(temp) is not TempString or type(temp.inline) is not bool:
        raise ValueError("temp must be an exact TempString")
    if not temp.inline:
        events.append("delete temp pointer size %d"
                      % ((_qword(temp.capacity, "temp capacity") + 1)
                         & MASK64))
    else:
        events.append("temp inline: no free")


def record_reset(obj, record, build, emit, events):
    """Run the pinned behaviour.

    obj: dict with "flag_0x333" (int) and "field_0x360" (opaque).
    record: dict with "byte_0x00" (int) and "ptr_0x08" (opaque/None).
    build: callable(temp_slot, record) -> TempString.
    emit: callable(level, field_addr, fmt, file, temp_ptr).
    events: list the model appends observable steps to, in order.

    Returns "returned" on every normal path; the event list is
    what distinguishes the paths.
    """
    # Only the record is read unconditionally (0x5d51d9c). The object
    # is first read at 0x5d51da1, past the zero-gate return, so a null
    # object is refused there and not here.
    if record is None:
        raise ValueError("null record pointer")
    null_obj = obj is None or (type(obj) is int and obj & MASK64 == 0)
    # Exact obj/record/events only: a dict subclass lying through
    # __getitem__ could spell the gate/object flags or the saved
    # +0x08 pointer, swallow the record zeroing through
    # __setitem__, and a list subclass could swallow the events
    # the reset reports.
    if (not null_obj and type(obj) is not dict) \
            or type(record) is not dict:
        raise ValueError("obj and record must be exact dicts")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    # Every field the routine reads must be present, refused
    # with ValueError before the side effects that depend on
    # it: a missing ptr_0x08 otherwise crashes raw with
    # KeyError only after build, emit and temp disposal have
    # already run, leaving the record unzeroed on a path the
    # binary completes. Fields on an untaken arm stay unread:
    # flag_0x333 is required only once the record gate passes,
    # and ptr_0x08 only on the proceed path.
    if "byte_0x00" not in record:
        raise ValueError("record is missing field byte_0x00")
    if _byte(record["byte_0x00"], "record gate byte") == 0:
        events.append("early-return: record gate byte zero")
        return "returned"
    if null_obj:
        raise ValueError("null object pointer")
    if "flag_0x333" not in obj:
        raise ValueError("obj is missing field flag_0x333")
    events.append("read object flag 0x333")
    if _byte(obj["flag_0x333"], "object flag byte") != 0:
        events.append("early-return: object flag non-zero")
        return "returned"
    # Build/emit are read only on the proceed path: a
    # non-callable must refuse before either runs, while the
    # early-return arms above leave both unread.
    if "ptr_0x08" not in record:
        raise ValueError("record is missing field ptr_0x08")
    if not callable(build) or not callable(emit):
        raise ValueError("build and emit must be callable")
    temp = build("temp-slot", record)
    if type(temp) is not TempString or type(temp.inline) is not bool:
        raise ValueError("build must return an exact TempString")
    events.append("build called")
    try:
        emit(EMIT_LEVEL, "object+0x360", FORMAT_STRING, FILE_STRING,
             temp.pointer)
    except BaseException:
        # Landing pad 0x5d51e62 -> cleanup 0x5d51d54: dispose
        # the temp, then resume unwinding, for every unwind
        # out of emit -- catching only Exception let a
        # KeyboardInterrupt/SystemExit skip the disposal.
        # The record reset below does not run on this path.
        _dispose_temp(temp, events)
        raise
    events.append("emit called")
    _dispose_temp(temp, events)
    old_pointer = record["ptr_0x08"]
    record["byte_0x00"] = 0
    record["word_0x04"] = 0
    record["ptr_0x08"] = 0
    events.append("record zeroed (+0x00 dword, +0x04 word, +0x08 qword)")
    # The saved +0x08 slot is a qword pointer: a plain integer 0
    # (the very value the reset writes there) or a wide spelling
    # wrapping to it is the null the binary tests before delete[],
    # not only None; opaque non-integer tokens stay live.
    if old_pointer is not None and not (
            type(old_pointer) is int
            and old_pointer & MASK64 == 0):
        events.append("delete[] saved +0x08 pointer")
    else:
        events.append("saved +0x08 pointer null: no delete[]")
    return "returned"
