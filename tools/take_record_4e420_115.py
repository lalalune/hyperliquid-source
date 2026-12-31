#!/usr/bin/env python3
"""Model of node #115 routine 0x5d4e420: take slot record.

The routine takes an out record (rdi) and a source object (rsi) and
moves the source's +0x650 slot record into the out record, guarded by
an acquire/release pair on the source's +0x658 field. When the slot is
empty it reports "No trace file to close" and moves the report
callee's record into the out record instead. Callees are injectable
so the model can be tested without the target binary; only argument
lists, call order and the field moves are pinned.

Out record layout, exactly as in the binary: a 32-bit value at +0x00,
a 16-bit flags field at +0x04, and a pointer at +0x08. The source
slot object is 56 (0x38) bytes when deleted.

Order, exactly as in the binary:
  1. acquire(source + 0x658)
  2. out = {0, 0, None} (a pre-filled out pointer is dropped here,
     with no delete call: the init overwrites it before the move's
     old-pointer check runs)
  3a. slot non-null: fill a temp record from the slot object, move
      the temp into out field by field (temp zeroed as it is moved),
      delete a live old out pointer seen after fill, then reload and clear
      source + 0x650. Destroy and delete the reload only if non-null.
  3b. slot null: construct an IOError (code 5, primary message and
      empty detail) in a temp record. Move it into out via 0x5d49b10,
      check the moved-from pointer and leave source + 0x650 alone.
  4. release(source + 0x658) and return the out pointer.

Fill and report exceptions model an unwind into the landing pad.
It deletes a live out pointer, releases the guard and resumes the
exception. Cleanup hooks are assumed to return normally.
"""

import numbers

REPORT_MESSAGE = "No trace file to close"
REPORT_MESSAGE_LENGTH = 22
# EndTrace passes two length-delimited slices to Status at 0x5d4e563.
# The second is (0x4376fd, 0). No bytes are read through that pointer.
REPORT_DETAIL = ""
REPORT_CODE = 5  # ESI. Subcode (EDX) and severity (R9D) are zero.
SLOT_DELETE_SIZE = 0x38
# Native field widths: value is the dword at +0x00, flags the word
# at +0x04. Every copy of the record reads exactly those widths
# (manual move: mov 0x20(%rsp),%eax / movzwl 0x24(%rsp),%eax at
# 0x5d4e481/0x5d4e493; helper: six movzbl byte copies), so bits
# above them never reach the destination record.
VALUE_MASK = 0xFFFFFFFF
FLAGS_MASK = 0xFFFF
MASK64 = (1 << 64) - 1


def _is_null_pointer(value):
    # The +0x650 slot and the record +0x08 field are qword
    # pointers: a plain integer 0 (or 2**64 wrapping to it) is
    # the null the binary tests for, exactly like None. Opaque
    # tokens stay live. A bool/float/complex spelling is not
    # that qword (False and 0.0 took the live-slot path and
    # were destroyed/deleted), and an int/str subclass spells
    # the pointer through its own __and__/__eq__. Decimal and
    # Fraction spellings register as numbers.Number too:
    # Decimal(0)/Fraction(0) compare equal to the null qword
    # yet slipped past the float/complex list as a live slot.
    if type(value) not in (int, str) \
            and isinstance(value, (str, numbers.Number)):
        raise ModelError("pointer is not an exact qword or token")
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


class ModelError(ValueError):
    """Raised on null or malformed model inputs (stated openly)."""


def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: direct attribute lookup also found a str-subclass
    # key hash-equal to value/flags/pointer/slot/guard, and a
    # deleted field crashed raw with AttributeError instead of
    # refusing like every other malformed spelling.
    state = object.__getattribute__(obj, "__dict__") \
        if hasattr(obj, "__dict__") else None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ModelError("%s is missing field %s"
                     % (type(obj).__name__, name))


class Record:
    """One (value, flags, pointer) record: +0x00 u32, +0x04 u16, +0x08 ptr."""

    def __init__(self, value=0, flags=0, pointer=None):
        self.value = _exact(value, "value") & VALUE_MASK
        self.flags = _exact(flags, "flags") & FLAGS_MASK
        self.pointer = pointer

    def zero(self):
        if type(self) is not Record:
            raise ModelError("record must be an exact Record")
        self.value = 0
        self.flags = 0
        self.pointer = None


class Source:
    """The source object: a +0x650 slot object (or None) and a guard."""

    def __init__(self, slot=None, guard="source+0x658"):
        self.slot = slot
        self.guard = guard


def move_assign(dest, src, delete_array):
    """The 0x5d49b10 helper, exactly as its body reads.

    If dest is src, return at once (self-move guard). Otherwise copy
    the six bytes (value + flags) zeroing the source bytes, move the
    +0x08 pointer zeroing the source's, and delete the destination's
    old +0x08 pointer with delete[] when it is non-null.
    """
    # Exact records only, before any store: a Record subclass
    # spells value/flags/pointer and can drop the dest/src
    # stores, reporting a move that never landed. A non-callable
    # delete_array is refused before the move when the old
    # pointer actually reaches it; a null old pointer never
    # reads it.
    if type(dest) is not Record or type(src) is not Record:
        raise ModelError("dest/src must be exact Records")
    if dest is src:
        return
    value = _exact(_field(src, "value"), "value") & VALUE_MASK
    flags = _exact(_field(src, "flags"), "flags") & FLAGS_MASK
    # The moved +0x08 pointer is read here even when the old
    # pointer is null and delete_array is never reached.
    src_pointer = _field(src, "pointer")
    _is_null_pointer(src_pointer)
    old_pointer = _field(dest, "pointer")
    if not _is_null_pointer(old_pointer) and not callable(delete_array):
        raise ModelError("delete_array must be callable")
    # Six movzbl byte copies: only the dword + word survive.
    dest.value = value
    dest.flags = flags
    dest.pointer = src_pointer
    src.value = 0
    src.flags = 0
    src.pointer = None
    if not _is_null_pointer(old_pointer):
        delete_array(old_pointer)


def _run_impl(out, source, acquire, release, fill, destroy,
        delete_object, report, delete_array, _guard_state):
    """Run the take, returning the out record."""
    # None-only model guard: the target has no out/source null test.
    if out is None or source is None:
        raise ModelError("null out or source")
    # Exact out/source and callable callees, refused before the
    # acquire: a Record/Source subclass spells the fields and
    # can drop the out/slot stores, and a non-callable callee
    # crashed raw mid-take (a non-callable release/delete_array
    # inside the landing pad masked the protected call's error).
    if type(out) is not Record or type(source) is not Source:
        raise ModelError("out/source must be exact shapes")
    for name, callee in (("acquire", acquire), ("release", release),
                         ("fill", fill), ("destroy", destroy),
                         ("delete_object", delete_object),
                         ("report", report),
                         ("delete_array", delete_array)):
        if not callable(callee):
            raise ModelError("%s must be callable" % name)
    # A malformed slot spelling is refused before the acquire,
    # like the exact shapes above; the pre-filled out pointer
    # is dropped unread by the init and stays unchecked.
    _is_null_pointer(_field(source, "slot"))
    guard = _field(source, "guard")
    _guard_state["guard"] = guard
    acquire(guard)
    _guard_state["acquired"] = True
    out.value = 0
    out.flags = 0
    slot = _field(source, "slot")
    out.pointer = None
    taking = not _is_null_pointer(slot)
    temp = Record()
    # Only the fill and report call sites have the 0x5d4e590 landing pad.
    try:
        if taking:
            fill(temp, slot)
        else:
            report(temp, REPORT_CODE, REPORT_MESSAGE, REPORT_DETAIL)
    except BaseException:
        # The 0x5d4e590 landing pad deletes a live out pointer,
        # releases the guard and resumes for every unwind out
        # of fill/report -- catching only Exception let a
        # KeyboardInterrupt/SystemExit skip both.
        # 0x5d4e3ea reads the current out pointer and releases via r12.
        # A malformed pointer spelling set by the failing callee
        # is not deleted and must not mask the resumed exception
        # or skip the release.
        try:
            pointer = _field(out, "pointer")
            live = not _is_null_pointer(pointer)
        except ModelError:
            pointer = None
            live = False
        if live:
            delete_array(pointer)
        _guard_state["released"] = True
        release(guard)
        raise
    # The temp +0x08 pointer is moved into out on both paths.
    _is_null_pointer(_field(temp, "pointer"))
    if taking:
        # mov 0x20(%rsp),%eax / movzwl 0x24(%rsp),%eax, then
        # mov %eax,(%rbx) / mov %ax,0x4(%rbx): dword + word only.
        value = _exact(_field(temp, "value"), "value") & VALUE_MASK
        old_pointer = _field(out, "pointer")  # 0x5d4e485, after fill
        # Refuse a malformed old-pointer spelling before any
        # store into out, not after the move has landed.
        old_live = not _is_null_pointer(old_pointer)
        flags = _exact(_field(temp, "flags"), "flags") & FLAGS_MASK
        temp.value = 0
        out.value = value
        out.flags = flags
        temp.flags = 0
        pointer = _field(temp, "pointer")
        temp.pointer = None
        out.pointer = pointer
        if old_live:
            delete_array(old_pointer)
            if not _is_null_pointer(_field(temp, "pointer")):
                delete_array(_field(temp, "pointer"))
        # 0x5d4e4ce reloads r13 after all calls, then clears even a null slot.
        taken = _field(source, "slot")
        source.slot = None
        if not _is_null_pointer(taken):
            destroy(taken)
            delete_object(taken, SLOT_DELETE_SIZE)
    else:
        move_assign(out, temp, delete_array)
        if not _is_null_pointer(_field(temp, "pointer")):
            delete_array(_field(temp, "pointer"))
    _guard_state["released"] = True
    release(guard)
    return out


def run(out, source, acquire, release, fill, destroy, delete_object,
        report, delete_array):
    # The guard acquired at the start is released on every
    # exit: a throwing destroy/delete_object/delete_array
    # after the fill used to unwind past the release,
    # leaking the guard the acquire took. The landing-pad
    # path already released, so release exactly once.
    state = {"acquired": False, "released": False, "guard": None}
    try:
        return _run_impl(out, source, acquire, release, fill,
                         destroy, delete_object, report,
                         delete_array, state)
    except BaseException:
        if state["acquired"] and not state["released"]:
            state["released"] = True
            release(state["guard"])
        raise
