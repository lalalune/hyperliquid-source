"""Python model of node #115 routine 0x5d55a20 (RE-001 work item).

The routine destroys the embedded object whose vptr lives at
object +0x10. It first compares the embedded object's vtable slot 0
against the derived complete destructor 0x5d55970 (the qword stored
at 0x64ed3f0): on a mismatch it tail-jumps to that slot-0 function
with the original object pointer; on a match it destroys the
embedded object inline — the derived destructor's steps applied to
the subobject at +0x10 — and tail-jumps to the base destructor
0x5fe70b0 with the subobject pointer.

The model follows the disassembly literally: every conditional
release, vptr write and tail jump below is a line in the
whole-function excerpt research/work-items/RE-001-wrapper-destructor-55a20-115/
main.txt. The release helper 0x5d350c0 is recorded by its contract
from the RE-001 three-release packet (null-skipped by the caller);
its internal body is not pinned here.

Arguments (System V): rdi = object.

Inline path, in order:
  [object +0x10] := 0x64d08a8 (derived table)
  release [object +0x48] via the helper when non-null
  [object +0x10] := 0x64cf200 (middle table)
  release [object +0x38] via the helper when non-null
  tail-jump to 0x5fe70b0 with rdi = object +0x10

The subobject's +0x38 field is object +0x48 and its +0x28 field is
object +0x38, which is why the inline path is exactly the derived
destructor (0x5d55970) applied at +0x10.
"""


def _getattr_strict(value, name, *args):
    """getattr(value, name[, default]) refusing an empty computed name.

    A computed attribute name that silently collapsed to "" never
    identifies a real attribute: getattr(obj, "", default) returns
    the default, indistinguishable from a legitimately missing
    attribute, so a stripped field name or empty marker is masked
    as "absent" and surfaces far downstream. Reject an empty str
    name; every other call delegates unchanged, including the
    optional default.
    """
    if isinstance(name, str) and not name:
        raise ValueError("getattr name is empty; refusing silent default on %r" % (value,))
    return getattr(value, name, *args)


DERIVED_DESTRUCTOR = 0x5D55970
DERIVED_TABLE = 0x64D08A8
MIDDLE_TABLE = 0x64CF200
GUARD_STORAGE = 0x64ED3F0
VTABLE_SLOT = 0x64C9840
MASK64 = (1 << 64) - 1


def _field(obj, name):
    # A deleted modelled field crashed raw with AttributeError
    # instead of refusing like every other malformed spelling.
    try:
        return _getattr_strict(obj, name)
    except AttributeError:
        raise ValueError("%s is missing field %r"
                         % (type(obj).__name__, name)) from None


def _is_derived(slot0):
    # Slot 0 is a qword function pointer compared against the qword at
    # 0x64ed3f0, so only its low 64 bits participate.
    if type(slot0) is not int:
        raise ValueError("slot0 is not a qword: %r" % (slot0,))
    return slot0 & MASK64 == DERIVED_DESTRUCTOR


def _non_null(field):
    # The release arms test the field qword against null; a field
    # spelled 0 (or wrapping to 0 at qword width) is null, exactly
    # like the None token, and must skip the release helper.
    if isinstance(field, bool) or isinstance(field, float) or (
            isinstance(field, int) and type(field) is not int):
        raise ValueError("field is not a pointer value: %r" % (field,))
    if field is None:
        return False
    return not (type(field) is int and field & MASK64 == 0)


class Subobject:
    """The embedded object at wrapper +0x10.

    slot0 is the embedded object's vtable slot-0 function value;
    field_48 and field_38 are the wrapper-relative pointers the
    inline path releases (subobject +0x38 and +0x28).
    """

    def __init__(self, slot0, field_48=None, field_38=None):
        self.slot0 = slot0
        self.field_48 = field_48
        self.field_38 = field_38
        self.vptr = None


class Wrapper:
    """The object passed in rdi; sub is the embedded object."""

    def __init__(self, sub):
        self.sub = sub
        self.released = []
        self.base_called_with = None
        self.dispatched_with = None


def destroy(wrapper, dispatch_fn):
    """Run the routine. Returns "dispatched" or "inlined".

    dispatch_fn is called with the wrapper itself (rdi unchanged)
    on the fallback path; it stands for the indirect tail jump to
    the embedded object's slot-0 function.
    """
    # Exact Wrapper/Subobject only: a subclass lying through
    # properties could spell the slot-0 value or the released
    # fields, or swallow the vptr writes the inline path
    # reports; a list subclass could swallow a release record.
    if type(wrapper) is not Wrapper:
        raise ValueError("wrapper must be an exact Wrapper")
    sub = _field(wrapper, "sub")
    if type(sub) is not Subobject:
        raise ValueError("sub must be an exact Subobject")
    if not _is_derived(_field(sub, "slot0")):
        # A deleted dispatched_with was silently recreated after
        # the dispatch ran, instead of refusing before any effect
        # like every other deleted modelled field.
        _field(wrapper, "dispatched_with")
        if not callable(dispatch_fn):
            raise ValueError("dispatch_fn is not callable: %r"
                             % (dispatch_fn,))
        dispatch_fn(wrapper)
        wrapper.dispatched_with = wrapper
        return "dispatched"
    released = _field(wrapper, "released")
    if type(released) is not list:
        raise ValueError("released must be an exact list")
    # Deleted vptr/base_called_with were silently recreated by the
    # writes below; refuse before any vptr write or release.
    _field(sub, "vptr")
    _field(wrapper, "base_called_with")
    field_48 = _field(sub, "field_48")
    field_38 = _field(sub, "field_38")
    release_48 = _non_null(field_48)
    release_38 = _non_null(field_38)
    sub.vptr = DERIVED_TABLE
    if release_48:
        # The released fields are qword pointers: a wide or
        # negative spelling releases the same low-64-bit
        # pointer the null test above read, not the raw
        # Python integer. Opaque tokens pass through.
        released.append(field_48 & MASK64
                        if type(field_48) is int else field_48)
    sub.vptr = MIDDLE_TABLE
    if release_38:
        released.append(field_38 & MASK64
                        if type(field_38) is int else field_38)
    wrapper.base_called_with = sub
    return "inlined"
