"""Node #115 element-rate pass.

Maps RE-001 window 0x5f6b660 (181 bytes) from the digest-verified
node #115 binary (work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Object layout (all offsets are from the object base; values are
unsigned 64-bit unless noted):

  +0xfa0  divisor: when zero, the rate is zero and no division runs.
  +0xf98  first dividend part.
  +0xf90  second part, added to +0xf98 for the final divisor only.
  +0xf88  multiplier.
  +0x10   signed 32-bit group count.
  +0xa98  group array base: 24-byte entries (begin, end, third qword
         never read); each group holds element pointers 8 bytes apart.

An element carries the qwords read at element+0x10 (base), +0x80
(threshold), +0x88 (high), +0xa0 (low), +0xa8 (addend), and the
qword at element+0x78, which is both the already-processed flag and
the output field.

Rate rule, stated literally (note the dividend of the first division
carefully: it is +0xf98 alone, NOT +0xf98 + +0xf90):

  if +0xfa0 == 0: rate = 0
  else: rate = (((+0xf98 // +0xfa0) * +0xf88) mod 2**64)
             // ((+0xf98 + +0xf90) mod 2**64)

  The additions and the multiplication wrap at 64 bits; both
  divisions are unsigned. When +0xfa0 != 0 and (+0xf98 + +0xf90) wraps
  to zero, the second division traps in the native code; the model
  raises ElementRatePassError for that input instead.

  The rate is computed BEFORE the group-count check, exactly as the
  native code orders the two blocks, so the trap above fires even
  when the group count is non-positive.

Pass rule, stated literally:

  If the signed 32-bit group count is <= 0, return without touching
  any element. Otherwise walk groups 0..count-1 in order; an empty
  group (begin == end) contributes nothing. For each element pointer
  in a group, in order: if the element's +0x78 field is nonzero, skip
  the element entirely. Otherwise:

    delta2 = (2 * ((element+0x88 - element+0xa0) mod 2**64)) mod 2**64
    if delta2 < element+0x80 (unsigned): result = element+0x10
    else: result = element+0x10
                   + (2 * (((delta2 - element+0x80) * rate) mod 2**64))
                     mod 2**64
    element+0x78 = (result + element+0xa8) mod 2**64

  All additions, subtractions and multiplications wrap at 64 bits.
  The pass is idempotent: a second run recomputes the same +0x78
  values from inputs the first run never changes (except for an
  element whose computed +0x78 is exactly zero, which the second run
  processes again and sets to the same zero).

A null element, a missing element field, or fewer supplied groups
than the count are model guard errors, not native behaviors: the
native code reads those locations without a check. Fields are read
only on the arms that read them natively: the +0xfa0 zero arm reads
no other rate field, and the non-positive-count arm reads no group,
so a field missing or malformed on an unread arm cannot refuse the
pass. A field that is read must be an exact integer, refused with
ElementRatePassError instead of aliasing a qword value or crashing
with a bare TypeError, and every element the pass will process is
validated before any +0x78 write, so a guard refusal cannot leave
a half-applied pass.
"""

MASK64 = (1 << 64) - 1


class ElementRatePassError(ValueError):
    """Guard error for inputs the native code would read unchecked,
    plus the native divide-by-zero trap on a zero final divisor."""


def _exact_int(value, field):
    # Fields are qword/dword values: a bool or non-integer must not
    # alias one (True as 1, 1.0 crashing on the mask), so refuse it
    # with the model's guard error at the read point.
    if type(value) is not int:
        raise ElementRatePassError(
            "%s is not an exact integer" % field)
    return value


def _u64(value, field="value"):
    return _exact_int(value, field) & MASK64


def _signed32(value, field="count"):
    value = _exact_int(value, field) & 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def _pinned(name, expected):
    # MASK64 is the 64-bit width every rate field
    # (+0xf88/+0xf90/+0xf98/+0xfa0), element qword and the wrapping
    # dividend sum are read at: rebound or deleted, fields differing
    # only above the rebound width truncated, the +0xf98 + +0xf90 total
    # wrapped early (including a spurious divide-by-zero trap), and the
    # stored rate differed from the binary.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK64', 0xffffffffffffffff)

def compute_rate(f88, f90, f98, fa0):
    """The rate from the four object fields, in native order."""
    # +0xfa0 gates the rate block: on the zero arm the rate is 0
    # and +0xf88/+0xf90/+0xf98 are never read, so they are not
    # validated (or required) there either.
    _pinned_constants()
    fa0 = _u64(fa0, "+0xfa0")
    if fa0 == 0:
        return 0
    f98 = _u64(f98, "+0xf98")
    f90 = _u64(f90, "+0xf90")
    f88 = _u64(f88, "+0xf88")
    total = (f98 + f90) & MASK64
    if total == 0:
        raise ElementRatePassError(
            "native divide-by-zero: +0xf98 + +0xf90 wraps to zero")
    return (((f98 // fa0) * f88) & MASK64) // total


def make_element(e10=0, e80=0, e88=0, ea0=0, ea8=0, e78=0):
    """Build an element dict in the layout above."""
    _pinned_constants()
    return {
        "e10": _u64(e10, "+0x10"),
        "e80": _u64(e80, "+0x80"),
        "e88": _u64(e88, "+0x88"),
        "ea0": _u64(ea0, "+0xa0"),
        "ea8": _u64(ea8, "+0xa8"),
        "e78": _u64(e78, "+0x78"),
    }


def make_obj(f88=0, f90=0, f98=0, fa0=0, count=0, groups=None):
    """Build an object dict in the layout above."""
    # Exact list/tuple only, as apply_element_rate_pass requires:
    # list(groups) alone laundered a str/dict/set/bytes/generator
    # or list subclass into an exact list, bypassing that guard.
    _pinned_constants()
    if groups is not None and type(groups) not in (list, tuple):
        raise ElementRatePassError("groups is not a sequence of groups")
    return {
        "f88": _u64(f88, "+0xf88"),
        "f90": _u64(f90, "+0xf90"),
        "f98": _u64(f98, "+0xf98"),
        "fa0": _u64(fa0, "+0xfa0"),
        "count": _exact_int(count, "count"),
        "groups": list(groups) if groups is not None else [],
    }


def _exact_keys(value, allowed, what):
    if any(type(key) is not str for key in value) or not (
            set(value) <= allowed):
        raise ElementRatePassError(
            "%s carries undocumented keys" % what)


def _element_value(element, field):
    # Exact dict only: a dict subclass can lie through
    # __getitem__ about the qword fields read and swallow the
    # +0x78 store through __setitem__, so the pass would report
    # a rate for an element it never actually updated.
    if type(element) is not dict or field not in element:
        raise ElementRatePassError("missing element field: %s" % field)
    _exact_keys(element,
                {"e10", "e80", "e88", "ea0", "ea8", "e78"}, "element")
    return _u64(element[field], field)


def _obj_field(obj, field):
    # Exact dict only, as for elements: a subclass __getitem__
    # can feed the pass rate/count/groups values it never held.
    if type(obj) is not dict or field not in obj:
        raise ElementRatePassError("missing object field: %s" % field)
    _exact_keys(obj,
                {"f88", "f90", "f98", "fa0", "count", "groups"}, "object")
    return obj[field]


def apply_element_rate_pass(obj):
    """Run the pass over obj's groups in place; return the rate."""
    # Native order: the rate block runs before the count check, and
    # +0xfa0 gates the other rate fields, so a missing or malformed
    # rate field can only refuse the pass on the arm that reads it.
    # The divide-by-zero trap therefore fires before any count or
    # group guard, exactly as in the native ordering.
    _pinned_constants()
    fa0 = _u64(_obj_field(obj, "fa0"), "+0xfa0")
    if fa0 == 0:
        rate = 0
    else:
        rate = compute_rate(_obj_field(obj, "f88"),
                            _obj_field(obj, "f90"),
                            _obj_field(obj, "f98"), fa0)
    count = _signed32(_obj_field(obj, "count"))
    if count <= 0:
        # The group array at +0xa98 is read only by the loop below,
        # so the groups field is not required on this arm.
        return rate
    groups = _obj_field(obj, "groups")
    if type(groups) not in (list, tuple):
        raise ElementRatePassError("groups is not a sequence of groups")
    if len(groups) < count:
        raise ElementRatePassError(
            "fewer supplied groups (%d) than count (%d)"
            % (len(groups), count))
    # Validate every element the pass will process before writing
    # any +0x78, so a guard refusal cannot leave a half-applied
    # pass. An element whose +0x78 is nonzero is skipped by the
    # native loop, so its other fields stay unread here too.
    pending = []
    for group in groups[:count]:
        if type(group) not in (list, tuple):
            raise ElementRatePassError(
                "group is not an element sequence")
        for element in group:
            if _element_value(element, "e78") != 0:
                continue
            pending.append((element,
                            _element_value(element, "e10"),
                            _element_value(element, "e80"),
                            _element_value(element, "e88"),
                            _element_value(element, "ea0"),
                            _element_value(element, "ea8")))
    for element, e10, e80, e88, ea0, ea8 in pending:
        delta2 = (2 * ((e88 - ea0) & MASK64)) & MASK64
        if delta2 < e80:
            result = e10
        else:
            scaled = ((delta2 - e80) * rate) & MASK64
            result = (e10 + (2 * scaled)) & MASK64
        element["e78"] = (result + ea8) & MASK64
    return rate
