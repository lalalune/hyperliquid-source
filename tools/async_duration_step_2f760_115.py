"""Model of node #115 routine 0x5a2f760: one step of an async
value whose pending arm converts an f64 number of seconds into a
Duration-shaped value and asks a predicate about it.

The object the routine operates on (rdi) is laid out as:
  +0x00  f64 seconds input
  +0x08  a 0x70-byte value slot (built on the tag-0 arm)
  +0x78  tag byte: 0 = fresh, 1 = completed, 2 = panicking,
         3 = value ready

Behaviour, following the binary instruction by instruction:

* Tag 0: convert the f64 at +0x00 to (secs, nanos) with the exact
  integer algorithm transcribed in convert_f64_seconds (the same
  algorithm whose panic location record names
  library/core/src/time.rs line 962 column 23; negative inputs take
  the error-kind-0 panic, NaNs and inputs at or above 2**64
  take the error-kind-1 panic, -0.0 converts to (0, 0)). Then
  call the constructor at 0x5cf2150 with (out, secs, nanos,
  &location base/src/lu.rs:75:5), copy the 0x70-byte value into
  +0x08..+0x78, and continue at the predicate step.
* Tag 3: enter the predicate step directly; nothing is converted
  or constructed.
* Predicate step: call 0x5cf2d30 with (obj+0x08, second argument).
  - True: store tag 3 and return the predicate's byte (nonzero).
  - False: decrement the counter behind the pointer at obj+0x10
    (lock decq); only if it reaches zero, call the destructor the
    value's first byte selects (byte 0 -> 0x5ce86d0, nonzero ->
    0x5ce8da0, both with rdi = obj+0x10). Then call the release
    routine 0x5a52490 on obj+0x18, store tag 1 and return 0.
* Tag 1: call the non-returning completion guard 0x1681e60 with
  the static record at 0x64b81c0 (base/src/lu.rs:74:57); it panics
  with "`async fn` resumed after completion".
* Tag 2: call the non-returning panicking guard 0x1681e80 with the
  same record; it panics with "`async fn` resumed after
  panicking". (The completion-guard call follows in the byte
  stream and is unreachable when the first guard does not return.)
* Unwind pads write tag 2 before resuming; one pad first drops the
  value at obj+0x08 through 0x5a423a0, another first releases
  obj+0x18 through 0x5a52490.

Callee bodies (0x5cf2150, 0x5cf2d30, 0x5ce86d0, 0x5ce8da0,
0x5a52490, 0x5a423a0, 0x1680cab) are not modelled; the step model
records their invocations, in order, as effect tuples so tests can
pin the sequence. The model raises on inputs the binary cannot
express (non-integer bit patterns, tag bytes outside
0..3 for the step entry); those guards are model safety
properties, not binary claims. The decoded LSDA assigns a separate
cleanup to predicate and destructor failures. Both guard calls are
outside the protected ranges.
"""

import struct

_MASK64 = (1 << 64) - 1
_NANOS_PER_SEC = 1_000_000_000

CONSTRUCTOR = 0x5CF2150
PREDICATE = 0x5CF2D30
DESTRUCTOR_FOR_FLAG_ZERO = 0x5CE86D0
DESTRUCTOR_FOR_FLAG_NONZERO = 0x5CE8DA0
RELEASE = 0x5A52490

CONVERSION_MESSAGES = {
    0: "cannot convert float seconds to Duration: value is negative",
    1: "cannot convert float seconds to Duration: value is either too big or NaN",
}

GUARD_MESSAGES = {
    1: "`async fn` resumed after completion",
    2: "`async fn` resumed after panicking",
}



def _pinned(name, expected):
    # _MASK64/_NANOS_PER_SEC are the f64-bits width
    # and Duration scale, CONSTRUCTOR/PREDICATE/
    # DESTRUCTOR_*/RELEASE the callee addresses and
    # CONVERSION/GUARD_MESSAGES the panic texts:
    # rebound, bits truncated, nanos scaled wrong, an
    # effect spelled callee 0, or a panic lost its text.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

class ConversionPanic(Exception):
    """The conversion arm's non-returning panic; kind is the
    error-kind byte (0 = negative, 1 = too large or NaN) whose
    Display text is CONVERSION_MESSAGES[kind]."""

    def __init__(self, kind):
        # kind is the error-kind byte: True aliased kind 1 through
        # hash/equality and an out-of-range kind crashed raw with
        # KeyError instead of refusing the unmodelled panic.
        _pinned('CONVERSION_MESSAGES', {0: 'cannot convert float seconds to Duration: value is negative', 1: 'cannot convert float seconds to Duration: value is either too big or NaN'})
        if type(kind) is not int or kind not in CONVERSION_MESSAGES:
            raise ValueError("conversion panic kind must be an exact modelled kind")
        super().__init__(CONVERSION_MESSAGES[kind])
        self.kind = kind
        self.message = CONVERSION_MESSAGES[kind]


class GuardPanic(Exception):
    """A resume guard's non-returning panic for tags 1 and 2."""

    def __init__(self, tag):
        _pinned('GUARD_MESSAGES', {1: '`async fn` resumed after completion', 2: '`async fn` resumed after panicking'})
        if type(tag) is not int or tag not in GUARD_MESSAGES:
            raise ValueError("guard panic tag must be an exact modelled tag")
        super().__init__(GUARD_MESSAGES[tag])
        self.tag = tag
        self.message = GUARD_MESSAGES[tag]


def _check_bits(bits):
    _pinned('_MASK64', 18446744073709551615)
    if type(bits) is not int:
        raise TypeError("bits must be an int")
    # The f64 at +0x00 is one qword: read its bit pattern at
    # native 64-bit width. Base-type masking bypasses a subclass's
    # __and__ while retaining its stored integer value.
    return int.__and__(bits, _MASK64)


def convert_f64_seconds(bits):
    """Convert the f64 whose IEEE-754 bits are ``bits`` to a
    (secs, nanos) pair, transcribing the binary's integer
    algorithm band by band. Raises ConversionPanic for the two
    panic arms."""
    _pinned('_NANOS_PER_SEC', 1000000000)
    bits = _check_bits(bits)
    value = struct.unpack("<d", struct.pack("<Q", bits))[0]
    # UCOMISD sets CF and ZF on unordered input. JA requires both
    # clear, so a NaN reaches the exponent test with its original bits.
    if 0.0 > value:
        raise ConversionPanic(0)
    exponent = (bits >> 52) & 0x7FF
    if exponent < 0x3E0:
        # value < 2**-31 (including +0.0, -0.0 and subnormals)
        return (0, 0)
    mantissa = (bits & 0xFFFFFFFFFFFFF) + 0xFFFFFFFFFFFFF + 1
    if exponent >= 0x43F:
        # value >= 2**64, +inf or NaN
        raise ConversionPanic(1)
    if exponent >= 0x433:
        # 2**52 <= value < 2**64: already an integer
        shift = ((exponent & 0xFF) + 0xCD) & 0xFF
        return ((mantissa << (shift & 63)) & _MASK64, 0)
    if exponent >= 0x3FF:
        # 1 <= value < 2**52
        exponent_delta = (exponent - 0x3FF) & 0xFFFFFFFF
        low_byte = (0x33 - (exponent & 0xFF)) & 0xFF
        secs = mantissa >> (low_byte & 63)
        rax = (bits << (exponent_delta & 63)) & _MASK64
        rax &= 0xFFFFFFFFFFFFF
        product = rax * _NANOS_PER_SEC
        rax_lo = product & _MASK64
        high = product >> 64
        nanos = ((rax_lo >> 52)
                 | (((high & 0xFFFFFFFF) << 12) & 0xFFFFFFFF)) & 0xFFFFFFFF
        round_bit = 0
        if (rax_lo >> 51) & 1:
            masked = rax_lo & 0x000FFFFFFFFFFE00
            flag = 1 if masked != 0x8000000000000 else 0
            flag |= nanos & 0xFF
            round_bit = flag & 1
        nanos = (nanos + round_bit) & 0xFFFFFFFF
        carry = 0
        if nanos == _NANOS_PER_SEC:
            carry, nanos = 1, 0
        return (secs + carry, nanos)
    # 2**-31 <= value < 1
    cl = ((exponent & 0xFF) + 0x2D) & 0xFF
    count = cl & 63
    high = (mantissa >> (64 - count)) if count else 0
    low = (mantissa << count) & _MASK64
    if cl & 0x40:
        high, low = low, 0
    product = low * _NANOS_PER_SEC
    rax_lo = product & _MASK64
    combined = ((product >> 64) + ((high * _NANOS_PER_SEC) & _MASK64)) & _MASK64
    nanos_candidate = combined >> 32
    round_bit = 0
    if combined & 0x80000000:
        masked = rax_lo & 0xFFFFFFFFFFFFFE00
        merged = ((0x80000000 ^ (combined & 0xFFFFFFFF)) | masked) & _MASK64
        flag = 1 if merged != 0 else 0
        flag |= nanos_candidate & 0xFF
        round_bit = flag & 1
    nanos = ((nanos_candidate & 0xFFFFFFFF) + round_bit) & 0xFFFFFFFF
    secs = 0
    if nanos == _NANOS_PER_SEC:
        secs, nanos = 1, 0
    return (secs, nanos)


def _byte(value, field):
    if type(value) is not int:
        raise ValueError(f"{field} must be an integer byte")
    # Read the stored integer's low byte without dispatching to a
    # subclass's __and__.
    return int.__and__(value, 0xFF)


def _tag(value):
    tag = _byte(value, "tag")
    if tag > 3:
        raise ValueError("tag outside the modelled 0..3 range")
    return tag


class CleanupPanic(Exception):
    """A second failure during cleanup reaches 0x1680cab."""


class StepObject:
    """Tag at +0x78, f64 at +0x00 and destructor selector at +0x08."""

    def __init__(self, tag, f64_bits=0, value_flag=0):
        self.tag = _tag(tag)
        self.f64_bits = _check_bits(f64_bits)
        self.value_flag = _byte(value_flag, "value flag")


def _field(obj, name):
    # A modelled field deleted after construction is a malformed
    # spelling like any other: refuse with ValueError instead of
    # crashing raw with AttributeError on the reads below.
    # Only an exact str key in the instance dict is the stored
    # field: membership plus subscript also found a str-subclass
    # key hash-equal to tag/f64_bits/value_flag, so the tag arm,
    # the f64 conversion input, and the value byte selecting the
    # destructor callee were read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("StepObject is missing field %r" % (name,))


def step(obj, predicate_result, counter_reaches_zero=True,
         constructed_flag=0, *, on_call=None):
    """Run one step, returning the predicate result and ordered effects.

    The supplied predicate and counter outcomes stand in for the external
    calls and atomic decrement. The optional on_call callback receives
    each call tuple and may raise to exercise its landing pad.
    """
    # Exact StepObject only, before any field is read: a
    # subclass spells tag/f64_bits/value_flag through properties
    # and can drop the tag/value_flag stores, reporting a step
    # that never landed.
    if type(obj) is not StepObject:
        raise ValueError("obj must be an exact StepObject")
    tag = _tag(_field(obj, "tag"))
    if tag in (1, 2):
        raise GuardPanic(tag)
    # The predicate outcome is a bool: "false"/[0]/2 spelled it
    # through truthiness and took the completed arm.
    if type(predicate_result) is not bool:
        raise ValueError("predicate_result must be an exact bool")
    # on_call stands in for the callee invocations below: a
    # non-callable spelling is not a callee failure, so refuse
    # it before any effect instead of letting its TypeError be
    # caught as one, run the cleanup arm, and poison the tag.
    if on_call is not None and not callable(on_call):
        raise ValueError("on_call is not callable")
    if not predicate_result:
        # The counter outcome and (on the tag-3 arm, where nothing
        # overwrites it) the value_flag selector are read only on
        # this arm, but both are known before any effect runs:
        # refuse a malformed spelling here instead of after the
        # construct/predicate calls have already been recorded
        # (and the constructed flag stored). On the predicate-true
        # arm both stay unread, as before. The selector is re-read
        # below, so a callback store still selects the destructor.
        if type(counter_reaches_zero) is not bool:
            raise ValueError("counter_reaches_zero must be an exact bool")
        if tag == 3:
            _byte(_field(obj, "value_flag"), "value flag")
    effects = []

    def call(event, cleanup=None):
        effects.append(event)
        if on_call is None:
            return
        try:
            on_call(event)
        except Exception:
            if cleanup is not None:
                try:
                    on_call(cleanup)
                except Exception as second:
                    # The action-1 pads enter the non-returning helper
                    # before either unwind tag store.
                    raise CleanupPanic(0x1680CAB) from second
            unwind_poisons_tag(obj)
            raise

    if tag == 0:
        try:
            secs, nanos = convert_f64_seconds(_field(obj, "f64_bits"))
        except ConversionPanic:
            unwind_poisons_tag(obj)
            raise
        # Refuse a malformed constructed flag before the
        # constructor effect is recorded, not after it.
        constructed = _byte(constructed_flag, "constructed flag")
        _pinned('CONSTRUCTOR', 97460560)
        call(("construct", CONSTRUCTOR, secs, nanos))
        obj.value_flag = constructed
    _pinned('PREDICATE', 97463600)
    call(("predicate", PREDICATE), ("drop", 0x5A423A0))
    if predicate_result:
        obj.tag = 3
        return (True, effects)
    selector = _byte(_field(obj, "value_flag"), "value flag")
    effects.append(("decq",))
    if counter_reaches_zero:
        _pinned('DESTRUCTOR_FOR_FLAG_ZERO', 97421008)
        _pinned('DESTRUCTOR_FOR_FLAG_NONZERO', 97422752)
        _pinned('RELEASE', 94708880)
        destructor = DESTRUCTOR_FOR_FLAG_NONZERO if selector else DESTRUCTOR_FOR_FLAG_ZERO
        call(("destroy", destructor), ("release", RELEASE))
    _pinned('RELEASE', 94708880)
    call(("release", RELEASE))
    obj.tag = 1
    return (False, effects)


def unwind_poisons_tag(obj):
    """The landing pads' common literal effect: the tag byte is
    overwritten with 2 before the unwind resumes."""
    if type(obj) is not StepObject:
        raise ValueError("obj must be an exact StepObject")
    obj.tag = 2
    return obj.tag
