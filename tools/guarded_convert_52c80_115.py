"""Model of node #115 routine 0x5d52c80: guarded element conversion.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes one argument, an owner object pointer in rdi,
and returns one 32-bit value. In order:

1. Acquire: call 0x606ca40 with the member at owner +0x9c8.
   The acquire callee is opaque here; what is pinned is that it
   receives exactly that member, and that the matching release
   call below receives the same member.
2. Select an element pointer P. Load A at owner +0xb50 and E
   at +0xb68, then compare A with the qword at +0xb58:
   - A != [owner +0xb58]: P = qword at (A - 0x18).
   - A == [owner +0xb58]: P = qword at ([E - 8] + 0x200 - 0x18).
3. Convert: call 0x5f03b40 with P. That callee is only 16 bytes
   and is pinned end to end: it loads Q = qword at P and
   returns (Q with its low byte replaced by 1 when the qword
   at Q +0x58 is zero, else 0). The upper bytes of the
   returned eax are NOT cleared: sete writes only %al, so the
   caller receives Q's low 32 bits with the low byte replaced
   by the predicate bit, and returns that value unchanged.
4. Release: call 0x60d52f0 with the same +0x9c8 member. That
   callee calls pthread_mutex_unlock@plt, which is the
   evidence that the +0x9c8 member is a mutex-shaped object.
   The exception path (landing-pad entry at 0x5d52cdc, inside
   the routine FDE range) releases the same member and then
   resumes unwinding via the cleanup block at 0x5d52c70; it is
   modelled for an unwind from the conversion call at 0x5d52cb7.
   The caller has no landing pad for acquisition or selection.
   Missing memory is a model input error, outside C++ unwinding.

The routine writes nothing to the owner object itself: every
write it performs is to its own stack frame. No removal or
mutation of any element is claimed -- the binary shows no
store to the owner or to any element slot, so "pop" is not
claimed for this routine; the converter callee's own effects
beyond the pinned return computation are not pinned either.

NOT modelled: what the owner, the +0x9c8 member, the slots at
+0xb50/+0xb58/+0xb68, or the elements denote; what the
acquire callee (0x606ca40) does internally; the meaning of
the +0x58 field beyond the zero test; or behaviour on dangling
pointers. A null owner raises, matching the binary's
unconditional reads. An out-of-range selection is not given a
binary behaviour: the binary dereferences unchecked, and the
model raises instead.
"""

MUTEX_OFFSET = 0x9C8
SLOT_A_OFFSET = 0xB50
SLOT_B_OFFSET = 0xB58
SLOT_E_OFFSET = 0xB68
PREDICATE_FIELD_OFFSET = 0x58
ACQUIRE_ROUTINE = 0x606CA40
CONVERT_ROUTINE = 0x5F03B40
RELEASE_ROUTINE = 0x60D52F0
CLEANUP_BLOCK = 0x5D52C70
LANDING_PAD = 0x5D52CDC
MASK64 = 0xFFFFFFFFFFFFFFFF

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


class _UnmappedAddress(ValueError):
    """A missing input qword stops the trace at that read."""


def _exact_memory(memory):
    # The memory map is keyed by native addresses: a bool/float
    # key (True, 1.0) hash-equals address 1 and would spell the
    # qword stored there, and a dict subclass can lie through
    # __getitem__ about every qword the reads below fetch.
    if type(memory) is not dict or any(type(key) is not int
                                       for key in memory):
        raise ValueError("memory must be an exact dict with exact "
                         "int address keys")
    # Addresses are qwords: two keys that mask to one
    # address (0x1000 and 0x1000 + 2**64, say) spell one
    # memory qword twice with two values, and the masked
    # reads silently took whichever spelling they looked
    # up. Refuse the duplicate record.
    seen = set()
    for key in memory:
        address = key & MASK64
        if address in seen:
            raise ValueError("two memory keys spell one "
                             "address")
        seen.add(address)
    return memory


def _owner_field(owner, name):
    # A str-subclass key hash-equals the field name without being
    # it, so a plain lookup spells the owner record through a key
    # nobody modelled. The owner dict subclass itself stays
    # readable (the pinned load-order test traces reads through
    # one); only the key must be the exact field name, and a
    # missing/non-exact key keeps the plain lookup's KeyError.
    if not any(type(key) is str and key == name for key in owner):
        raise KeyError(name)
    return owner[name]


def _load(memory, address):
    try:
        return _exact(memory[address], "memory qword") & MASK64
    except KeyError:
        raise _UnmappedAddress("dereference of an unmapped address %#x" % address)


def predicate_value(memory, element_pointer):
    """The pinned 0x5f03b40 computation for one element pointer."""
    # Exact memory only: a dict subclass lying through
    # __getitem__ could spell the target Q or its +0x58 field,
    # so the predicate bit would not be the stored qwords'.
    _exact_memory(memory)
    # The element pointer, the target Q and the +0x58 field are
    # all qwords, so read each at 64-bit width: a field value of
    # 2**64 is the qword 0 (flag set), and bits above bit 63 of
    # Q do not move the +0x58 read.
    target = _load(memory, _exact(element_pointer, "element pointer")
                   & MASK64)
    field = _load(memory, (target + PREDICATE_FIELD_OFFSET) & MASK64)
    flag = 1 if field == 0 else 0
    return ((target & 0xFFFFFFFF) & 0xFFFFFF00) | flag, target


def guarded_convert(owner, memory, events=None):
    """Run the pinned behaviour.

    owner: dict with "mutex_0x9c8" (opaque token), and the
    slot values "slot_0xb50", "slot_0xb58", "slot_0xb68"
    (integers standing for the qwords stored there).
    memory: dict mapping an integer address to the qword
    stored there; element and target slots are looked up here.
    events: optional list receiving ("acquire", mutex),
    ("convert", element_pointer, target) and ("release", mutex)
    in order, so tests can pin the call sequence.

    Returns the 32-bit value described above.
    """
    if owner is None:
        raise ValueError("null owner pointer")
    # Exact memory/events only, refused before the acquire is
    # reported: a dict subclass could spell every qword the
    # selection and predicate read, and a list subclass could
    # swallow the acquire/convert/release trace. The owner
    # itself stays readable through a subclass, as the pinned
    # load-order test reads it through one.
    _exact_memory(memory)
    if events is not None and type(events) is not list:
        raise ValueError("events must be an exact list")
    # The owner record is a dict (a subclass stays readable, per
    # the load-order pin): a list/set/tuple merely containing the
    # field name passes the exact-key scan in _owner_field and
    # then crashes raw with TypeError on the subscript, and a
    # foreign mapping spells the +0x9c8 member and slots through
    # its own __getitem__. Refuse non-dict owners before the
    # acquire is reported.
    if not isinstance(owner, dict):
        raise ValueError("owner must be a dict")
    mutex = _owner_field(owner, "mutex_0x9c8")
    # Read and validate the slot qwords before reporting the
    # acquire, in the pinned load order: a missing/non-exact
    # slot (or an owner read that raises) is a malformed model
    # input, and reporting acquire first left an acquire trace
    # with no matching release for a routine that never ran.
    # The +0xb50/+0xb58/+0xb68 slots hold qwords, so compare
    # and do the address arithmetic at 64-bit width: slot
    # values that differ only above bit 63 are the same qword
    # and take the equal branch.
    first = _exact(_owner_field(owner, "slot_0xb50"), "slot 0xb50") & MASK64
    end = _exact(_owner_field(owner, "slot_0xb68"), "slot 0xb68") & MASK64
    second = _exact(_owner_field(owner, "slot_0xb58"), "slot 0xb58") & MASK64
    if events is not None:
        events.append(("acquire", mutex))
    if first == second:
        first = (_load(memory, (end - 8) & MASK64) + 0x200) & MASK64
    element_pointer = _load(memory, first - 24 & MASK64) & MASK64
    try:
        result, target = predicate_value(memory, element_pointer)
    except _UnmappedAddress:
        raise
    except BaseException:
        # Landing pad 0x5d52cdc -> cleanup 0x5d52c70: release
        # the same +0x9c8 member, then resume unwinding. The pad
        # runs on every unwind, not only Exception subclasses: a
        # KeyboardInterrupt/SystemExit from the conversion left
        # the acquire with no matching release.
        if events is not None:
            events.append(("release", mutex))
        raise
    if events is not None:
        events.append(("convert", element_pointer, target))
        events.append(("release", mutex))
    return result
