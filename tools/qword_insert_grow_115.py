"""Node #115 vector realloc-insert 0x5d9ee20 (RE-001).

Maps the whole 389-byte helper from the digest-verified node #115
binary (work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The helper is std::vector::_M_realloc_insert: it inserts one qword
element at a position and always reallocates a fresh buffer. Callers
invoke it on their full path (end == capacity end); the helper itself
never reads the capacity field.

Container layout: begin at +0x00, end at +0x08, capacity end at +0x10,
8-byte elements. Arguments: rdi = container, rsi = insert position,
rdx = pointer to the qword value to insert (the stored value is the
qword loaded from that address, not the address itself).

Capacity rule, stated literally from the native code:

  * size = (end - begin) >> 3 (arithmetic shift).
  * size == 0x0fffffffffffffff -> __throw_length_error, noreturn.
  * empty (end == begin): new capacity 1 element.
  * otherwise: new capacity min(2 * size, 0x0fffffffffffffff).
  * doubling that wraps below size (unsigned) takes a max-bytes
    allocation path, operator new(0x7ffffffffffffff8); that path
    allocates exactly the same byte count and records exactly the
    same capacity end as the capped path, so the model returns the
    maximum capacity for it as well.

The native code reads memory without checks. The model raises
QwordInsertGrowError when the position is outside [begin, end] or
the span is not a multiple of 8 bytes, and LengthError on the
maximum-size arm; those are model guards, not native outcomes.
"""

MAX_ELEMENTS = 0x0FFFFFFFFFFFFFFF
QWORD_MASK = 0xFFFFFFFFFFFFFFFF
DWORD_MASK = 0xFFFFFFFF


class QwordInsertGrowError(ValueError):
    """Model guard: input outside the native contract."""


class LengthError(Exception):
    """The native __throw_length_error arm (size == maximum)."""


def _exact_shape(value, kind, name):
    # Documented containers are plain lists/dicts: a bytes
    # ``elements`` would be copied as its byte values, a dict as
    # its keys, and a list ``refcounts`` indexed by value -- none
    # is the container the caller window walks.
    if type(value) is not kind:
        raise QwordInsertGrowError(
            "%s must be an exact %s" % (name, kind.__name__))
    return value


def _exact_qword(value, name):
    """Read a native qword field/operand at exact integer width."""
    if type(value) is not int:
        raise QwordInsertGrowError("%s must be an exact integer" % name)
    return value & QWORD_MASK


def _pinned(name, expected):
    # MAX_ELEMENTS is the 0x0fffffffffffffff capacity ceiling helper
    # 0x5d9ee20 caps doubling at and throws length_error on, QWORD_MASK
    # the width sizes, elements and allocation bytes wrap at, and
    # DWORD_MASK the width the group-append caller reads its index and
    # refcount at: rebound or deleted, another ceiling or width passed
    # as the recorded growth rule.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MAX_ELEMENTS', 0xfffffffffffffff)
    _pinned('QWORD_MASK', 0xffffffffffffffff)
    _pinned('DWORD_MASK', 0xffffffff)

def new_capacity_for_size(size):
    """New element capacity for a container of `size` elements.

    Pure arithmetic from the native arms; usable for sizes too large
    to build as a list.
    """
    _pinned_constants()
    if type(size) is not int:
        raise QwordInsertGrowError("size must be an exact integer")
    # Size is the qword (end - begin) >> 3 register value: read it
    # at native width, so a wide spelling wraps (2**64 is the empty
    # size 0, 2**64 + MAX_ELEMENTS is the length-error size) and a
    # negative spelling is its two's-complement qword (-1 is
    # 2**64 - 1, whose doubling wraps onto the maximum-capacity
    # arm), instead of being refused or capped as a huge size.
    size &= QWORD_MASK
    if size == MAX_ELEMENTS:
        raise LengthError("vector::_M_realloc_insert: size at maximum")
    if size == 0:
        return 1
    # Mathematical doubling, capped at the maximum: the native
    # capped arm and the doubling-wrap arm both end at the maximum
    # capacity (max-bytes allocation, 0x7ffffffffffffff8 bytes), so
    # wrapping changes nothing observable about the capacity.
    return min(2 * size, MAX_ELEMENTS)


def insert_grow(elements, index, value, old_begin_null=True):
    """Insert one qword at `index`, always reallocating.

    `elements` is the old element list, `index` is in [0, len],
    `value` is the qword to insert (truncated to 64 bits, as the
    native store of one qword does). `old_begin_null` records
    whether the old begin pointer was null; it matters only for an
    empty container, where a non-null old buffer is still freed.

    Returns (new_elements, new_capacity_elements, freed_old_buffer).
    """
    _pinned_constants()
    _exact_shape(elements, list, "elements")
    if type(index) is not int:
        raise QwordInsertGrowError("index must be an exact integer")
    if type(old_begin_null) is not bool:
        # The freed-old-buffer arm turns on this flag alone for an
        # empty container: 1/0 spellings must not alias it.
        raise QwordInsertGrowError("old_begin_null must be a bool")
    if index < 0 or index > len(elements):
        raise QwordInsertGrowError("insert position outside [begin, end]")
    # The inserted value and every copied element are qword loads:
    # validate/mask all of them before building the new buffer, so
    # a bool element cannot alias 1 and a wide spelling wraps.
    value = _exact_qword(value, "value")
    copied = [_exact_qword(el, "element") for el in elements]
    size = len(elements)
    new_capacity = new_capacity_for_size(size)
    new_elements = copied[:index] + [value] + copied[index:]
    freed = (not old_begin_null) if size == 0 else True
    return new_elements, new_capacity, freed


def allocation_bytes(new_capacity_elements):
    """Allocation byte count for a capacity (capacity * 8).

    The byte count is a qword register value, so it wraps mod
    2**64; a bool/non-integer capacity is refused.
    """
    _pinned_constants()
    if type(new_capacity_elements) is not int:
        raise QwordInsertGrowError("capacity must be an exact integer")
    return (new_capacity_elements * 8) & QWORD_MASK


def append_group_element(groups, capacities, index, value, refcounts):
    """Node-specific group append caller at 0x5f78060 (RE-001).

    `groups` is a list of element lists (one per 24-byte group entry),
    `capacities` the parallel element capacities, `index` the group
    index (sign-extended in the native code), `value` the element
    value pointer to append, and `refcounts` a dict mapping a value
    to its +0xb0 counter, incremented by 1 on both arms.

    Returns (arm, new_capacity_of_group) where arm is "inplace" when
    the group had spare capacity and "grow" when the realloc-insert
    helper ran. The helper's capacity rule applies on the grow arm.
    """
    _pinned_constants()
    _exact_shape(groups, list, "groups")
    _exact_shape(capacities, list, "capacities")
    _exact_shape(refcounts, dict, "refcounts")
    if type(index) is not int:
        raise QwordInsertGrowError("group index must be an exact integer")
    # 0x5f78065 movslq %esi,%rsi: the index is the signed low dword,
    # so 2**32 is group 0. A negative dword addresses an entry
    # before the array and stays refused by the bounds guard.
    index &= DWORD_MASK
    if index >> 31:
        index -= 1 << 32
    if index < 0 or index >= len(groups) or index >= len(capacities):
        raise QwordInsertGrowError("group index outside the entry array")
    elements = _exact_shape(groups[index], list, "group elements")
    # Capacity and the appended value pointer are qwords: a
    # wide-zero capacity reads as 0 (grow arm), and the refcount
    # key is the masked value pointer, not its wide spelling.
    capacity = _exact_qword(capacities[index], "capacity")
    # Capacity is (capacity_end - begin) >> 3 over an allocation of
    # at most 0x7ffffffffffffff8 bytes, so it cannot exceed
    # MAX_ELEMENTS, and end never passes capacity end, so it cannot
    # be below the current size. A wider/negative spelling that
    # masks above the maximum, or a capacity below size, is not a
    # container this caller can walk; refuse before any mutation
    # instead of taking the inplace arm on a phantom buffer or
    # silently growing past a capacity end already behind end.
    if capacity > MAX_ELEMENTS or capacity < len(elements):
        raise QwordInsertGrowError(
            "capacity outside [size, maximum] for group")
    value = _exact_qword(value, "value")
    # Refcount keys are the value pointers themselves (one +0xb0
    # counter per object): read every key at native width before
    # mutating anything. A bool/float key hash-aliases a pointer
    # (True is 1, 5.0 is 5) yet is no pointer this caller holds,
    # so the increment would land under a non-pointer key; a
    # wide/negative spelling of a pointer (2**64 + 9, -1) does
    # not hash-match its masked qword, so the increment would
    # split that object's counter in two and leave the real one
    # stale. Two keys masking to one pointer name two counters
    # for one object, which no caller state spells.
    masked_keys = {}
    for key in refcounts:
        masked_key = _exact_qword(key, "refcount key")
        if masked_key in masked_keys:
            raise QwordInsertGrowError(
                "duplicate refcount key for one value pointer")
        masked_keys[masked_key] = key
    # Refuse a malformed +0xb0 counter before mutating the group (a
    # model guard). The native increment is a 32-bit add on both arms
    # (addl at 0x5f78098 and 0x5f780b2), so it wraps at dword width.
    refcount = (_exact_qword(refcounts[masked_keys[value]], "refcount")
                if value in masked_keys else 0)
    # Stored elements are qwords on both arms: validate/mask
    # them before the capacity branch, so a bool element
    # refuses inplace exactly as it does on the grow path.
    copied_elements = [_exact_qword(el, "element") for el in elements]
    # Canonicalize key spellings in place, as stored elements are
    # masked: after this call every key is the qword pointer.
    if any(key != masked for masked, key in masked_keys.items()):
        counters = {masked: refcounts[key]
                    for masked, key in masked_keys.items()}
        refcounts.clear()
        refcounts.update(counters)
    elements[:] = copied_elements
    if len(elements) < capacity:
        elements.append(value)
        refcounts[value] = (refcount + 1) & DWORD_MASK
        return "inplace", capacity
    new_elements, new_capacity, _ = insert_grow(
        elements, len(elements), value, old_begin_null=(len(elements) == 0 and capacity == 0))
    groups[index] = new_elements
    capacities[index] = new_capacity
    refcounts[value] = (refcount + 1) & DWORD_MASK
    return "grow", new_capacity
