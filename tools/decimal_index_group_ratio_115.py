"""Model for node #115's decimal-index group ratio.

Maps the getter-shaped function at 0x5eed240 together with its ratio
callee at 0x5f6aed0 and its decimal parser callee at 0x61d0df0 (see
research/work-items/RE-001-decimal-index-group-ratio-115/).

The function takes an outer object, an output string, and a decimal
text view; it parses the view as an unsigned 64-bit index, requires
the whole view to be consumed, and requires the parsed index to be
below the signed 32-bit bound at [outer + 0x778] under an unsigned
compare against the sign-extended bound. On success it calls the
ratio callee on the sub-object at [[outer + 0x788] + 0x30] + 0x40,
which indexes the 24-byte group array at [sub + 0xad8] by the
(low-32-bit sign-extended) index, sums one field pair over the
entry's element range, and returns a double: the numerator sum over
the divisor sum, or -1.0 when the range is empty or the divisor sum
is zero. The caller formats that double with the "%f" format string
at 0x432165 through the helper at 0x5eec680 and assigns the result
into the output string through the helper at 0x5eebb20, returning
True. On parse failure, trailing garbage, or a bound failure it
returns False and leaves the output string unchanged.

Memory is modelled with plain values: ``bound`` is the signed 32-bit
value at [outer + 0x778], ``groups`` is the list of element lists for
the 24-byte group entries (the third qword of each entry is never
read by the binary, and each element is a (f10, f90, f98) triple of
signed 64-bit field values, in binary order). The model raises
ValueError only where a required value is missing or the index is
outside the modelled array; those guards are model-only and are
documented in the packet README.
"""

U64_MAX = (1 << 64) - 1
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
# (2**64 - 1) // 10, the overflow threshold the parser compares against.
OVERFLOW_THRESHOLD = 0x1999999999999999

def _pinned(name, expected):
    # U64_MAX is the 64-bit wrap mask for the bound
    # compare and the numerator/divisor sums,
    # I64_MIN/I64_MAX the signed 64-bit field
    # range each (f10, f90, f98) element must
    # spell, and OVERFLOW_THRESHOLD the
    # (2**64-1)//10 parser threshold 0x61d0df0
    # compares against: rebound, an overflowing
    # index parsed as in range, an unspellable
    # field aliased an in-range one, or sums
    # wrapped at another width.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('U64_MAX', (1 << 64) - 1)
    _pinned('I64_MIN', -(1 << 63))
    _pinned('I64_MAX', (1 << 63) - 1)
    _pinned('OVERFLOW_THRESHOLD', 0x1999999999999999)




def _exact_int(name, value):
    """Return ``value`` only when it is an exact int field value.

    The modelled fields are plain signed integers read out of the
    binary's structs. A bool, a float, or an int subclass (whose
    arithmetic operators could spell a different value than the one
    it displays) is not such a field value, so reject it instead of
    silently computing with the spelling.
    """
    if type(value) is not int:
        raise ValueError("%s must be an exact int" % name)
    return value


def to_i32(value):
    """Wrap an integer to signed 32-bit, as the binary's movslq does."""
    value = _exact_int("value", value) & 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def parse_decimal_u64(text):
    """Parse ``text`` (bytes) as an unsigned 64-bit decimal.

    Returns (ok, value, rest):
    - ``ok`` is False when no digit is present, when the value overflows
      u64, or when ``text`` is empty. On the overflow path the binary
      leaves the output slot unwritten, so ``value`` is None there; on
      the no-digit paths ``value`` is 0, matching the binary's
      zeroed accumulator.
    - ``rest`` is the unconsumed tail of the input. The binary advances
      its view past every consumed digit, so on overflow ``rest`` starts
      at the overflowing digit, and on a non-digit stop it starts at
      that non-digit.
    - Leading zeros are accepted; no sign, whitespace, or other prefix
      is accepted.
    """
    _pinned_constants()
    # Exact buffer types only: a bytes subclass can substitute
    # different digits through __bytes__, and a memoryview over
    # wider elements reinterprets its storage as digit bytes;
    # neither is the byte view the parser reads.
    if type(text) not in (bytes, bytearray, memoryview) or (
            type(text) is memoryview and (text.itemsize != 1
                                          or text.ndim != 1
                                          or not text.c_contiguous)):
        # bytes() flattens a multi-dimensional view into digit
        # text the caller never supplied as one byte view.
        raise TypeError("text must be bytes-like")
    text = bytes(text)
    if not text:
        return False, 0, text
    value = 0
    consumed = 0
    for byte in text:
        digit = byte - 0x30
        if digit < 0 or digit > 9:
            break
        if value > OVERFLOW_THRESHOLD or (
            value == OVERFLOW_THRESHOLD and digit > 5
        ):
            return False, None, text[consumed:]
        value = value * 10 + digit
        consumed += 1
    if consumed == 0:
        return False, 0, text
    return True, value, text[consumed:]


def group_ratio(elements):
    """Run the 0x5f6aed0 ratio over one entry's element list.

    ``elements`` is a list of (f10, f90, f98) signed 64-bit field
    triples. Returns -1.0 when the range is empty or when the divisor
    sum (the sum of the f10 fields, 64-bit wrapping) is zero;
    otherwise returns float(numerator) / float(divisor), where the
    numerator is the 64-bit wrapping sum of (f90 + f98) per element.
    Both sums are converted as UNSIGNED 64-bit values: the binary
    tests each sum's sign bit (0x5f6af2c, 0x5f6af3a) and, when it is
    set, converts (x >> 1) | (x & 1) with cvtsi2sd and doubles the
    result (0x5f6af50..0x5f6af65, 0x5f6af6e..0x5f6af87), which is the
    u64 value correctly rounded to binary64, the same as Python's
    int-to-float conversion of the non-negative sum.
    """
    _pinned_constants()
    if type(elements) not in (list, tuple):
        raise ValueError("elements must be a list of field triples")
    if not elements:
        return -1.0
    numerator = 0
    divisor = 0
    for element in elements:
        if type(element) not in (list, tuple) or len(element) != 3:
            raise ValueError("each element must be an (f10, f90, f98) triple")
        f10, f90, f98 = element
        f10 = _exact_int("f10", f10)
        f90 = _exact_int("f90", f90)
        f98 = _exact_int("f98", f98)
        # Each field is a signed 64-bit value read out of the
        # element struct. A value outside that range is a state
        # no such field can spell, yet the wrapping sums below
        # would mask it onto an honest in-range value (2**64
        # onto a zero divisor, 2**64 + 4 onto 4), so refuse it
        # instead of computing with the alias. In-range sums
        # still wrap at 64 bits exactly as the binary's do.
        for name, field in (("f10", f10), ("f90", f90), ("f98", f98)):
            if field < I64_MIN or field > I64_MAX:
                raise ValueError(
                    "%s must be a signed 64-bit field value" % name
                )
        numerator = (numerator + f90 + f98) & U64_MAX
        divisor = (divisor + f10) & U64_MAX
    if divisor == 0:
        return -1.0
    return float(numerator) / float(divisor)


def indexed_group_ratio(key_text, bound, groups):
    """Run the 0x5eed240 behavior end to end.

    ``key_text`` is the decimal view bytes, ``bound`` the signed
    32-bit bound at [outer + 0x778], ``groups`` the list of element
    lists (each element a (f10, f90, f98) triple). Returns
    (ok, ratio): ``ok`` is False on parse failure, trailing garbage,
    or the bound failure, with ``ratio`` None and the output string
    untouched; otherwise ``ratio`` is the double from group_ratio
    over groups[index], where index is the low-32-bit sign-extended
    parsed value. The binary indexes the array unconditionally after
    the bound check, so a bound larger than the modelled array is a
    model error (ValueError), not a binary failure.
    """
    _pinned_constants()
    # The parse runs first and its failure returns False without
    # reading the bound or the group array, so neither guard may
    # fire ahead of it.
    ok, index, rest = parse_decimal_u64(key_text)
    if not ok or rest:
        return False, None
    if bound is None:
        raise ValueError("bound is required")
    # The bound is the signed 32-bit field at [outer + 0x778],
    # sign-extended for the unsigned compare (cmp %rax,%rsi; jae):
    # bits above bit 31 are not part of it, so read it at native
    # width before extending.
    if index >= (to_i32(bound) & U64_MAX):
        # The bound failure also returns before the array is
        # indexed, so the groups guard belongs after it.
        return False, None
    if type(groups) not in (list, tuple):
        raise ValueError("groups is required")
    index32 = to_i32(index)
    if index32 < 0 or index32 >= len(groups):
        raise ValueError("index outside the modelled group array")
    return True, group_ratio(groups[index32])


def format_result(key_text, bound, groups):
    """Format the 0x5eed240 result with "%f", or None on failure."""
    _pinned_constants()
    ok, ratio = indexed_group_ratio(key_text, bound, groups)
    if not ok:
        return None
    return "%f" % ratio
