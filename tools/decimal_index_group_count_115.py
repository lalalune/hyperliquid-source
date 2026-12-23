"""Model for node #115's decimal-index group-count formatter.

Maps the caller at 0x5eeb9c0 together with its decimal parser callee
at 0x61d0df0 (see research/work-items/RE-001-decimal-index-group-count-115/).

The caller takes an outer object, an output string, and a decimal text
view; it parses the view as an unsigned 64-bit index, requires the
whole view to be consumed and the index to be below the bound stored
at [outer + 0x778], and on success replaces the output string with the
decimal element count of the indexed group: the group array lives at
[sub + 0xad8] where sub = [[outer + 0x788] + 0x30], each entry is 24
bytes, and the count is (entry_end - entry_begin) >> 3, formatted with
"%d". On any failure the output string is left unchanged and the
function returns False; on success it returns True.

Memory is modelled with plain values: ``bound`` is the signed 32-bit
value at [outer + 0x778], ``groups`` is the list of (begin, end) byte
addresses of the 24-byte entries (the third qword of each entry is
never read by the binary). The model raises ValueError only where the
binary would read out of bounds or where a required value is missing;
those guards are model-only and are documented in the packet README.
"""

U64_MAX = (1 << 64) - 1
# (2**64 - 1) // 10, the overflow threshold the parser compares against.
OVERFLOW_THRESHOLD = 0x1999999999999999

def _pinned(name, expected):
    # U64_MAX is the qword mask the group begin/end
    # addresses wrap at before the (end-begin)>>3
    # element count, and OVERFLOW_THRESHOLD the
    # (2**64-1)//10 parser threshold 0x61d0df0
    # compares the decimal index against: rebound,
    # an overflowing index parsed and truncated
    # onto a real group, or the span was masked
    # at another width and another count spelled.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('U64_MAX', (1 << 64) - 1)
    _pinned('OVERFLOW_THRESHOLD', 0x1999999999999999)



def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def to_i32(value):
    """Wrap an integer to signed 32-bit, as the binary's 32-bit compare does."""
    value = _exact(value, "32-bit value") & 0xFFFFFFFF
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
    if len(text) == 0:
        return False, 0, b""
    value = 0
    digits = 0
    i = 0
    while i < len(text) and 0x30 <= text[i] <= 0x39:
        digit = text[i] - 0x30
        if value > OVERFLOW_THRESHOLD or (
            value == OVERFLOW_THRESHOLD and digit > 5
        ):
            return False, None, text[i:]
        value = value * 10 + digit
        digits += 1
        i += 1
    if digits == 0:
        return False, 0, text
    return True, value, text[i:]


def decimal_index_group_count(bound, groups, text):
    """Run the 0x5eeb9c0 formatter over ``text``.

    ``bound`` is the signed 32-bit value at [outer + 0x778];
    ``groups`` is the list of (begin, end) pairs. Returns
    (True, formatted_string) on success, or (False, None) on any
    failure (parse failure, trailing garbage, or index at/above the
    bound). Raises ValueError if the 32-bit-truncated index is negative
    (the binary would then index before the group array) or if the
    index names no group (the binary would read past the array).
    """
    _pinned_constants()
    ok, value, rest = parse_decimal_u64(text)
    if not ok:
        return False, None
    if rest != b"":
        return False, None
    index = to_i32(value)
    if index >= to_i32(bound):
        return False, None
    if index < 0:
        raise ValueError("negative 32-bit index: binary reads out of bounds")
    # ``groups`` is the documented list of (begin, end) pairs:
    # a dict {0: (begin, end)} would alias the array through key
    # indexing, and a dict/bytes pair would unpack as its keys /
    # byte values ({1000: 1024} reads as begin 1000, end 1024;
    # b"\x00*" as begin 0, end 42), formatting a count for a
    # group nobody stored.
    if type(groups) is not list:
        raise ValueError("groups must be an exact list of pairs")
    if index >= len(groups):
        raise ValueError("index names no group: binary reads past the array")
    pair = groups[index]
    if type(pair) not in (list, tuple) or len(pair) != 2:
        raise ValueError("group must be an exact (begin, end) pair")
    begin, end = pair
    begin = _exact(begin, "group begin") & U64_MAX
    end = _exact(end, "group end") & U64_MAX
    diff = (end - begin) & U64_MAX
    if diff >= (1 << 63):
        diff -= 1 << 64
    # The count is a number of 8-byte elements, so the span must
    # be a whole multiple of 8: a span like 12 or -10 is a state
    # no element range can spell, and the arithmetic shift below
    # would silently floor it onto an honest count (12 as 8,
    # 4 as the empty range, -10 as -16).
    if diff % 8 != 0:
        raise ValueError(
            "group span is not a whole number of 8-byte elements")
    count = diff >> 3  # arithmetic shift, as the binary's sar
    return True, str(to_i32(count))  # "%d" reads the value as 32-bit int
