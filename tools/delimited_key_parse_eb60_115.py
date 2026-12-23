"""Model of the node #115 delimited-key parse routine at 0x606eb60.

The routine parses a '#' delimited versioned key. It takes an input
string and a bound (minimum accepted sequence, compared unsigned) and
returns a record (sequence, key):

* no '#' in the input -> (0xffffffffffffffff, "")
* prefix before the first '#' parsed as a decimal number (helper
  0x61d1540: strtoull base 10 with an optional single K/M/G/T suffix
  multiplier); the parsed value below the bound -> (0xffffffffffffffff, "")
* otherwise -> (parsed value, input bytes after the first '#')

The prefix parser follows strtoull: leading ASCII whitespace is
skipped, an optional '+'/'-' sign applies (a leading '-' wraps modulo
2**64), no digits raises ValueError ("stoull" invalid_argument), and a
magnitude overflow raises OverflowError ("stoull" out_of_range). The
single character after the consumed digits may be a suffix letter
(K/k << 10, M/m << 20, G/g << 30, T/t << 40, 64-bit wrap); any other
next character, and any content after the suffix character, is ignored.
A suffix extraction with position > size raises ValueError, mirroring
the std::string::substr check carried by the routine (unreachable from
its own find result, since a found position is always below the size).
"""

from types import MappingProxyType

MASK64 = 0xFFFFFFFFFFFFFFFF
SENTINEL = 0xFFFFFFFFFFFFFFFF

# Pinned read-only: the suffix multipliers are fixed by the
# helper body, so a caller rewriting this table must not change
# what a later parse accepts as a K/M/G/T sequence.
_SUFFIX_SHIFTS = MappingProxyType({
    "K": 10, "k": 10,
    "M": 20, "m": 20,
    "G": 30, "g": 30,
    "T": 40, "t": 40,
})

_WHITESPACE = " \t\n\v\f\r"

def _pinned(name, expected):
    # MASK64 is the qword mask the bound, the
    # negated prefix and the K/M/G/T suffix shift
    # wrap at in 0x606eb60 / helper 0x61d1540,
    # SENTINEL the 0xffffffffffffffff reject value
    # both the no-separator and below-bound arms
    # return, _SUFFIX_SHIFTS the pinned read-only
    # suffix multiplier table, and _WHITESPACE the
    # ASCII set strtoull skips before the sign:
    # rebound or deleted, a reject spelled a real
    # sequence, the bound/negation/shift wrapped
    # at another width, a suffix multiplied by
    # another power, or leading whitespace the
    # binary skips refused as no digits.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('MASK64', 0xFFFFFFFFFFFFFFFF)
    _pinned('SENTINEL', 0xFFFFFFFFFFFFFFFF)
    _pinned('_SUFFIX_SHIFTS', MappingProxyType({"K": 10, "k": 10, "M": 20, "m": 20, "G": 30, "g": 30, "T": 40, "t": 40}))
    _pinned('_WHITESPACE', ' \t\n\x0b\x0c\r')




def _require_utf8(name, text):
    # The native input is a std::string byte sequence: a lone
    # surrogate has no UTF-8 byte spelling, so it can never be
    # the key the routine returns -- it previously parsed and
    # handed back a key that crashed raw on any later encode.
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(
            "%s is not UTF-8 encodable (lone surrogate)" % name)


def _parse_prefix_number(prefix):
    """Parse a prefix the way helper 0x61d1540 does.

    Returns the u64 value. Raises ValueError for no digits
    (invalid_argument) and OverflowError for magnitude overflow
    (out_of_range). The input is treated as a C string for the
    strtoull step: parsing stops at the first NUL byte.
    """
    _pinned_constants()
    # Exact str only: a subclass can override find/slicing/len and
    # make the scan read different bytes than the value holds.
    if type(prefix) is not str:
        raise TypeError("prefix must be a string")
    _require_utf8("prefix", prefix)
    # strtoull reads a NUL-terminated copy; bytes after a NUL do not
    # affect the digit scan, but the suffix check below reads the
    # original string at the consumed index.
    cstr = prefix.split("\x00", 1)[0]
    i = 0
    while i < len(cstr) and cstr[i] in _WHITESPACE:
        i += 1
    negative = False
    if i < len(cstr) and cstr[i] in "+-":
        negative = cstr[i] == "-"
        i += 1
    digits_start = i
    value = 0
    overflow = False
    while i < len(cstr) and cstr[i].isdigit() and cstr[i] in "0123456789":
        digit = ord(cstr[i]) - ord("0")
        if not overflow:
            if value > (MASK64 - digit) // 10:
                overflow = True
            else:
                value = value * 10 + digit
        i += 1
    if i == digits_start:
        raise ValueError("stoull: invalid_argument (no digits converted)")
    if overflow:
        raise OverflowError("stoull: out_of_range (ERANGE)")
    if negative:
        value = (-value) & MASK64
    consumed = i
    if consumed < len(prefix):
        suffix = prefix[consumed]
        shift = _SUFFIX_SHIFTS.get(suffix)
        if shift is not None:
            value = (value << shift) & MASK64
    return value


def _extract_suffix(text, pos):
    """Return text[pos:], mirroring the substr bounds check."""
    _pinned_constants()
    # pos is a size_t: bool/float spellings never alias an index,
    # and a negative spelling is out of range, not from-the-end.
    if type(text) is not str:
        raise TypeError("text must be a string")
    _require_utf8("text", text)
    if type(pos) is not int or pos < 0:
        raise ValueError(
            "basic_string::substr: __pos %r is not an exact size"
            % (pos,))
    if pos > len(text):
        raise ValueError(
            "basic_string::substr: __pos (%d) > this->size() (%d)"
            % (pos, len(text)))
    return text[pos:]


def parse_delimited_key(input_string, bound):
    """Parse one delimited key. Returns (sequence, key).

    sequence is a u64; 0xffffffffffffffff is the reject sentinel used
    for both the no-separator path and the below-bound path.
    """
    _pinned_constants()
    if input_string is None:
        raise TypeError("input_string must be a string, got None")
    # Exact types only: a str subclass can lie in find() about the
    # separator, and an int subclass can override __and__ so the
    # qword masking below returns 0 and bypasses the bound gate.
    if type(input_string) is not str:
        raise TypeError("input_string must be a string")
    _require_utf8("input_string", input_string)
    if type(bound) is not int:
        raise TypeError("bound must be an integer")
    # Bound is compared unsigned against the parsed u64, so it is
    # read at qword width: bits above bit 63 never participate.
    bound &= MASK64
    pos = input_string.find("#")
    if pos < 0:
        return (SENTINEL, "")
    prefix = input_string[:pos]
    value = _parse_prefix_number(prefix)
    if value < bound:
        return (SENTINEL, "")
    return (value, _extract_suffix(input_string, pos + 1))
