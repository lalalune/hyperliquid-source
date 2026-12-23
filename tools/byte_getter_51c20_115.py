"""Model of node #115 routine 0x5d51c20: a one-byte getter.

The routine takes two arguments: a flag-holder pointer in rdi
(only its first byte is read) and an object pointer in rsi, and
returns one byte. The decision, in order, read from the
whole-function excerpt in the packet:

  1. If the flag byte at (rdi) is NOT exactly 1, the selector at
     object +0x100 is never read: return the first byte of the
     vector at +0x1c8 (begin) / +0x1d0 (end) when begin != end,
     else the default byte at +0x153. Note the test is equality
     with 1, not truthiness: flag values 0, 2, 255 all take this
     path.
  2. If the flag byte IS 1, read the signed 32-bit selector at
     +0x100. If it is >= 0, return 0 without reading the vector
     or the default byte.
  3. If the flag byte is 1 and the selector is negative, fall
     back to the vector rule of step 1: first byte when the
     vector is non-empty, else the default byte at +0x153.

The routine makes no calls, writes nothing, and never reads any
object byte besides the selector dword, the vector begin/end
pointers, and the default byte -- in particular it never reads
vector bytes past the first, and it never reads a size field.
"""


def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

FLAG_OFFSET = 0x00
SELECTOR_OFFSET = 0x100
VECTOR_BEGIN_OFFSET = 0x1C8
VECTOR_END_OFFSET = 0x1D0
DEFAULT_OFFSET = 0x153

INT32_MIN = -(2 ** 31)
INT32_MAX = 2 ** 31 - 1

def _pinned(name, expected):
    # The offsets are the flag byte, the selector
    # dword at +0x100, the vector begin/end at
    # +0x1c8/+0x1d0 and the default byte at +0x153,
    # and INT32_MIN/MAX the selector range: rebound,
    # the returned byte was still spelled as read
    # from the recorded layout and selector width.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)



def _byte(value, label):
    # Exact int only: an int subclass masks through its own
    # __and__, so its face value is not the byte in the object.
    if type(value) is not int:
        raise ValueError("%s must be an integer byte" % label)
    # The routine reads one byte (cmpb $0x1 for the flag, a byte load
    # for the default): bits above bit 7 are not in the object.
    return value & 0xFF


def _selector(value):
    if type(value) is not int:
        raise ValueError("selector must be an integer")
    # The selector is the signed dword at +0x100, tested with test/jns:
    # read the low 32 bits and sign-extend them.
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


class ByteSource:
    """The two inputs as the routine sees them.

    ``flag`` is the single byte at the rdi pointer. ``selector``
    is the signed 32-bit integer at object +0x100. ``vector`` is
    the byte string of the vector at +0x1c8..+0x1d0 (only its
    first byte is ever read). ``default`` is the byte at +0x153.
    """

    def __init__(self, flag, selector, vector=b"", default=0):
        _require_fields('_byte', '_selector')
        _pinned('FLAG_OFFSET', 0x00)
        _pinned('SELECTOR_OFFSET', 0x100)
        _pinned('VECTOR_BEGIN_OFFSET', 0x1C8)
        _pinned('VECTOR_END_OFFSET', 0x1D0)
        _pinned('DEFAULT_OFFSET', 0x153)
        _pinned('INT32_MIN', -(2 ** 31))
        _pinned('INT32_MAX', 2 ** 31 - 1)
        flag = _byte(flag, "flag")
        selector = _selector(selector)
        # Exact bytes/bytearray only: a subclass can lie through
        # __bool__/__getitem__ about the vector whose first byte
        # the routine returns, like the exact-int fields above.
        if type(vector) not in (bytes, bytearray):
            raise TypeError("vector must be bytes")
        default = _byte(default, "default")
        self.flag = flag
        self.selector = selector
        self.vector = bytes(vector)
        self.default = default


def _field(source, name):
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # attribute lookup, so the model read a key that is not the
    # documented field. A missing or respelled field keeps the
    # missing-field ValueError; fields on arms that never read
    # them, and unrelated extra keys, stay unread.
    try:
        state = object.__getattribute__(source, "__dict__")
    except AttributeError:
        raise ValueError("source is missing field %r" % name) from None
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("source is missing field %r" % name)
    return state[name]


def byte_getter(source):
    """Return the single byte the routine returns for ``source``."""
    # Exact ByteSource only: a subclass can spell the flag,
    # selector, vector and default through properties, so the
    # byte returned would not be a byte of the modelled object
    # (the same reason the fields and vector are exact above).
    _require_fields('ByteSource', '_byte', '_field', '_selector', '_vector_or_default')
    _pinned('FLAG_OFFSET', 0x00)
    _pinned('SELECTOR_OFFSET', 0x100)
    _pinned('VECTOR_BEGIN_OFFSET', 0x1C8)
    _pinned('VECTOR_END_OFFSET', 0x1D0)
    _pinned('DEFAULT_OFFSET', 0x153)
    _pinned('INT32_MIN', -(2 ** 31))
    _pinned('INT32_MAX', 2 ** 31 - 1)
    if type(source) is not ByteSource:
        raise TypeError("source must be a ByteSource")
    # Re-read each field at native width on the arm that reads
    # it, so post-construction mutation cannot alias a bool
    # flag/selector/default or a wide flag spelling; fields on
    # unread arms stay unread.
    if _byte(_field(source, "flag"), "flag") != 1:
        return _vector_or_default(source)
    if _selector(_field(source, "selector")) >= 0:
        return 0
    return _vector_or_default(source)


def _vector_or_default(source):
    _require_fields('_byte', '_field')
    vector = _field(source, "vector")
    # Construction stores an exact bytes copy, so a bytearray
    # spelling here was assigned after construction and aliases
    # an external buffer: clearing or rewriting it changed the
    # returned byte (or flipped to the default arm) without the
    # modelled vector changing. Refuse it on the arm that reads
    # the vector; the selector arm never reads it.
    if type(vector) is not bytes:
        raise TypeError("vector must be bytes")
    if vector:
        return vector[0]
    return _byte(_field(source, "default"), "default")
