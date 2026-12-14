"""Model of node #115's ROT13BlockCipher ':'-split factory 0x5ff7120.

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The factory builds a 0x28-byte rocksdb::(anonymous)::ROT13BlockCipher
(vtable 0x64cfea0) and registers one option group, "ROT13BlockCipherOptions",
with the static OptionTypeInfo map 0x65052c0. The group's options base is
the object's +0x20 field: the block size N (a size_t). The map holds exactly
one entry, "block_size": type 22, verification 1, flags 0x400, field offset 0,
so the configurable field is the +0x20 qword itself.

Spec format: "<anything>:<N>" or "<anything>" (no colon).
  * With a colon, N is the suffix parsed by 0x61d1540: __isoc23_strtoull
    base 10 (leading ASCII whitespace and an optional sign are consumed, a
    leading '-' wraps modulo 2**64, no digits raises, magnitude overflow
    raises OverflowError), then a single trailing-character dispatch -- a
    K/M/G/T letter (either case) shifts the u64 left by 10/20/30/40, any
    other trailing character and anything after it is ignored. The prefix
    before the colon is never read.
  * Without a colon, N defaults to 32 (0x20).
The transform (vtable slots 20/21) adds 13 (mod 256) to each of the first N
bytes of the buffer -- byte-wise, with no alphabet check and no wraparound
at 'z', so it is not letter-ROT13 and not self-inverse: a second pass adds
13 again. Slots 20 and 21 have identical bodies.
"""

DEFAULT_BLOCK_SIZE = 32
MASK64 = (1 << 64) - 1


def _qword(value):
    if type(value) is not int:
        raise ValueError("block_size must be an integer")
    return value & MASK64


def _bytes_like(value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("data must be a bytes-like buffer")
    # Convert first: len() on a multi-byte-format memoryview
    # counts elements, not the bytes the loop walks.
    return bytes(value)

GROUP_NAME = "ROT13BlockCipherOptions"
GROUP_MAP = 0x65052C0
GROUP_BASE_OFFSET = 0x20
OBJECT_SIZE = 0x28
VTABLE = 0x64CFEA0

MAP_ENTRIES = {
    "block_size": {"type": 22, "verification": 1, "flags": 0x400, "offset": 0},
}


class SpecError(ValueError):
    """The ':' suffix is not a usable block size (empty / non-numeric)."""


def parse_block_size(spec: str) -> int:
    """Return the block size N for a factory spec string.

    Mirrors 0x5ff7120: find(':'); no colon -> 32; otherwise stoul(suffix).
    """
    # The spec is exact text: a bytes spec crashes in find with a
    # bare TypeError, None/int specs crash with AttributeError, and
    # a str subclass can spell the colon search through its own
    # find. Refuse loose spellings before splitting.
    if type(spec) is not str:
        raise ValueError("spec must be exact text")
    idx = spec.find(":")
    if idx < 0:
        return DEFAULT_BLOCK_SIZE
    suffix = spec[idx + 1:]
    # 0x61d1540 copies the suffix as a C string for strtoull, then reads
    # the trailing character from the original string at the consumed
    # index (0x61d1630..0x61d1657: jump table over 'G'..'t', shifts
    # 0x28/0x14/0x0a/0x1e, every other character returns the value as-is).
    cstr = suffix.split("\x00", 1)[0]
    i = 0
    while i < len(cstr) and cstr[i] in " \t\n\v\f\r":
        i += 1
    negative = False
    if i < len(cstr) and cstr[i] in "+-":
        negative = cstr[i] == "-"
        i += 1
    start = i
    while i < len(cstr) and cstr[i] in "0123456789":
        i += 1
    if i == start:
        raise SpecError(f"bad block size suffix: {suffix!r}")
    # strtoull consumes any digit run; int() refuses >4300 digits, so strip
    # leading zeros first and reject >20 significant digits as overflow
    # (2**64 - 1 has 20 digits) before converting.
    digits = cstr[start:i].lstrip("0") or "0"
    if len(digits) > 20:
        raise OverflowError(f"block size out of range: {suffix!r}")
    value = int(digits, 10)
    if value > 0xFFFFFFFFFFFFFFFF:
        raise OverflowError(f"block size out of range: {suffix!r}")
    if negative:
        value = (-value) & 0xFFFFFFFFFFFFFFFF
    if i < len(suffix):
        shift = {"K": 10, "k": 10, "M": 20, "m": 20,
                 "G": 30, "g": 30, "T": 40, "t": 40}.get(suffix[i])
        if shift is not None:
            value = (value << shift) & 0xFFFFFFFFFFFFFFFF
    return value


def rot13_block(data: bytes, block_size: int) -> bytes:
    """Add 13 (mod 256) to each of the first ``block_size`` bytes.

    Mirrors vtable slots 20/21 (0x5fef9b0 / 0x5fef9f0): a plain ``addb $0xd``
    loop over the first object+0x20 bytes, with no alphabet or bounds check
    in the binary. The model requires the buffer to hold ``block_size``
    bytes; the binary itself does not check.
    """
    # block_size is the size_t qword at object +0x20.
    block_size = _qword(block_size)
    data = _bytes_like(data)
    if len(data) < block_size:
        raise ValueError(
            f"buffer holds {len(data)} bytes, fewer than block_size {block_size}"
        )
    out = bytearray(data)
    for i in range(block_size):
        out[i] = (out[i] + 13) & 0xFF
    return bytes(out)


class Rot13BlockCipher:
    """The 0x28-byte object the factory 0x5ff7120 builds."""

    def __init__(self, block_size: int):
        self.vtable = VTABLE
        self.size = OBJECT_SIZE
        self.block_size = _qword(block_size)
        self.groups = [
            {
                "name": GROUP_NAME,
                "base_offset": GROUP_BASE_OFFSET,
                "map": GROUP_MAP,
                "entries": dict(MAP_ENTRIES),
            }
        ]

    def transform(self, data: bytes) -> bytes:
        return rot13_block(data, self.block_size)


def create_cipher(spec: str, out_slot):
    """Build the cipher for ``spec`` and replace ``out_slot[0]`` with it.

    Mirrors 0x5ff7120's replace: a previous object in the slot is destroyed
    via its vtable slot 1 first (modelled as dropping the reference).
    Returns the new cipher.
    """
    # The out slot is an exact one-element list: a dict aliases it
    # through key 0 (silently replacing that entry), a tuple/str
    # crashes on the store after the cipher is built, an empty list
    # crashes on the load, and extra elements are silently ignored.
    # Refuse loose spellings before building anything.
    if type(out_slot) is not list or len(out_slot) != 1:
        raise ValueError("out_slot must be an exact one-element list")
    cipher = Rot13BlockCipher(parse_block_size(spec))
    old = out_slot[0]
    out_slot[0] = cipher
    return cipher, old
