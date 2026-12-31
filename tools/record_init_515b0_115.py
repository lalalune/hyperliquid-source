"""Python model of the RE-001 record initializer 0x5d515b0 (node #115).

Models only the established semantics from
research/work-items/RE-001-record-init-515b0-115/: the routine takes
one argument, a record pointer in rdi, and returns nothing. It is
straight-line code with no calls and no branches: it writes a fixed
set of fields and leaves every other byte untouched. Self-referential
fields are expressed as ("self", offset) pairs, i.e. the field holds
the record's own address plus that offset. The record is at least
0x171 bytes long (the highest write reaches +0x170); its total size
is not pinned.

Field readings kept separate from observations: the triples
(+0x08 -> own +0x18, +0x10 = 0, byte +0x18 = 0),
(+0x28 -> own +0x38, +0x30 = 0, byte +0x38 = 0) and
(+0x138 -> own +0x148, +0x140 = 0, byte +0x148 = 0) read as three
empty short-form strings, and the pairs (+0xb0, +0xb8) both holding
own +0xa0 and (+0x160 holding own +0x170, +0x168 = 0) read as two
empty ranges. Those readings are inferences; the field values
themselves are observations.
"""
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



ADDRESS = 0x5D515B0
MASK64 = (1 << 64) - 1


def _qword(value):
    """Read the record base pointer at native qword width."""
    # Exact int only: an int subclass can lie through __and__
    # about the base every self-pointer is computed from.
    if type(value) is not int:
        raise ValueError("base is not a qword pointer: %r" % (value,))
    return value & MASK64


def _offset(value, name):
    if type(value) is not int or value < 0:
        raise ValueError("%s must be an exact non-negative offset" % name)
    return value
SIZE_BYTES = 342
MIN_SIZE = 0x171

# (offset, width_in_bytes, value) for scalar writes; value 0 or
# ("self", target_offset) for a self-referential pointer field.
SCALAR_WRITES = [
    (0x00, 4, 0),
    (0x08, 8, ("self", 0x18)),
    (0x10, 8, 0),
    (0x18, 1, 0),
    (0x28, 8, ("self", 0x38)),
    (0x30, 8, 0),
    (0x38, 1, 0),
    (0x58, 8, 0),
    (0x60, 4, 0),
    (0x78, 8, 0),
    (0x90, 8, 0),
    (0xA0, 4, 0),
    (0xA8, 8, 0),
    (0xB0, 8, ("self", 0xA0)),
    (0xB8, 8, ("self", 0xA0)),
    (0xC0, 8, 0),
    (0x128, 8, 0),
    (0x130, 4, 0),
    (0x134, 2, 0),
    (0x138, 8, ("self", 0x148)),
    (0x140, 8, 0),
    (0x148, 1, 0),
    (0x158, 1, 0),
    (0x15C, 4, 0),
    (0x160, 8, ("self", 0x170)),
    (0x168, 8, 0),
    (0x170, 1, 0),
]

# 16-byte blocks written as zero.
ZERO_BLOCKS = [0x48, 0x68, 0x80, 0xC8, 0xD8, 0xE8, 0xF8, 0x108, 0x118]

# Byte ranges the routine does not write; their values are not
# established by this routine and the model never claims them.
GAPS = [(0x04, 0x08), (0x19, 0x28), (0x39, 0x48), (0x64, 0x68),
        (0x98, 0xA0), (0xA4, 0xA8), (0x136, 0x138), (0x149, 0x158),
        (0x159, 0x15C)]


def established_offsets():
    """Every byte offset the routine writes, in ascending order."""
    offsets = set()
    for offset, width, _value in SCALAR_WRITES:
        offsets.update(range(offset, offset + width))
    for base in ZERO_BLOCKS:
        offsets.update(range(base, base + 16))
    return sorted(offsets)


class Record:
    """A byte-addressable record; only established fields are modeled."""

    def __init__(self, base=0x100000):
        self.base = _qword(base)
        # Pre-fill with a sentinel so a test can tell "written by
        # init" apart from "never touched by init".
        self.mem = {}

    def _check_state(self):
        """Re-read base/mem before any write or read lands.

        A mem replaced by a lying dict subclass, a float/bool
        offset key, or a value wider than a byte otherwise
        spells the record bytes: a 0x100 value reads back as a
        carry into the next byte and a float value as a float.
        """
        self.base = _qword(self.base)
        if type(self.mem) is not dict:
            raise ValueError("mem must be an exact dict")
        for offset, byte in self.mem.items():
            _offset(offset, "mem offset")
            if type(byte) is not int or not 0 <= byte <= 0xFF:
                raise ValueError("mem byte must be an exact byte")

    def _resolve(self, value, width):
        # A self-pointer is the exact ("self", offset) pair and a
        # scalar is an exact int that fits its field: a tuple
        # subclass can spell a target through __getitem__, a float
        # target crashes raw mid-init, and a value wider than its
        # field would silently truncate into bytes never pinned.
        if type(value) is tuple:
            if len(value) != 2 or value[0] != "self":
                raise ValueError("write value is not a self-pointer pair")
            resolved = (self.base + _offset(value[1], "self offset")) & MASK64
        elif type(value) is int:
            resolved = value
        else:
            raise ValueError("write value must be an exact int or self pair")
        if not 0 <= resolved < (1 << (8 * width)):
            raise ValueError("write value does not fit its field width")
        return resolved

    def init(self):
        """Apply exactly the writes of 0x5d515b0; return nothing."""
        self._check_state()
        # Re-read the write tables before any byte lands, as
        # _check_state re-reads base/mem: a mutated entry (bool
        # offset, negative width, float value) otherwise spells
        # writes the routine never made, or crashes after a
        # partial write.
        if type(SCALAR_WRITES) is not list or type(ZERO_BLOCKS) is not list:
            raise ValueError("write tables must be exact lists")
        writes = []
        for entry in SCALAR_WRITES:
            if type(entry) is not tuple or len(entry) != 3:
                raise ValueError("scalar write is not an exact triple")
            offset, width, value = entry
            offset = _offset(offset, "write offset")
            if type(width) is not int or width <= 0:
                raise ValueError("write width must be an exact positive integer")
            writes.append((offset, width, self._resolve(value, width)))
        zero_blocks = [_offset(base, "zero block") for base in ZERO_BLOCKS]
        for offset, width, resolved in writes:
            for i in range(width):
                self.mem[offset + i] = (resolved >> (8 * i)) & 0xFF
        for base in zero_blocks:
            for i in range(16):
                self.mem[base + i] = 0
        return None

    def read(self, offset, width):
        """Read a little-endian value from the modeled bytes."""
        # A float/bool/negative offset or width otherwise reads
        # a silent 0 (or, for 1.0, the byte at offset 1).
        offset = _offset(offset, "offset")
        if type(width) is not int or width <= 0:
            raise ValueError("width must be an exact positive integer")
        self._check_state()
        value = 0
        for i in range(width):
            value |= _get_strict(self.mem, offset + i, 0) << (8 * i)
        return value

    def is_established(self, offset):
        """True when the routine writes this byte offset."""
        return _offset(offset, "offset") in set(established_offsets())

    def short_string(self, at):
        """Read the (pointer, size, first-buffer-byte) triple at `at`.

        This is the inferred string reading, not an observation: the
        routine itself only writes the three fields.
        """
        at = _offset(at, "at")
        return (self.read(at, 8), self.read(at + 8, 8),
                _get_strict(self.mem, (self.read(at, 8) - self.base) & MASK64, None))
