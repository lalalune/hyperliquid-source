"""Model of the node #115 table-footer magic behavior pinned by the
RE-001 footer-magic packet (research/work-items/RE-001-footer-magic-115).

Constants (stored qwords in .rodata, VA == file offset):
  BLOCK_LEGACY   0xdb4775248b80fb57 at 0x97a0a0
  BLOCK_CURRENT  0x88e241b785f4cff7 at 0x97a0a8
  PAIR2_WRITTEN  0x4f3418eb7a8f13b8 at 0x97bdf0
  PAIR2_CURRENT  0x8242229663bf9564 at 0x97bdf8
  CUCKOO_CANDIDATE 0x926789d0c5f17873 (immediate only, never stored)

build_footer reproduces FooterBuilder::Build (0x6168620): the two
BlockHandle encodings are inputs (their varint encoding is produced
by the routine at 0x6167dd0 and is modeled here by
encode_block_handle); Build zero-pads the handle region and places
the magic:
  format_version == 0 -> 48 bytes: handles at 0, pad to 40, magic at
    40, with BLOCK_CURRENT replaced by BLOCK_LEGACY and
    PAIR2_CURRENT replaced by PAIR2_WRITTEN;
  format_version != 0 -> 53 bytes: checksum-type byte at 0, handles
    at 1, pad to 41, the 4-byte format version at 41, the candidate
    magic unchanged at 45.

decode_gate reproduces only the entry gate of Footer::DecodeFrom
(0x6168780): given the footer's trailing 8 bytes and the
caller-supplied expected value (0 = no specific expectation), it
returns (accepted, normalized_magic, type_byte, branch) with branch
one of "decode48", "decode48_versioned", "decode_current" (the
continuation at 0x6169240) or "error" (the 'Bad table magic number'
corruption path). type_byte is None on the "decode_current" branch:
the gate jumps away before the type-byte store. The handle decoding
and version checks after the gate are not modeled.
"""
from types import MappingProxyType

BLOCK_LEGACY = 0xDB4775248B80FB57
BLOCK_CURRENT = 0x88E241B785F4CFF7
PAIR2_WRITTEN = 0x4F3418EB7A8F13B8
PAIR2_CURRENT = 0x8242229663BF9564
CUCKOO_CANDIDATE = 0x926789D0C5F17873

# The legacy substitutions are pinned .rodata behaviour: a
# caller mutating this table must not rewrite which magic the
# 48-byte footer carries for the next build.
SUBSTITUTIONS = MappingProxyType({BLOCK_CURRENT: BLOCK_LEGACY,
                                  PAIR2_CURRENT: PAIR2_WRITTEN})

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _exact(value, name):
    """Require an exact int field value; reject bool/float aliasing.

    bool is an int subclass, so True/False would otherwise read as
    1/0, and a float fails later with a TypeError from the bit ops.
    Both are rejected up front with ValueError. Out-of-range ints
    still wrap at native width (see the callers).
    """
    if type(value) is not int:
        raise ValueError("%s must be an exact int, got %s"
                         % (name, type(value).__name__))
    return value


def encode_block_handle(offset, size):
    """Unsigned LEB128 varint64 pair, as written by the helper at
    0x6167dd0 (rocksdb::BlockHandle::EncodeTo)."""
    out = bytearray()
    for name, value in (("offset", offset), ("size", size)):
        value = _exact(value, name)
        if not 0 <= value <= (1 << 64) - 1:
            raise ValueError("block handle field out of varint64 range")
        while True:
            byte = value & 0x7F
            value >>= 7
            if value:
                out.append(byte | 0x80)
            else:
                out.append(byte)
                break
    return bytes(out)


def _encode_handle_pair(handle, name):
    """Encode one iterable (offset, size) handle pair.

    Exact unpacking enforces arity without imposing a Python container
    type on the target's two-qword BlockHandle. This preserves support
    for bytes, dict keys, named tuples and generators.
    """
    try:
        offset, size = handle
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "%s must be an iterable (offset, size) pair" % name) from exc
    return encode_block_handle(offset, size)


def _pinned(name, expected):
    # BLOCK_LEGACY/BLOCK_CURRENT/PAIR2_WRITTEN/PAIR2_CURRENT are the
    # stored .rodata table magics, CUCKOO_CANDIDATE the immediate-only
    # candidate, SUBSTITUTIONS the legacy replacement table build_footer
    # applies to the 48-byte form, and MASK32/MASK64 the version/magic
    # widths: rebound or deleted, another magic set passed as the
    # recorded node #115 footer behaviour.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('BLOCK_LEGACY', 0xdb4775248b80fb57)
    _pinned('BLOCK_CURRENT', 0x88e241b785f4cff7)
    _pinned('PAIR2_WRITTEN', 0x4f3418eb7a8f13b8)
    _pinned('PAIR2_CURRENT', 0x8242229663bf9564)
    _pinned('CUCKOO_CANDIDATE', 0x926789d0c5f17873)
    _pinned('SUBSTITUTIONS', MappingProxyType({0x88e241b785f4cff7: 0xdb4775248b80fb57, 0x8242229663bf9564: 0x4f3418eb7a8f13b8}))
    _pinned('MASK32', 0xffffffff)
    _pinned('MASK64', 0xffffffffffffffff)

def build_footer(format_version, checksum_type, table_magic,
                 metaindex_handle, index_handle):
    """Assemble one footer exactly as Build does.

    metaindex_handle / index_handle are (offset, size) pairs; their
    encodings are laid down sequentially by the two EncodeTo calls.
    """
    # The packet pins the argument widths: candidate magic in rsi
    # (qword), format version in edx (dword), checksum type in r8b
    # (byte). Bits above those widths never reach the routine.
    _pinned_constants()
    format_version = _exact(format_version, "format_version") & MASK32
    checksum_type = _exact(checksum_type, "checksum_type") & 0xFF
    table_magic = _exact(table_magic, "table_magic") & MASK64
    handles = (_encode_handle_pair(metaindex_handle, "metaindex_handle")
               + _encode_handle_pair(index_handle, "index_handle"))
    if format_version == 0:
        magic = SUBSTITUTIONS.get(table_magic, table_magic)
        if len(handles) > 40:
            raise ValueError("handle encodings exceed the 40-byte region")
        body = handles + bytes(40 - len(handles))
        return body + magic.to_bytes(8, "little")
    body = bytes([checksum_type]) + handles
    if len(body) > 41:
        raise ValueError("handle encodings exceed the 41-byte region")
    body += bytes(41 - len(body))
    return (body + format_version.to_bytes(4, "little")
            + table_magic.to_bytes(8, "little"))


def decode_gate(trailing, expected):
    """Entry gate of Footer::DecodeFrom (see module docstring)."""
    # The gate reads the buffer's trailing 8 bytes and compares them
    # against the expected qword in r9; wider bits are not read.
    _pinned_constants()
    trailing = _exact(trailing, "trailing") & MASK64
    expected = _exact(expected, "expected") & MASK64
    if trailing == BLOCK_LEGACY:
        if expected not in (0, BLOCK_CURRENT):
            return (False, None, None, "error")
        return (True, BLOCK_CURRENT, 5, "decode48")
    if trailing == PAIR2_WRITTEN:
        if expected not in (0, PAIR2_CURRENT):
            return (False, None, None, "error")
        return (True, PAIR2_CURRENT, 0, "decode48")
    if expected == 0 or trailing == expected:
        if trailing == BLOCK_CURRENT:
            return (True, BLOCK_CURRENT, None, "decode_current")
        return (True, trailing, 0, "decode48_versioned")
    return (False, None, None, "error")
