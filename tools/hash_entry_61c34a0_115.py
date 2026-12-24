"""Model of the node #115 hash entry at 0x61c34a0 (rocksdb::Hash).

Three merged packets cite this 133-byte body by contract only
(RE-001-hash-find-insert-115 lists "the hash callee 0x61c34a0's
body" first among its unknowns; RE-014-batch-lookup-115 and
RE-014-memtable-iterator-seek-gate-115 record its size and two of
its seeds), and the RE-002 vendor census registers the identity
rocksdb::Hash(const char*, size_t, uint32_t). This module models
the body (0x61c34a0..0x61c3525, FDE at .eh_frame offset 0x376dcc,
no LSDA) exactly as written. All arithmetic is 32-bit, mod 2^32,
with the single multiplier M = 0xc6a4a793:

- h = (uint32(length) * M) ^ seed. The entry imul reads %esi,
  the low 32 bits of the 64-bit length argument; the end-pointer
  arithmetic below uses the full length.
- For each little-endian 4-byte word w of the input, in order:
  h += w; t = h * M; h = t ^ (t >> 16).
- The tail (length mod 4 bytes at data + 4 * (length // 4)) is
  folded in only when the remainder is nonzero, and the tail
  bytes are SIGN-extended (the body uses movsbl):
  remainder 3: h += sign_extend8(tail[2]) << 16, then as for 2;
  remainder 2: h += sign_extend8(tail[1]) << 8, then as for 1;
  remainder 1: h += sign_extend8(tail[0]);
  then the final mix runs once: t = h * M; result = t ^ (t >> 24).
- When the remainder is 0 there is NO final mix: the accumulator
  is returned as it stands (so length 0 returns the seed itself,
  and a multiple-of-4 length returns the last word step's h).

The result is the 32-bit value in %eax, zero-extended into %rax
(the citing packets record a 32-bit "hash32" result). The body
contains no call instruction, reads nothing outside
[data, data+length), and writes no memory at all.
"""

MASK32 = 0xFFFFFFFF
MULT = 0xC6A4A793


def _s8(byte):
    return byte - 0x100 if byte >= 0x80 else byte


def _pinned(name, expected):
    # MASK32 is the dword width routine 0x61c34a0 (rocksdb::Hash) does
    # all its arithmetic at, and MULT the 0xc6a4a793 multiplier in the
    # length seed, every word step and the tail mix: rebound or deleted,
    # another width or multiplier passed as the recorded hash.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK32', 0xffffffff)
    _pinned('MULT', 0xc6a4a793)

def hash_entry(data, seed):
    """Hash `data` with the 32-bit `seed` at 0x61c34a0."""
    # Exact inputs only, as in the sibling models: an int subclass
    # seed can spell a different dword through __and__ than its face
    # value, and a str/list payload crashed with TypeError in the
    # word/tail reads instead of being refused. Genuine bytes-like
    # payloads (bytes, bytearray, byte memoryview) hash as before.
    _pinned_constants()
    if type(seed) is not int:
        raise ValueError("seed must be an exact integer")
    if isinstance(data, memoryview):
        if data.itemsize != 1:
            raise ValueError("data must be a bytes-like payload")
        # A strided view is not the contiguous [data, data+length)
        # span: tobytes() would compact every other byte, hashing
        # a payload the caller never supplied. A multi-dimensional
        # (or 0-d) view is C-contiguous yet flattens through
        # tobytes() the same way.
        if data.ndim != 1 or not data.c_contiguous:
            raise ValueError("data must be a contiguous buffer")
        data = data.tobytes()
    # Identity, not membership: a bytes/bytearray subclass whose
    # metaclass lies in __eq__ passes `type(data) in (bytes,
    # bytearray)` and then spells a different payload through
    # __len__/__getitem__ than the bytes it stores.
    if type(data) is not bytes and type(data) is not bytearray:
        raise ValueError("data must be a bytes-like payload")
    length = len(data)
    seed &= MASK32
    h = (((length & MASK32) * MULT) & MASK32) ^ seed
    words = length // 4
    for i in range(words):
        w = int.from_bytes(data[4 * i:4 * i + 4], "little")
        h = (h + w) & MASK32
        t = (h * MULT) & MASK32
        h = t ^ (t >> 16)
    rem = length - 4 * words
    if rem == 0:
        return h
    tail = data[4 * words:]
    if rem == 3:
        h = (h + (_s8(tail[2]) << 16)) & MASK32
    if rem >= 2:
        h = (h + (_s8(tail[1]) << 8)) & MASK32
    h = (h + _s8(tail[0])) & MASK32
    t = (h * MULT) & MASK32
    return t ^ (t >> 24)
