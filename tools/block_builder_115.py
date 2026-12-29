"""Model of the node #115 RocksDB data-block builder.

Transcribed from the target bodies (see the packet
RE-001-block-builder-115 for the verbatim excerpts):

  * 0x6129a00  BlockBuilder::BlockBuilder(int, bool, bool,
               BlockBasedTableOptions::DataBlockIndexType, double)
  * 0x6129b10  BlockBuilder::EstimateSizeAfterKV(Slice, Slice)
  * 0x6129c10  BlockBuilder::Finish()
  * 0x6129f60  BlockBuilder::Reset()
  * 0x612a1b0  BlockBuilder::Add(Slice, Slice, const Slice*)
  * 0x612ca80  DataBlockHashIndexBuilder::Add(Slice, size_t)
  * 0x612cc80  DataBlockHashIndexBuilder::Finish(std::string*)
  * 0x612ce10  DataBlockHashIndexBuilder::Reset() (local helper)
  * 0x612ce90  block trailer word helper (local)
  * 0x61c34a0  rocksdb::Hash(const char*, size_t, uint32_t)

Object layout of BlockBuilder (offsets from `this`):

  +0x00 int32     restart_interval_
  +0x04 uint8     use_delta_encoding_
  +0x05 uint8     use_value_delta_encoding_
  +0x08 string    buffer_
  +0x28 vector    restarts_ (uint32 elements)
  +0x40 uint64    running finished-size estimate; the bodies keep
                  it equal to buffer_.size() + 4*len(restarts_) + 4
  +0x48 int32     counter_ (entries since the last restart)
  +0x4c uint8     finished_
  +0x50 string    last_key_
  +0x70           DataBlockHashIndexBuilder annex:
    +0x70 double  per-entry bucket increment (see below)
    +0x78 double  bucket accumulator
    +0x80 uint8   annex enabled flag
    +0x88 vector  entries, 8-byte records {uint32 hash,
                  uint8 restart_index, 3 uninitialised pad bytes}

Entry encoding written by Add into buffer_:

  varint32(shared) varint32(non_shared) [varint32(value_size)]
  key[shared:] value_bytes

The third varint is present only when use_value_delta_encoding_
is off.  value_bytes is the full value, except when the value
delta form is on and shared > 0, in which case the caller-supplied
value_delta slice is appended verbatim instead (the body reads its
data pointer and size with no null check).

The annex increment is fixed at construction: -1.0 when the index
type argument is not 1 (kDataBlockBinaryAndHash); for type 1 it is
1.0 / ratio when ratio > 0, 4/3 when ratio <= 0, and NaN when the
ratio is NaN (the compare in the body is ordered).  The annex only
acts while its enabled flag is set and the increment is > 0.

Annex Add strips the last 8 bytes off the key (the internal-key
tag), hashes the rest with rocksdb::Hash at seed 0x18d (397), and
records (hash, restart_index).  A restart_index above 0xfd (253)
clears the enabled flag instead and records nothing; the flag is
also the gate for the annex call in Reset, so once cleared the
annex stays inert for the life of the builder.

Finish appends each restart as a raw little-endian uint32, then
(when the annex is live and the projected block size
estimate + num_buckets + 2 does not exceed 0x10000) the annex
bucket array and its uint16 bucket count, and finally the trailer
word: num_restarts, with the top bit set iff the bucket array was
appended.  num_buckets is (uint16)((int32)accumulator | 1) where
the (int32) conversion is the x86 cvttsd2si (truncation, with the
indefinite value 0x80000000 for NaN / out of range).  Bucket b of
the array starts as 0xff (empty); each recorded entry maps to
bucket hash % num_buckets: an empty bucket takes the entry's
restart index byte, a bucket already holding the same byte is
left, and any other occupied bucket degrades to 0xfe.

EstimateSizeAfterKV starts with the running estimate, the full
key size, and the hash allowance ((uint16)((int32)accumulator | 1))
+ 2 when the annex is live. It adds 4 bytes before the restart
interval or 8 at a restart, plus the length of the key size in
seven-bit groups. The value contributes its size and length in
groups. With value delta enabled before a restart, its size is
halved and its length is omitted for one-group keys or a flag of
exactly 1. The size operands, shifts and returned sum are qwords.

Every append the bodies make to buffer_ (and the annex bucket
appends to the same string in Finish) is guarded by the
std::string maximum size 0x3fffffffffffffff: if the remaining
capacity is smaller than the piece about to be appended, the body
throws std::length_error("basic_string::append") before appending
that piece.  The model raises LengthError in the same places.
"""

import math

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _s32(value):
    value &= MASK32
    return value - (1 << 32) if value >= (1 << 31) else value


def _exact_int(value, label):
    if type(value) is not int:
        raise ValueError(label + " must be an integer")
    return value


STRING_MAX = 0x3FFFFFFFFFFFFFFF
HASH_MULT = 0xC6A4A793
HASH_SEED = 0x18D


class LengthError(Exception):
    """std::length_error as thrown by the target bodies."""

    def __init__(self, message="basic_string::append"):
        super().__init__(message)
        self.message = message


def encode_varint32(value):
    """The EncodeVarint32 body at 0x61bd410: canonical unsigned
    LEB128 of the low 32 bits, 1 to 5 bytes; returns the bytes."""
    # Exact int only, like trailer_word: bool aliases 1 and an
    # int subclass masks through its own __and__, so neither
    # spelling is the dword the body encodes.
    value = _exact_int(value, "varint32 value") & MASK32
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0xFF) | 0x80)
        value >>= 7
    out.append(value & 0xFF)
    return bytes(out)


def varint32_len(value):
    """Number of bytes encode_varint32 emits."""
    value = _exact_int(value, "varint32 value") & MASK32
    count = 1
    while value > 0x7F:
        value >>= 7
        count += 1
    return count


def _exact_bytes(data, name):
    """Snapshot an exact contiguous byte buffer (a native Slice)."""
    if type(data) not in (bytes, bytearray, memoryview) or (
            type(data) is memoryview and (data.ndim != 1
                                          or not data.c_contiguous)):
        raise TypeError(name + " must be exact bytes-like")
    return bytes(data)


def _sign8(byte):
    return byte - 256 if byte >= 128 else byte


def hash32(data, seed):
    """rocksdb::Hash at 0x61c34a0 (seed in edx, length in rsi).

    h = seed ^ (len32 * 0xc6a4a793); per 4-byte group
    h = (h + le32) * 0xc6a4a793, h ^= h >> 16.  The tail bytes
    are added SIGN-extended (movsx): a 3-byte tail adds
    s8(b2) << 16 and s8(b1) << 8 first; any nonzero tail then
    adds s8(b0) and finishes with h *= 0xc6a4a793, h ^= h >> 24.
    A zero tail (length a multiple of 4, including 0) skips the
    final multiply/xor entirely.
    """
    # The body reads a contiguous byte buffer and a dword seed
    # (edx): a list spells the bytes as Python ints, a bytes
    # subclass can lie through __len__/__getitem__, and a bool
    # or int-subclass seed is not the dword in edx.
    data = _exact_bytes(data, "data")
    seed = _exact_int(seed, "hash seed") & MASK32
    n = len(data)
    h = (seed ^ ((n & MASK32) * HASH_MULT)) & MASK32
    pos = 0
    while n - pos >= 4:
        word = int.from_bytes(data[pos:pos + 4], "little")
        h = (h + word) & MASK32
        h = (h * HASH_MULT) & MASK32
        h ^= h >> 16
        pos += 4
    rem = n - pos
    if rem == 3:
        h = (h + (_sign8(data[pos + 2]) << 16)) & MASK32
    if rem >= 2:
        h = (h + (_sign8(data[pos + 1]) << 8)) & MASK32
    if rem >= 1:
        h = (h + _sign8(data[pos])) & MASK32
        h = (h * HASH_MULT) & MASK32
        h ^= h >> 24
    return h


def _cvttsd2si32(value):
    """x86 cvttsd2si to a 32-bit register: truncation toward
    zero; NaN or out-of-range yields 0x80000000."""
    # The accumulator is a native double: bool aliases 1.0 and
    # a float subclass can lie through its comparisons, so
    # neither is the double cvttsd2si converts. Exact int stays
    # accepted as a whole-valued double spelling.
    if type(value) not in (int, float):
        raise ValueError("accumulator must be an exact number")
    if (type(value) is float and math.isnan(value)) \
            or value >= 2147483648.0 or value < -2147483648.0:
        return -2147483648
    return int(value)


def num_buckets(accumulator):
    """(uint16)((int32)accumulator | 1), as computed identically
    by the Finish gate, the annex Finish and Estimate."""
    return ((_cvttsd2si32(accumulator) | 1) & 0xFFFF)


def trailer_word(num_restarts, flag):
    """The helper at 0x612ce90: num_restarts, with the top bit
    set iff the low byte of flag is 1 (`cmp $0x1,%dil` at 0x612ce9e)."""
    # Both operands are native words: bool/float spellings
    # compare exactly like the integers they alias (True and
    # 1.0 both set the hash bit), and a float restart count
    # crashed in the mask instead of refusing.
    num_restarts = _exact_int(num_restarts, "num_restarts")
    flag = _exact_int(flag, "flag")
    word = num_restarts & MASK32
    if (flag & 0xFF) == 1:
        word |= 0x80000000
    return word


class _GuardedBuffer:
    """A byte string with the bodies' append guard."""

    def __init__(self):
        self.data = bytearray()

    def append(self, piece):
        if STRING_MAX - len(self.data) < len(piece):
            raise LengthError()
        self.data += piece

    def __len__(self):
        return len(self.data)


class HashIndexAnnex:
    """DataBlockHashIndexBuilder (BlockBuilder +0x70)."""

    def __init__(self, increment, enabled):
        self.increment = increment
        self.accumulator = 0.0
        self.enabled = enabled
        self.entries = []  # list of (hash32, restart_index byte)

    def live(self):
        return self.enabled != 0 and self.increment > 0

    def add(self, user_key, restart_index):
        """0x612ca80.  restart_index is restarts_.size() - 1."""
        # 0x612ca95 compares rdx as an unsigned qword (`cmp $0xfd,%rdx; jbe`):
        # negative spellings (e.g. -1 == 0xffffffffffffffff) exceed 0xfd and
        # disable the annex instead of storing reserved bucket sentinels
        # 0xff (empty) or 0xfe (collision).
        restart_index = _exact_int(restart_index, "restart_index") & MASK64
        if restart_index > 0xFD:
            self.enabled = 0
            return
        digest = hash32(user_key, HASH_SEED)
        self.entries.append((digest, restart_index & 0xFF))
        self.accumulator += self.increment

    def finish(self, buffer):
        """0x612cc80: append the bucket array and its uint16
        count to the buffer (each append guarded)."""
        count = num_buckets(self.accumulator)
        buckets = bytearray([0xFF] * count)
        for digest, restart_byte in self.entries:
            slot = digest % count
            current = buckets[slot]
            if current == 0xFF:
                buckets[slot] = restart_byte
            elif current != restart_byte:
                buckets[slot] = 0xFE
        for byte in buckets:
            buffer.append(bytes([byte]))
        buffer.append(count.to_bytes(2, "little"))

    def reset(self):
        """0x612ce10: accumulator zeroed, flag set, entries
        cleared (capacity kept)."""
        self.accumulator = 0.0
        self.enabled = 1
        self.entries = []


class BlockBuilder:
    """The BlockBuilder bodies at 0x6129a00..0x612a4f2."""

    def __init__(self, restart_interval, use_delta, use_value_delta,
                 index_type, ratio):
        # restart_interval_ is the int32 at +0x00.
        self.restart_interval = _s32(
            _exact_int(restart_interval, "restart_interval"))
        # The delta flags are the uint8 fields at +0x04/+0x05:
        # exact int/bool only, since an int subclass masks
        # through its own __and__ to a byte it does not spell.
        for _flag in (use_delta, use_value_delta):
            if type(_flag) not in (int, bool):
                raise ValueError("delta flag must be an integer byte")
        self.use_delta = use_delta & 0xFF
        self.use_value_delta = use_value_delta & 0xFF
        self.buffer = _GuardedBuffer()
        self.restarts = [0]
        self.estimate = 8
        self.counter = 0
        self.finished = 0
        self.last_key = bytearray()
        # 0x6129aaa compares bpl, the low byte of the saved r8d.
        # The ratio is a native double: bool aliases 1.0 and a
        # float subclass can lie through the ordered compares
        # below. Exact int stays a whole-valued double spelling.
        if type(ratio) not in (int, float):
            raise ValueError("ratio must be an exact number")
        if (_exact_int(index_type, "index_type") & 0xFF) == 1:
            if ratio > 0:
                increment = 1.0 / ratio
            elif ratio <= 0:
                increment = 4.0 / 3.0
            else:  # NaN: the ordered compare falls through to the divide
                increment = 1.0 / ratio
            self.annex = HashIndexAnnex(increment, 1)
        else:
            self.annex = HashIndexAnnex(-1.0, 0)

    # -- Add (0x612a1b0) -------------------------------------------

    def add(self, key, value, value_delta=None):
        # A finished builder's buffer already ends with the restart
        # array and trailer; appending another entry after it (or
        # finishing twice, below) silently produced a block no
        # reader can parse. Reset is the reuse path.
        if self.finished:
            raise ValueError("builder is finished; reset before reuse")
        # Key/value/delta are native Slices: refuse non-buffer
        # spellings up front, before any restart bookkeeping or
        # buffer append, so a refusal leaves the builder intact
        # (the annex hash below reads the key as a byte buffer).
        key = _exact_bytes(key, "key")
        value = _exact_bytes(value, "value")
        if value_delta is not None:
            value_delta = _exact_bytes(value_delta, "value_delta")
        size_at_entry = len(self.buffer)
        restart = self.counter >= self.restart_interval
        if restart:
            shared = 0
        elif self.use_delta:
            limit = min(len(self.last_key), len(key))
            shared = 0
            while shared < limit and self.last_key[shared] == key[shared]:
                shared += 1
        else:
            shared = 0
        # The delta slice is dereferenced with no null check, so a
        # missing delta on the shared-prefix arm is refused before
        # the restart bookkeeping or any buffer append lands:
        # otherwise the refusal would leave a partial entry (header
        # and key suffix, no value) in buffer_ and break the
        # estimate == buffer size + 4*len(restarts) + 4 invariant.
        if shared > 0 and self.use_value_delta and value_delta is None:
            raise ValueError("body dereferences the delta slice "
                             "with no null check")
        # 0x612a30e computes `sub $0x8, %rax` on key.size() before calling
        # DataBlockHashIndexBuilder::Add (0x612ca80): a key shorter than the
        # 8-byte internal-key trailer would underflow size_t in the binary and
        # slice key[:len(key) - 8] with a negative Python index here. Refuse
        # up front before mutating restarts, buffer, or estimate. The callee
        # tests the restart index first (0x612ca95: cmp $0xfd,%rdx; jbe) and
        # above 0xfd clears the flag at 0x612ca9e without reading the key
        # slice, so a short key is harmless there and is accepted.
        restart_index = len(self.restarts) - (0 if restart else 1)
        if self.annex.live() and restart_index <= 0xFD and len(key) < 8:
            raise ValueError("hash annex requires an 8-byte internal-key "
                             "trailer")
        if restart:
            self.restarts.append(size_at_entry & MASK32)
            # 0x612a451: addq $0x4,0x40(%r13) wraps estimate mod 2**64.
            self.estimate = (self.estimate + 4) & MASK64
            self.counter = 0
        non_shared = len(key) - shared
        if self.use_value_delta:
            header = (encode_varint32(shared)
                      + encode_varint32(non_shared))
        else:
            header = (encode_varint32(shared)
                      + encode_varint32(non_shared)
                      + encode_varint32(len(value)))
        self.buffer.append(header)
        self.buffer.append(key[shared:])
        if shared > 0 and self.use_value_delta:
            self.buffer.append(value_delta)
        else:
            self.buffer.append(value)
        if self.annex.live():
            user_key = key[:len(key) - 8]
            self.annex.add(user_key, len(self.restarts) - 1)
        self.counter = _s32(self.counter + 1)
        # 0x612a325..0x612a33a: add 0x10(%r13),%rax; sub %rcx,%rax wraps u64.
        self.estimate = (self.estimate + len(self.buffer) - size_at_entry) & MASK64
        if self.use_delta:
            self.last_key = bytearray(key)

    # -- Finish (0x6129c10) ----------------------------------------

    def finish(self):
        if self.finished:
            raise ValueError("builder is finished; reset before reuse")
        # The restart array geometry: at least the initial restart
        # at offset 0, every restart an exact offset inside the
        # entry buffer, non-decreasing. An empty array emitted a
        # trailer claiming num_restarts 0, a nonzero first restart
        # pointed into the middle of the first entry, and offsets
        # past the buffer or out of order named entries that do
        # not exist -- all silently, after the trailer was already
        # appended. Refuse before appending anything.
        if type(self.restarts) is not list or not self.restarts:
            raise ValueError("restarts must hold the initial restart")
        size = len(self.buffer)
        previous = 0
        for restart in self.restarts:
            if type(restart) is not int or not previous <= restart <= size:
                raise ValueError(
                    "restart offsets must be exact, ordered, in-buffer")
            previous = restart
        if self.restarts[0] != 0:
            raise ValueError("first restart must be offset 0")
        for restart in self.restarts:
            self.buffer.append((restart & MASK32).to_bytes(4, "little"))
        flag = 0
        if self.annex.live():
            count = num_buckets(self.annex.accumulator)
            # 0x6129d1e..0x6129d2a: lea 0x2(%rcx,%rdx,1),%rdx; cmp $0x10000,%rdx; ja
            if ((self.estimate + count + 2) & MASK64) <= 0x10000:
                self.annex.finish(self.buffer)
                flag = 1
        word = trailer_word(len(self.restarts), flag)
        self.buffer.append(word.to_bytes(4, "little"))
        self.finished = 1
        return bytes(self.buffer.data)

    # -- Reset (0x6129f60) -----------------------------------------

    def reset(self):
        self.buffer = _GuardedBuffer()
        # Reset restores the single initial restart at offset 0; a
        # mutated restarts[0] kept through truncation would start
        # the next block with a restart into its first entry.
        self.restarts = [0]
        self.estimate = 8
        self.counter = 0
        self.finished = 0
        self.last_key = bytearray()
        if self.annex.live():
            self.annex.reset()

    # -- EstimateSizeAfterKV (0x6129b10) ---------------------------

    def estimate_after_kv(self, key_size, value_size):
        # Slice sizes are qwords.
        key_size = _exact_int(key_size, "key_size") & MASK64
        value_size = _exact_int(value_size, "value_size") & MASK64
        total = self.estimate + key_size
        if self.annex.live():
            total += num_buckets(self.annex.accumulator) + 2
        # Both length loops shift qwords (0x6129b88, 0x6129bb0).
        # The entry encoder itself still works on 32-bit lengths.
        key_groups = max(1, (key_size.bit_length() + 6) // 7)
        value_groups = max(1, (value_size.bit_length() + 6) // 7)
        continuing = self.counter < self.restart_interval
        total += key_groups + (4 if continuing else 8)
        if self.use_value_delta and continuing:
            total += value_size >> 1
            # 0x6129bfb returns directly for a one-byte key length.
            # The longer loop checks the flag against exactly one.
            if key_size <= 0x7F or self.use_value_delta == 1:
                return total & MASK64
        else:
            total += value_size
        return (total + value_groups) & MASK64
