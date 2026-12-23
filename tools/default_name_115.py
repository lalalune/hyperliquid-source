"""Python model of node #115's global default name ``"nullptr"``.

Covers RE-001-default-name-115 (node #115, artifact digest below):
the static initializer 0x61d2970 that constructs the global
``std::string`` at 0x6508980 with the literal ``"nullptr"`` and
registers its destructor with ``__cxa_atexit``, plus the exact
default-name decision at every one of the eleven consumer sites in
the binary.

The consumers' non-default paths call into the Find pipeline mapped
by #3485/#3488 and the registry translator mapped by #3440; those
callees' outcomes are harness inputs here, and their bodies are a
documented boundary of this packet (see the work-item README). What
this model pins end to end is the default-name behavior itself:
construction, the length-then-memcmp test, and the observable outcome
at each site (assign, clear, release the holder, install a fresh
object, or return 1 / 0).

Conventions: a ``Name`` is a ``(bytes, int)`` pair of (pointer
bytes, length), mirroring the (ptr, len) pairs the binary passes
around; a ``String`` is the 32-byte libstdc++ SSO object the binary
stores at 0x6508980. The mnemonics in the packet excerpts (endbr64
included) are genuine instructions present in the target binary,
not placeholders.
"""

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

GLOBAL_ADDR = 0x6508980
GLOBAL_TEXT = b"nullptr"
GLOBAL_LEN = 7
GLOBAL_BUFFER_ADDR = 0x6508990  # the string's own _M_local_buf

INITIALIZER = 0x61D2970
INIT_ARRAY_BASE = 0x63F36C8
INIT_ARRAY_ENTRIES = 168
INIT_ARRAY_SLOT = 141  # 0-based; the initializer is entry #142
DSO_HANDLE = 0x64EFA20  # address of __dso_handle (.data start)
DTOR_GOT = 0x64ED5D8  # GLOB_DAT: ~basic_string@GLIBCXX_3.4.21

CREATE_HOST = 0x6077820
RESOLVER_HOST = 0x607E710
TWIN_A = 0x6086B70
TWIN_B = 0x60A7420
MATCHER_WRAPPER = 0x60BF5F0
RELEASE_HOST = 0x6137290
STRING_EQUAL = 0x5E4BCF0
MAP_FIND_NAME = 0x5D66E30
KIND_VALIDATOR = 0x60BF980
KIND_VALIDATOR_JUMP_TABLE = 0x978718
KIND_COUNT = 25
ONCE_INIT_CREATE = 0x6075BC0
ONCE_INIT_RELEASE = 0x6138A10
CANONICAL_NAME = 0x6130140
FIND_ENTRY = 0x609E510
FIND_NORM = 0x609A410
MATCHER = 0x60BB9A0
STATUS_BUILDER = 0x61CF670

EMPTY_LITERAL = 0x4376FD  # "" (first byte NUL)
RESET_MESSAGE = 0x433F9F  # "Cannot reset object " (20 bytes)
RESET_MESSAGE_LEN = 20
CANONICAL_TEXT = b"rocksdb.BuiltinBloomFilter"
CANONICAL_LEN = 26
BASIC_STATISTICS_TEXT = b"BasicStatistics"
BASIC_STATISTICS_LEN = 15
CONTROL_COUNTS = 0x100000001  # the 8 bytes at .rodata 0x459b20

MAP_LINEAR_LIMIT = 20
MAP_HASH_SEED = 0xC70F6907

# The two twin consumers are instantiations of one function template:
# identical instructions except the holder-map field offset in their
# respective owners (0x630 in A, 0x90 in B). verify.py checks that
# the normalized instruction streams differ only in those two loads.
TWIN_ENTRIES = (TWIN_A, TWIN_B)
TWIN_HOLDER_OFFSETS = {TWIN_A: 0x630, TWIN_B: 0x90}


def _is_null_qword(value):
    """A pointer qword is null as None, 0, or any exact int wrapping
    to 0 at qword width (2**64); opaque tokens stay live."""
    return value is None or (type(value) is int
                             and value & 0xFFFFFFFFFFFFFFFF == 0)


MASK64 = (1 << 64) - 1

def _pinned(name, expected):
    # DIGEST pins the captured node #115 image,
    # GLOBAL_ADDR/TEXT/LEN/BUFFER_ADDR the global
    # "nullptr" string at 0x6508980 and its
    # _M_local_buf, INITIALIZER/INIT_ARRAY_*/
    # DSO_HANDLE/DTOR_GOT its static construction
    # and __cxa_atexit registration, CREATE_HOST/
    # RESOLVER_HOST/TWIN_A/TWIN_B/MATCHER_WRAPPER/
    # RELEASE_HOST/STRING_EQUAL/MAP_FIND_NAME/
    # KIND_VALIDATOR(+jump table/count)/
    # ONCE_INIT_*/CANONICAL_NAME/FIND_ENTRY/
    # FIND_NORM/MATCHER/STATUS_BUILDER the eleven
    # consumer sites, EMPTY_LITERAL/RESET_MESSAGE
    # (+len)/CANONICAL_TEXT(+len)/
    # BASIC_STATISTICS_TEXT(+len)/CONTROL_COUNTS
    # the literals those sites compare/assign,
    # MAP_LINEAR_LIMIT/MAP_HASH_SEED the map-find
    # linear/hash split and Murmur seed, MASK64
    # the qword length mask, and TWIN_ENTRIES/
    # TWIN_HOLDER_OFFSETS the twin instantiations
    # and their holder offsets: rebound or mutated
    # in place, another name was the default,
    # another site/literal/seed was spelled, or
    # the initializer registered another destructor
    # for another global. (TWIN_HOLDER_OFFSETS is
    # a plain mutable dict; the names were not
    # checked either.)
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('DIGEST', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
    _pinned('GLOBAL_ADDR', 105941376)
    _pinned('GLOBAL_TEXT', b'nullptr')
    _pinned('GLOBAL_LEN', 7)
    _pinned('GLOBAL_BUFFER_ADDR', 105941392)
    _pinned('INITIALIZER', 102574448)
    _pinned('INIT_ARRAY_BASE', 104806088)
    _pinned('INIT_ARRAY_ENTRIES', 168)
    _pinned('INIT_ARRAY_SLOT', 141)
    _pinned('DSO_HANDLE', 105839136)
    _pinned('DTOR_GOT', 105829848)
    _pinned('CREATE_HOST', 101152800)
    _pinned('RESOLVER_HOST', 101181200)
    _pinned('TWIN_A', 101215088)
    _pinned('TWIN_B', 101348384)
    _pinned('MATCHER_WRAPPER', 101447152)
    _pinned('RELEASE_HOST', 101937808)
    _pinned('STRING_EQUAL', 98876656)
    _pinned('MAP_FIND_NAME', 97938992)
    _pinned('KIND_VALIDATOR', 101448064)
    _pinned('KIND_VALIDATOR_JUMP_TABLE', 9930520)
    _pinned('KIND_COUNT', 25)
    _pinned('ONCE_INIT_CREATE', 101145536)
    _pinned('ONCE_INIT_RELEASE', 101943824)
    _pinned('CANONICAL_NAME', 101908800)
    _pinned('FIND_ENTRY', 101311760)
    _pinned('FIND_NORM', 101295120)
    _pinned('MATCHER', 101431712)
    _pinned('STATUS_BUILDER', 102561392)
    _pinned('EMPTY_LITERAL', 4421373)
    _pinned('RESET_MESSAGE', 4407199)
    _pinned('RESET_MESSAGE_LEN', 20)
    _pinned('CANONICAL_TEXT', b'rocksdb.BuiltinBloomFilter')
    _pinned('CANONICAL_LEN', 26)
    _pinned('BASIC_STATISTICS_TEXT', b'BasicStatistics')
    _pinned('BASIC_STATISTICS_LEN', 15)
    _pinned('CONTROL_COUNTS', 4294967297)
    _pinned('MAP_LINEAR_LIMIT', 20)
    _pinned('MAP_HASH_SEED', 3339675911)
    _pinned('MASK64', (1 << 64) - 1)
    _pinned('TWIN_ENTRIES', (101215088, 101348384))
    _pinned('TWIN_HOLDER_OFFSETS', {101215088: 1584, 101348384: 144})




def _exact_len(name, value):
    """Read a name length at native qword width.

    The length is the size_t half of a (ptr, len) pair: a float
    7.0 or a bool aliasing 1 is not that field, and bits above
    bit 63 (or a negative spelling) wrap as the register does
    instead of slicing the buffer from its end.
    """
    if type(value) is not int:
        raise ValueError("%s must be an exact integer length" % name)
    return value & MASK64


def _exact_word(name, value, mask):
    """Read a descriptor/status word at its native width."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _exact_bool(name, value):
    """A flag observation is an exact bool, not a truthy spelling."""
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % name)
    return value


def _exact_name(pair, name="name"):
    """Validate a documented (bytes, length) pair exactly.

    A list pair, or a string unpacking into its characters, is
    not the pair the binary passes; the length is read at qword
    width. The bytes themselves stay unread here, so a zero
    length still reaches no memcmp.
    """
    if type(pair) is not tuple or len(pair) != 2:
        raise ValueError("%s must be an exact (bytes, length) pair" % name)
    data, length = pair
    return data, _exact_len(name + " length", length)


def _present(value):
    # Existing boolean presence observations or raw addresses.
    return value if type(value) is bool else not _is_null_qword(value)


def _read_name(data, count):
    # A reached memcmp requires count readable bytes. Invalid buffers
    # are outside the input domain, never implicit empty strings.
    # Exact buffer types only: a list of byte values, a str, or a
    # bytes subclass spelling different bytes through __getitem__
    # is not the buffer memcmp reads (a memoryview over wider
    # elements likewise reinterprets its storage, and a strided
    # view is compacted by bytes() into a name that exists
    # nowhere contiguously in the caller's buffer).
    if type(data) not in (bytes, bytearray, memoryview) or (
            type(data) is memoryview and
            (data.itemsize != 1 or data.ndim != 1
             or not data.c_contiguous)):
        # bytes() flattens a multi-dimensional view into name
        # bytes memcmp never read as one buffer.
        raise TypeError("missing name bytes for memcmp")
    count = _exact_len("name length", count)
    data = bytes(data)
    if len(data) < count:
        raise ValueError("insufficient name bytes for memcmp")
    return data[:count]


class SsoString:
    """A libstdc++ std::string in short-string form.

    Layout: _M_p (+0x00), _M_length (+0x08), _M_local_buf (+0x10).
    """

    def __init__(self, ptr=None, length=0, buf=b""):
        self.ptr = ptr
        self.length = length
        self.buf = bytes(buf)

    def bytes(self):
        if self.length == 0:
            return b""
        if self.ptr == GLOBAL_BUFFER_ADDR:
            return self.buf[:self.length]
        return self.buf[:self.length]

    def __eq__(self, other):
        if not isinstance(other, SsoString):
            return False
        if self.length != other.length or self.buf != other.buf:
            return False
        if self.length == 0 and _is_null_qword(self.ptr):
            return _is_null_qword(other.ptr)
        return self.ptr == other.ptr

    def __repr__(self):
        return "SsoString(ptr=%#x, len=%d, buf=%r)" % (
            self.ptr if self.ptr is not None else 0, self.length, self.buf)


def initialize_default_name():
    """Replicate the initializer 0x61d2970.

    Stores, in order: "null" at +0x10, _M_p = self+0x10, "lptr"
    at +0x13 (overlapping the last byte of "null" with the same
    value, so the buffer reads "nullptr"), length 7 at +0x08, and
    a NUL at +0x17. Then registers the destructor with
    __cxa_atexit(func=~basic_string from GOT 0x64ed5d8,
    arg=0x6508980, dso=0x64efa20). Returns (string, atexit_record).
    """
    _pinned_constants()
    s = SsoString(ptr=GLOBAL_BUFFER_ADDR, length=GLOBAL_LEN,
                  buf=b"nullptr\x00")
    atexit = {
        "func_got": DTOR_GOT,
        "func": "~basic_string@GLIBCXX_3.4.21",
        "arg": GLOBAL_ADDR,
        "dso_handle": DSO_HANDLE,
    }
    return s, atexit


def is_default_name(name_bytes, name_len):
    """The length-then-memcmp test every consumer site applies.

    Length must equal 7 first; only then are the bytes compared
    with "nullptr". A length mismatch never reaches memcmp.
    """
    _pinned_constants()
    if _exact_len("name length", name_len) != GLOBAL_LEN:
        return False
    return _read_name(name_bytes, GLOBAL_LEN) == GLOBAL_TEXT


def string_equal(a, b):
    """Replicate 0x5e4bcf0: string equality.

    Lengths must match; a zero length is equal without memcmp;
    otherwise the bytes must compare equal.
    """
    _pinned_constants()
    a_bytes, a_len = _exact_name(a, "left name")
    b_bytes, b_len = _exact_name(b, "right name")
    if a_len != b_len:
        return False
    if a_len == 0:
        return True
    return _read_name(a_bytes, a_len) == _read_name(b_bytes, b_len)


def _hash_bytes(data, seed):
    """libstdc++ _Hash_bytes (MurmurHash64A) with the given seed.

    Used by map_find_name 0x5d66e30 on the hash path (> 20 entries).
    """
    if isinstance(data, memoryview):
        # A strided/reversed/multi-dimensional view would be gathered
        # or flattened by the slicing below, hashing bytes that are
        # not adjacent in the caller's buffer; only a contiguous
        # 1-D view spells the buffer.
        if data.ndim != 1 or not data.c_contiguous:
            raise ValueError("data must be a contiguous byte buffer")
        data = data.tobytes()
    m = 0xC6A4A7935BD1E995
    r = 47
    mask = 0xFFFFFFFFFFFFFFFF
    h = (seed ^ ((len(data) * m) & mask)) & mask
    nblocks = len(data) // 8
    for i in range(nblocks):
        k = int.from_bytes(data[i * 8:(i + 1) * 8], "little")
        k = (k * m) & mask
        k ^= (k >> r) & mask
        k = (k * m) & mask
        h ^= k
        h = (h * m) & mask
    tail = data[nblocks * 8:]
    if tail:
        h ^= int.from_bytes(tail.ljust(8, b"\x00"), "little")
        h = (h * m) & mask
    h ^= (h >> r) & mask
    h = (h * m) & mask
    h ^= (h >> r) & mask
    return h & mask


class MapEntry:
    """One unordered_map node: key string plus the mapped record.

    The record is the (name_ptr, name_len) pair the twins read at
    node +0x28 / +0x30.
    """

    def __init__(self, key, record):
        # The node key is the stored string's bytes: a list of
        # byte values or a subclass spelling other bytes is not
        # that key, and the record is the documented pair.
        _pinned_constants()
        if type(key) is not bytes:
            raise TypeError("map key must be exact bytes")
        # A node may carry no mapped record at all (None); when a
        # record is present it is the documented exact pair.
        if record is not None:
            _exact_name(record, "record")
        self.key = key
        self.record = record
        self.stored_hash = _hash_bytes(self.key, MAP_HASH_SEED)


def map_find_name(entries, name, bucket_count):
    """Replicate 0x5d66e30: unordered_map<string, record>::find.

    ``entries`` is the node list in bucket order; ``name`` is the
    (bytes, length) key. Up to 20 entries the binary walks linearly
    (length, then memcmp); above 20 it hashes the key with seed
    0xc70f6907, takes bucket = hash % bucket_count, and walks that
    chain comparing the stored hash, then length, then memcmp.
    Returns the matched MapEntry, or None.
    """
    _pinned_constants()
    if type(entries) is not list:
        raise ValueError("entries must be an exact list")
    if not entries:
        return None
    name = _exact_name(name)
    if len(entries) <= MAP_LINEAR_LIMIT:
        # 0x5d66e53 skips even the length load on a null head. For a
        # live node the zero-length walk does not touch the key buffer.
        for e in entries:
            if type(e) is not MapEntry:
                raise ValueError("entry must be an exact MapEntry")
            if string_equal((e.key, len(e.key)), name):
                return e
        return None
    name_ptr, name_len = name
    # The bucket count is the table's qword field, read only on
    # this hash path; zero would divide by zero in the binary.
    bucket_count = _exact_len("bucket count", bucket_count)
    if bucket_count == 0:
        raise ValueError("bucket count must be nonzero")
    name_bytes = _read_name(name_ptr, name_len) if name_len else b""
    h = _hash_bytes(name_bytes, MAP_HASH_SEED)
    bucket = h % bucket_count
    for e in entries:
        if type(e) is not MapEntry:
            raise ValueError("entry must be an exact MapEntry")
        if e.stored_hash % bucket_count != bucket:
            continue
        if e.stored_hash != h:
            continue
        if len(e.key) != name_len:
            continue
        if e.key[:name_len] == name_bytes[:name_len]:
            return e
    return None


def create_host_decision(name_bytes, name_len):
    """The name gate at the top of the create host 0x6077820.

    Returns "fresh" (build a fresh StatisticsImpl and install it),
    "release" (release the holder, Status 0), or "find" (run the
    registry Find path). The pthread_once init of the TLS keys runs
    before this gate and is a precondition, not a decision.
    """
    _pinned_constants()
    name_len = _exact_len("name length", name_len)
    if name_len == 0:
        return "fresh"
    if name_len == BASIC_STATISTICS_LEN and \
            _read_name(name_bytes, name_len) == BASIC_STATISTICS_TEXT:
        return "fresh"
    if is_default_name(name_bytes, name_len):
        return "release"
    return "find"


def resolver_host_decision(delegate_present, flag_byte_set,
                           resolver_name=None):
    """The default-name branches of the resolver host 0x607e710.

    delegate_present is (*(delegate) != 0); flag_byte_set is the
    +0x04 byte of the descriptor. Returns ("assign_default", None)
    when the delegate is null, ("clear", None) when the flag is set,
    otherwise ("assign_resolver", resolver_name).
    """
    _pinned_constants()
    if not _present(delegate_present):
        return ("assign_default", None)
    if _exact_bool("flag_byte_set", flag_byte_set):
        return ("clear", None)
    return ("assign_resolver", resolver_name)


def twin_decision(validator_result, kind_ac, kind_a8,
                  holder_present, wrapper_result, lookup_record,
                  flag_ah, base_entry, candidate_name, arg5_present):
    """The twin consumers 0x6086b70 / 0x60a7420 (one function).

    ``validator_result`` is the kind validator 0x60bf980's boolean;
    ``kind_ac`` / ``kind_a8`` are the descriptor's +0xac / +0xa8
    words; ``holder_present`` is (*(arg1+0x630) != 0);
    ``wrapper_result`` is the matcher wrapper 0x60bf5f0's boolean;
    ``lookup_record`` is the (ptr, len) pair map_find_name returned
    for the candidate name, or None; ``flag_ah`` is bits 8..15 of the
    descriptor's +0xb0 word; ``base_entry`` is *(arg5 + base) when
    arg5 is present, else None; ``candidate_name`` is the arg4 string
    the tail assigns on success. Returns (code, out_name, cleared):
    code 0/1, the output name assigned (or None), and whether the
    output string was cleared by the _M_replace on the way.
    """
    _pinned_constants()
    if _exact_bool("validator_result", validator_result):
        return _twin_tail(kind_a8, holder_present, lookup_record,
                          flag_ah, base_entry, candidate_name,
                          arg5_present, False)
    if not (1 <= _exact_word("kind_ac", kind_ac, 0xffffffff) <= 3):
        return (0, None, False)
    if not _present(holder_present) or _is_null_qword(lookup_record):
        return _twin_tail(kind_a8, holder_present, lookup_record,
                          flag_ah, base_entry, candidate_name,
                          arg5_present, True)
    if not _exact_bool("wrapper_result", wrapper_result):
        return (0, None, False)
    return _twin_tail(kind_a8, holder_present, lookup_record,
                      flag_ah, base_entry, candidate_name,
                      arg5_present, True)


def _twin_tail(kind_a8, holder_present, lookup_record, flag_ah,
               base_entry, candidate_name, arg5_present, cleared):
    """The kind-0x15/0x16 tail shared by both twins (0x6086c1a)."""
    if not (0x15 <= _exact_word("kind_a8", kind_a8, 0xffffffff) <= 0x16):
        return (1, None, cleared)
    if not _present(holder_present):
        return (1, None, cleared)
    # At 0x6086c57/5c/a8 all three bits dispatch to the same
    # qword load. A null argument bypasses both flags and load.
    if _present(arg5_present):
        if not (_exact_word("flag_ah", flag_ah, 0xff) & 0x0e) \
                or not _is_null_qword(base_entry):
            return (1, None, cleared)
    if _is_null_qword(lookup_record):
        return (1, None, cleared)
    rec_ptr, rec_len = _exact_name(lookup_record, "lookup record")
    if rec_len == 0:
        return (1, None, cleared)
    if is_default_name(rec_ptr, rec_len):
        return (1, None, cleared)
    return (0, candidate_name, False)


def matcher_wrapper_decision(matcher_code, kind, candidate,
                             matcher_name):
    """Replicate the matcher wrapper 0x60bf5f0's verdict.

    ``matcher_code`` is the Status code the matcher 0x60bb9a0
    returned (nonzero -> False); ``kind`` is the descriptor's +0xac
    word; ``candidate`` and ``matcher_name`` are (bytes, len) pairs.
    Only kinds 1..3 enter the matcher. Kinds 2 and 3 first accept
    the default name. On a miss both compare the supplied output.
    The descriptor kind is assumed stable across the matcher call.
    """
    _pinned_constants()
    kind = _exact_word("kind", kind, 0xffffffff)
    if not 1 <= kind <= 3 or _exact_word(
            "matcher_code", matcher_code, 0xff):
        return False
    # Kind 2 uses string_equal. Kind 3 inlines the same length gate.
    if kind in (2, 3) and string_equal(candidate, (GLOBAL_TEXT, GLOBAL_LEN)):
        return True
    return string_equal(candidate, matcher_name)


def release_host_decision(name_bytes, name_len):
    """The name gate at the top of the release host 0x6137290.

    Returns "clear" (release the holder, Status 0), "install"
    (install a fresh control block for the canonical name), or
    "find" (run the registry Find path).
    """
    _pinned_constants()
    name_len = _exact_len("name length", name_len)
    name_len = _exact_len("name length", name_len)
    if name_len == 0:
        return "clear"
    if is_default_name(name_bytes, name_len):
        return "clear"
    if name_len == CANONICAL_LEN and \
            _read_name(name_bytes, name_len) == CANONICAL_TEXT:
        return "install"
    return "find"


def find_entry_default_check(name_len, name_bytes):
    """The default-name site in find_entry 0x609e510 (0x609e567).

    Empty name, or length 7 with bytes "nullptr", clears the name
    string and the map and returns Status 0; anything else continues
    the normal Find path (mapped in #3485).
    """
    # Read the length at qword width first, as find_norm does:
    # False / 0.0 / an int subclass spelling 0 is not the size_t
    # field, and a wide-zero spelling (2**64) is the empty name.
    _pinned_constants()
    name_len = _exact_len("name length", name_len)
    if name_len == 0:
        return "clear"
    if is_default_name(name_bytes, name_len):
        return "clear"
    return "continue"


def find_norm_default_check(name_len, name_bytes):
    """The default-name site in find_norm 0x609a410 (0x609a45e).

    Empty name, or length 7 with bytes "nullptr", assigns the
    fallback name (harness input) into the output slot; anything
    else searches the name for '=' (mapped in #3488).
    """
    _pinned_constants()
    name_len = _exact_len("name length", name_len)
    if name_len == 0:
        return "assign_fallback"
    if is_default_name(name_bytes, name_len):
        return "assign_fallback"
    return "equals_search"


def matcher_default_check(flag_b1_set, flag_04_set):
    """The default-name site in the matcher 0x60bb9a0 (0x60bbc99).

    When the resolved record's +0xb1 flag bit 0 is set, or its +0x04
    byte is clear, the matcher assigns the global default name into
    the output string; otherwise it takes the other branch (mapped
    in #3485).
    """
    _pinned_constants()
    if _exact_bool("flag_b1_set", flag_b1_set) or not _exact_bool(
            "flag_04_set", flag_04_set):
        return "assign_default"
    return "other_branch"
