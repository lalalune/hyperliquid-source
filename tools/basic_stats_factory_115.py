"""RE-001: create a Statistics object by name through the global
ObjectLibrary (node #115).

Bounded question: how does node #115 build a ``Statistics`` object
when a caller asks for one by name, and what does the registered
``BasicStatistics`` factory pin down about that object?

Behaviour, pinned from the node #115 binary
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):

  * Host 0x6077820: on first use it runs the once-init 0x6075bc0
    (``rocksdb::RegisterBuiltinStatistics`` lambda) through
    ``pthread_once`` on flag 0x6506238, then dispatches on the
    name: empty or ``"BasicStatistics"`` is constructed directly
    through ctor 0x6071a00; any other name goes through the
    registry lookup 0x609e510.
  * Once-init 0x6075bc0: locks the default ObjectLibrary (singleton
    accessor 0x61f8b60), builds a PatternEntry named
    ``"BasicStatistics"`` and a FactoryEntry holding the creator
    0x6071ba0 and the std::function manager 0x606fa50, and appends
    the entry to the ``"Statistics"`` vector in the registry map
    (map-op 0x5fd1da0, vector-grow 0x5fd17c0).
  * Ctor 0x6071a00: a 0x70-byte StatisticsImpl (vptr 0x64d2d88,
    byte 3 at +0x20, options-record vector at +0x8, std::string at
    +0x28, shared_ptr slot at +0x30, mutex at +0x38, shard store
    at +0x60). It appends the ``"StatisticsOptions"`` record
    (0x6099ce0) and builds the ticker shard store (0x60716d0).
  * Creator 0x6071ba0: builds a fresh StatisticsImpl and installs
    it into the caller's ``Statistics*`` slot, deleting any old
    occupant through the destructor 0x6070ea0.
  * PatternEntry::Matches (0x61f8670) via helper 0x61f8430 and
    sub-matcher 0x61f8280: the registered entry has empty
    sub-pattern vectors, so it matches exactly ``"BasicStatistics"``;
    the helper also supports prefix-plus-token patterns (modes 2
    substring, 3 integer, 4 float).
  * Destructor 0x6070ea0: destroys the shard store, the mutex and
    the +0x30 shared_ptr; the counted_ptr vtables
    (0x64d2ec8 / 0x64d2f00) dispose the object through it.

Evidence packet: research/work-items/RE-001-basic-stats-factory-115/
"""
def _startswith_strict(value, prefix, *args):
    """startswith() that refuses an empty computed prefix.

    value.startswith(prefix) with a computed prefix that happens to
    be "" (or b"", an empty tuple, or a tuple containing "") matches
    every value: "anything".startswith("") is True, so a prefix that
    silently collapsed to empty -- a missing field, a stripped
    marker, an empty config entry -- turns this check into an
    unconditional pass instead of failing where the prefix was
    produced. Reject an empty prefix; a non-empty prefix (including
    a tuple of non-empty prefixes and the optional start/end slice
    arguments) delegates unchanged to value.startswith.
    """
    prefixes = prefix if isinstance(prefix, tuple) else (prefix,)
    if not prefixes or any(isinstance(p, (str, bytes)) and not p
                           for p in prefixes):
        raise ValueError(
            "startswith prefix is empty; refusing an unconditional "
            "match for %r" % (value,))
    return value.startswith(prefix, *args)



# --- Pinned addresses (node #115) -------------------------------------

HOST = 0x6077820
REGISTER_ONCE = 0x6075BC0
ONCE_FLAG = 0x6506238
STATS_CTOR = 0x6071A00
CREATOR = 0x6071BA0
MANAGER = 0x606FA50
REGISTRY_DEFAULT = 0x61F8B60
MAP_OP = 0x5FD1DA0
VECTOR_GROW = 0x5FD17C0
MUTEX_INIT = 0x60D50C0
SHARD_STORE = 0x60716D0
OPTIONS_RECORD = 0x6099CE0
STATS_DTOR = 0x6070EA0
STATS_DTOR_DELETE = 0x6071040

STATISTICS_IMPL_SIZE = 0x70
STATISTICS_IMPL_VPTR = 0x64D2D88
COUNTED_IMPL_VPTR = 0x64D2EC8
COUNTED_STATS_VPTR = 0x64D2F00
FACTORY_ENTRY_VPTR = 0x64D2E98
PATTERN_ENTRY_VPTR = 0x64D8ED0

SHARD_SIZE = 0xCE40
SHARD_BLOCK_HEAD = 0x40
SHARD_ALLOC_LIMIT = 0x9EE009EE009E

# The third field of the "StatisticsOptions" record is a BSS address
# whose identity is not pinned by this packet (open unknown).
OPTIONS_RECORD_OPAQUE = 0x6506200


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact(value, name, mask=MASK64):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _slot(obj, name):
    try:
        return object.__getattribute__(obj, name)
    except AttributeError:
        raise ValueError("missing %s slot" % name)


def _text(value, name):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s must be exact text" % name)
    return value


def shard_bits_for(hardware_concurrency):
    """Shard-bit count chosen by 0x60716d0 (0x60716fc..0x6071713).

    hardware_concurrency() returns an unsigned 32-bit dword in %eax, which
    0x60716fc..0x6071713 compares as a signed int32:
    - int32(%eax) <= 8 (including 0x80000000..0xffffffff) takes
      jle 0x607187c -> 3 bits (8 shards).
    - 9..0x40000000 -> smallest bits in 4..30 with (1 << bits) >= int32.
    - 0x40000001..0x7fffffff -> 32-bit shl/jl loop never terminates
      (1 << 31 is negative in signed int32 and %cl wraps mod 32);
      raises ValueError.
    """
    if type(hardware_concurrency) is not int or hardware_concurrency < 0:
        raise ValueError("hardware concurrency must be an exact count")
    hw32 = hardware_concurrency & 0xFFFFFFFF
    signed = hw32 - (1 << 32) if hw32 >= 0x80000000 else hw32
    if signed <= 8:
        return 3
    if signed > 0x40000000:
        raise ValueError(
            "hardware concurrency %#x does not terminate in 0x6071708..0x6071713"
            % hw32
        )
    bits = 4
    while (1 << bits) < signed:
        bits += 1
    return bits


def shard_block_size(shard_bits):
    """Allocation size for a shard store: count * 0xce40 + 0x40."""
    if type(shard_bits) is not int or not 0 <= shard_bits <= 63:
        raise ValueError("shard bits must be an exact count 0..63")
    return (1 << shard_bits) * SHARD_SIZE + SHARD_BLOCK_HEAD


class StatisticsImpl:
    """The 0x70-byte object built by ctor 0x6071a00."""

    def __init__(self, hardware_concurrency=8, name=""):
        self.vptr = STATISTICS_IMPL_VPTR
        self.size = STATISTICS_IMPL_SIZE
        # +0x8/+0x10/+0x18: options-record vector (begin/end/capacity).
        self.options_records = []
        # +0x20: byte 3.
        self.flags_byte = 3
        # +0x28: std::string member; the creator passes a zeroed
        # 16-byte slot, i.e. the empty string.
        self.name = _text(name, "statistics name")
        # +0x30: shared_ptr slot (control block or None).
        self.shared_slot = None
        # +0x38: mutex (unlocked after construction).
        self.mutex_locked = False
        # +0x60: shard store (0x60716d0).
        self.shard_bits = shard_bits_for(hardware_concurrency)
        self.shard_count = 1 << self.shard_bits
        self.shard_block_size = shard_block_size(self.shard_bits)
        self.shards = [0] * self.shard_count
        self.destroyed = False
        self.append_options_record()

    def append_options_record(self):
        """0x6099ce0: append {"StatisticsOptions", obj+0x28, opaque}."""
        records = _slot(self, "options_records")
        if type(records) is not list:
            raise ValueError("options records must be the exact vector")
        records.append(
            ("StatisticsOptions", _text(_slot(self, "name"), "statistics name"),
             OPTIONS_RECORD_OPAQUE))

    def destroy(self):
        """Destructor 0x6070ea0: destroy shards, mutex, shared slot."""
        destroyed = _slot(self, "destroyed")
        if type(destroyed) is not bool:
            raise ValueError("destroyed flag must be an exact bool")
        if destroyed:
            return
        self.destroyed = True
        self.shards = []
        self.mutex_locked = False
        # 0x6070f3a..0x6070f7a: counted release of the +0x30 control.
        shared = self.shared_slot
        self.shared_slot = None
        if isinstance(shared, CountedPtr):
            shared.release()
        # 0x6070f87..0x6070fe3: every 0x30-byte record's string is freed,
        # then the +0x8 vector storage itself.
        self.options_records = []


class CountedPtr:
    """A shared_ptr control block (0x18 bytes).

    +0x0: counted_ptr vtable, +0x8: use 1 / weak 1 packed as
    0x100000001, +0x10: the managed object. _M_dispose deletes the
    object through its destructor; _M_destroy deletes the block.
    """

    def __init__(self, obj, vptr):
        if _is_null_qword(obj):
            obj = None
        elif type(obj) is not StatisticsImpl:
            raise ValueError("managed object must be an exact StatisticsImpl")
        self.vptr = _exact(vptr, "vtable")
        self.obj = obj
        self.use_count = 1
        self.weak_count = 1
        self.disposed = False
        self.destroyed = False

    def release(self):
        """The counted release inlined at 0x6070f43..0x6070f7a.

        (1, 1) zeroes both counts, then disposes and destroys.
        Otherwise the use count drops; its last owner runs 0x5d35070:
        dispose, reload and drop the weak count, and destroy the
        control block only when that was the last weak reference.
        """
        # Counts are signed dwords, validated before decrement;
        # releasing at zero refuses instead of going negative.
        use = _exact(_slot(self, "use_count"), "use count", 0xFFFFFFFF)
        if use >= (1 << 31):
            use -= 1 << 32
        weak = _exact(_slot(self, "weak_count"), "weak count", 0xFFFFFFFF)
        if weak >= (1 << 31):
            weak -= 1 << 32
        if use <= 0:
            raise ValueError("release of a zero use count")
        if weak <= 0:
            raise ValueError("release with a non-positive weak count")
        if use == 1 and weak == 1:
            self.use_count = 0
            self.weak_count = 0
            self.dispose()
            self.destroy()
            return
        self.use_count = use - 1
        if use == 1:
            self.dispose()
            weak = _exact(_slot(self, "weak_count"), "weak count", 0xFFFFFFFF)
            self.weak_count = (weak - 1) & 0xFFFFFFFF
            if weak == 1:
                self.destroy()

    def dispose(self):
        """_M_dispose: delete the managed object (0x6070ea0)."""
        obj = _slot(self, "obj")
        disposed = _slot(self, "disposed")
        if type(disposed) is not bool:
            raise ValueError("disposed flag must be an exact bool")
        if _is_null_qword(obj):
            obj = None
        elif type(obj) is not StatisticsImpl:
            raise ValueError("managed object must be an exact StatisticsImpl")
        if obj is not None and not disposed:
            self.disposed = True
            obj.destroy()
            self.obj = None

    def destroy(self):
        """_M_destroy: delete the 0x18-byte control block."""
        self.destroyed = True


def submatch(mode, pattern, query, pos):
    """Sub-pattern matcher 0x61f8280.

    ``mode`` is the mode handed in by the helper loop (the
    previous record's +0x20 field, initially 2); ``pattern`` is
    the current 0x28-byte record's string field. Returns the
    position after the consumed text, or -1 on failure.

    Mode 2 matches the record text literally at ``pos``. Every
    other mode finds the record text at or after ``pos + 1``
    (the token before it is at least one character) and
    validates the token ``query[pos:found]``: mode 3 requires
    an integer (optional '-' then digits), mode 4 a float
    (optional '-', digits with at most one '.'), any other
    mode accepts the token unchecked. The return value is the
    position just after the record text.

    Positions and lengths are byte counts: the sizes compared at
    0x61f828b..0x61f8294 are std::string sizes, so the text is
    measured in UTF-8 bytes.
    """
    mode = _exact(mode, "sub-pattern mode", 0xFFFFFFFF)
    pattern = _text(pattern, "pattern").encode("utf-8")
    query = _text(query, "query").encode("utf-8")
    if type(pos) is not int or pos < 0:
        raise ValueError("pos must be an exact count")
    if pos + len(pattern) > len(query):
        return -1
    if mode == 2:
        # Literal: the query text at pos must start with pattern
        # (0x61f83b8); no end-of-query requirement here.
        if query[pos:pos + len(pattern)] != pattern:
            return -1
        return pos + len(pattern)
    # Find the record text at or after pos + 1 (0x61f8380); an
    # empty record text "finds" at pos + 1 (0x61f82af).
    if pattern:
        found = query.find(pattern, pos + 1)
        if found == -1:
            return -1
    else:
        found = pos + 1
    if mode == 3 or mode == 4:
        # Validate the token before the record text
        # (0x61f8330 integer / 0x61f82d9 float): optional '-'
        # then at least one digit, every character consumed.
        i = pos
        if i < len(query) and query[i] == 0x2D:
            i += 1
        if i >= found or found > len(query):
            return -1
        digits = 0
        seen_dot = False
        while i < found:
            ch = query[i]
            if 0x30 <= ch <= 0x39:
                digits += 1
            elif mode == 4 and ch == 0x2E and not seen_dot:
                seen_dot = True
            else:
                return -1
            i += 1
        if digits == 0:
            return -1
    return found + len(pattern)


class PatternEntry:
    """A 0x70-byte PatternEntry (vptr 0x64d8ed0).

    +0x8: name string, +0x28: name-length copy, +0x30: vector of
    additional 0x20-byte patterns, +0x48: exact-match flag,
    +0x50: prefix offset, +0x58: vector of 0x28-byte sub-pattern
    records. The registered "BasicStatistics" entry has both
    vectors empty, flag 1 and offset 0.
    """

    def __init__(self, name, flag=1, offset=0, extra_patterns=(),
                 sub_patterns=()):
        self.vptr = PATTERN_ENTRY_VPTR
        self.name = _text(name, "pattern name")
        # std::string size: UTF-8 bytes, not code points.
        self.name_length = len(self.name.encode("utf-8"))
        # +0x48 is one byte (cmpb $0 at 0x61f8550): read the flag
        # at byte width so wide spellings wrap (0x100 reads as 0).
        self.flag = _exact(flag, "exact-match flag", 0xFF)
        self.offset = _exact(offset, "prefix offset")
        # Snapshot and validate both pattern vectors.
        if type(extra_patterns) not in (list, tuple) or type(sub_patterns) not in (list, tuple):
            raise ValueError("pattern vectors must be exact sequences")
        for entry in list(extra_patterns) + list(sub_patterns):
            if type(entry) not in (list, tuple) or len(entry) != 2:
                raise ValueError("pattern vector entries must be exact pairs")
        self.extra_patterns = [
            (_text(pattern, "extra pattern"),
             _exact(prefix_len, "prefix length"))
            for pattern, prefix_len in extra_patterns]
        self.sub_patterns = [
            (_exact(mode, "sub-pattern mode", 0xFFFFFFFF),
             _text(text, "sub-pattern text"))
            for mode, text in sub_patterns]

    def _helper(self, pattern, prefix_len, query):
        """Helper 0x61f8430 for one (pattern, prefix_len) pair.

        prefix_len is compared with the query's std::string size
        (0x61f868b, 0x61f845c, 0x61f8580), so both are byte counts."""
        query_text = _text(query, "query")
        pattern = _text(pattern, "pattern").encode("utf-8")
        prefix_len = _exact(prefix_len, "prefix length")
        query = query_text.encode("utf-8")
        sub_patterns = _slot(self, "sub_patterns")
        if type(sub_patterns) is not list:
            raise ValueError("sub-patterns must be the exact vector")
        if not sub_patterns:
            # Empty sub-pattern vector: the stored length must equal
            # the query length and the bytes must match exactly
            # (0x61f8580; the flag is not consulted on this path).
            return prefix_len == len(query) and pattern == query
        if prefix_len == len(query):
            # Whole query equals the pattern: the flag gates it
            # (0x61f8550); the sub-patterns are not consulted.
            return _exact(_slot(self, "flag"), "exact-match flag", 0xFF) != 0 \
                and pattern == query
        # 0x61f8469 add %rdx,%rax: the sum wraps at qword width.
        offset = _exact(_slot(self, "offset"), "prefix offset")
        if (offset + prefix_len) & ((1 << 64) - 1) > len(query):
            return False
        # Native 0x61f84b4: min(input.size, pattern_len) - pattern.size
        # must be 0, so pattern_len must equal the pattern length
        # exactly; a longer prefix_len never matches.
        if len(pattern) != prefix_len or not _startswith_strict(query, pattern):
            return False
        pos = prefix_len
        # The loop (0x61f84d3) hands each record the previous
        # record's mode, starting from mode 2; the record's own
        # mode is loaded only after its submatch call
        # (0x61f84f6) and validates the final token in the
        # tail (0x61f8598).
        mode = 2
        for entry in sub_patterns:
            if type(entry) not in (list, tuple) or len(entry) != 2:
                raise ValueError("sub-pattern entries must be exact pairs")
            record_mode, text = entry
            pos = submatch(mode, text, query_text, pos)
            if pos == -1:
                return False
            mode = _exact(record_mode, "sub-pattern mode", 0xFFFFFFFF)
        if mode == 2:
            return pos == len(query)
        if pos > len(query):
            return False
        if mode != 0 and pos == len(query):
            return False
        if mode == 3 or mode == 4:
            # Tail token (0x61f85c8 integer / 0x61f8623 float):
            # optional '-' then at least one digit, consuming
            # the rest of the query.
            i = pos
            if i < len(query) and query[i] == 0x2D:
                i += 1
            if i >= len(query):
                return False
            digits = 0
            seen_dot = False
            while i < len(query):
                ch = query[i]
                if 0x30 <= ch <= 0x39:
                    digits += 1
                elif mode == 4 and ch == 0x2E and not seen_dot:
                    seen_dot = True
                else:
                    return False
                i += 1
            return digits > 0
        return True

    def matches(self, query):
        """Slot 2 (0x61f8670): own name, then each extra pattern."""
        query = _text(query, "query")
        if self._helper(_slot(self, "name"), _slot(self, "name_length"), query):
            return True
        extra_patterns = _slot(self, "extra_patterns")
        if type(extra_patterns) is not list:
            raise ValueError("extra patterns must be the exact vector")
        for entry in list(extra_patterns):
            if type(entry) not in (list, tuple) or len(entry) != 2:
                raise ValueError("extra pattern entries must be exact pairs")
            pattern, prefix_len = entry
            if self._helper(pattern, prefix_len, query):
                return True
        return False

    def entry_name(self):
        """Slot 3 (0x61f8120): the name string's data pointer."""
        return _text(_slot(self, "name"), "pattern name")


class FactoryEntry:
    """A 0x30-byte FactoryEntry<Statistics> (vptr 0x64d2e98).

    +0x8: PatternEntry*, +0x10..+0x1f: zero, +0x20: manager
    0x606fa50, +0x28: creator 0x6071ba0.
    """

    def __init__(self, pattern):
        if type(pattern) is not PatternEntry:
            raise ValueError("pattern must be a PatternEntry")
        self.vptr = FACTORY_ENTRY_VPTR
        self.pattern = pattern
        self.manager = MANAGER
        self.creator = CREATOR
        self.functor_slots_zero = True

    def create(self, slot, hardware_concurrency=8):
        """Creator 0x6071ba0: build a fresh StatisticsImpl, install
        it into the caller's Statistics* slot, deleting any old
        occupant through 0x6070ea0. The name/unique_ptr arguments
        are ignored. The ctor call at 0x6071bda reaches the shard
        store (0x6071a85), which reads the machine's concurrency
        itself (0x60716ed), exactly as on the host's direct path."""
        # Slot and old occupant validate before building/installing.
        if type(slot) is not _Slot:
            raise ValueError("slot must be a Statistics slot")
        old = slot.get()
        if _is_null_qword(old):
            old = None
        elif type(old) is not StatisticsImpl:
            raise ValueError("old occupant must be an exact StatisticsImpl")
        obj = StatisticsImpl(hardware_concurrency=hardware_concurrency)
        slot.set(obj)
        if old is not None:
            old.destroy()
        return obj

    def destroy(self):
        """Destructor 0x606fad0: destroy the std::function via
        manager op 3, then delete the PatternEntry."""
        self.pattern = None


class ObjectLibrary:
    """The default ObjectLibrary behind singleton 0x61f8b60.

    The registry map (unordered_map at object+0x28) maps a type
    name to a vector of FactoryEntry pointers. Guard byte
    0x6509108 and holder 0x6509110 make the singleton construct
    exactly once; the holder's 0x90-byte control block carries
    the "default" name and the map (bucket count 1, float 1.0).
    """

    def __init__(self):
        self.name = "default"
        self.map = {}
        self.locked = False

    def register(self, type_name, entry):
        """The once-init append: map-op 0x5fd1da0 finds (or
        creates) the vector for type_name; 0x5fd17c0 grows it
        when full; the entry is appended (replacing any entry
        already present for that key)."""
        type_name = _text(type_name, "type name")
        if type(entry) is not FactoryEntry:
            raise ValueError("entry must be a FactoryEntry")
        registry = _slot(self, "map")
        if type(registry) is not dict:
            raise ValueError("registry map must be the exact map")
        if type_name in registry and type(registry[type_name]) is not list:
            raise ValueError("factory vector is malformed")
        self.locked = True
        try:
            vec = registry.setdefault(type_name, [])
            if type(vec) is not list:
                raise ValueError("factory vector is malformed")
            vec.append(entry)
        finally:
            self.locked = False

    def factories_for(self, type_name):
        registry = _slot(self, "map")
        if type(registry) is not dict:
            raise ValueError("registry map must be the exact map")
        vec = registry.get(_text(type_name, "type name"), [])
        if type(vec) is not list:
            raise ValueError("factory vector is malformed")
        return list(vec)


class _DefaultLibrary:
    """Function-local static behind 0x61f8b60."""

    def __init__(self):
        self._library = None
        self._constructed = False

    def get(self):
        constructed = _slot(self, "_constructed")
        if type(constructed) is not bool:
            raise ValueError("constructed flag must be an exact bool")
        if not constructed:
            self._library = ObjectLibrary()
            self._constructed = True
        return _slot(self, "_library")


_default_library = _DefaultLibrary()
_once_done = False


def reset_for_tests():
    """Test-only reset of the once-init state."""
    global _once_done
    _default_library._library = None
    _default_library._constructed = False
    _once_done = False


def register_builtin_statistics():
    """Once-init 0x6075bc0: register the BasicStatistics factory
    under the "Statistics" key of the default library."""
    global _once_done
    if _once_done:
        return
    library = _default_library.get()
    pattern = PatternEntry("BasicStatistics")
    entry = FactoryEntry(pattern)
    library.register("Statistics", entry)
    _once_done = True


def create_by_name(name, hardware_concurrency=8):
    """Host 0x6077820: create a Statistics object by name.

    Runs the once-init first, then: empty name or
    "BasicStatistics" is constructed directly (ctor 0x6071a00)
    with a fresh shared_ptr control block (use 1 / weak 1);
    any other name goes through the registry lookup 0x609e510,
    which finds the factory whose pattern matches and runs its
    creator. Returns (status, counted_ptr_or_None): status is
    "ok" or "not_found".
    """
    # Name and concurrency validate before the once-init side effect.
    name = _text(name, "statistics name")
    shard_bits_for(hardware_concurrency)
    register_builtin_statistics()
    library = _default_library.get()
    if name == "" or name == "BasicStatistics":
        obj = StatisticsImpl(hardware_concurrency=hardware_concurrency)
        return "ok", CountedPtr(obj, COUNTED_IMPL_VPTR)
    for entry in library.factories_for("Statistics"):
        if type(entry) is not FactoryEntry or type(_slot(entry, "pattern")) is not PatternEntry:
            raise ValueError("registry entry must hold an exact PatternEntry")
        if entry.pattern.matches(name):
            slot = _Slot()
            entry.create(slot, hardware_concurrency)
            return "ok", CountedPtr(slot.get(), COUNTED_IMPL_VPTR)
    return "not_found", None


class _Slot:
    """A Statistics* slot (the creator's rdx argument)."""

    def __init__(self, value=None):
        self._value = value

    def get(self):
        return _slot(self, "_value")

    def set(self, value):
        self._value = value
