"""Model of node #115's probe-gated lookup (RE-014, 0x5f0d050),
validated against node #94's merged packet (0x516ca20, PR #2009).

Semantics pinned from the #115 window disassembly (see
research/work-items/RE-014-probe-gated-lookup-115/):

- host +0xc18 null returns 0 at once, with nothing else done;
- the member comes from the 0x5f0b050 thunk (null unless the
  options argument +0x35 and host +0xa60 are both zero, else the
  sharded access 0x5f0a9c0 by contract); a null member skips key
  handling;
- the key slice is range start..end-8; the transform 0x5f32900
  result (by contract) max-updates the stack-arg-0x18 output (only
  when larger) and, when the r8 string argument is non-null,
  replaces that string wholesale with the pair looked up from the
  member +0x68 table via the member +0x90 pointer;
- the probe slice is range start with length
  (end - start - 8) - (host +0x10 object) +0x28; a null table at
  host +0xc60 skips the probe; host +0x30 byte zero takes the
  virtual variant (predicate virtual, then transform virtual whose
  result is hashed), nonzero takes the direct-hash variant; the
  loop is the #94 probe exactly (base, two-bit mask, ror 12,
  round 0 always tested);
- a probe hit calls the driver 0x5f0ce10 (by contract); a miss
  stores the literal qword 0x00ffffffffffffff to the stack-arg-0x20
  output slot and, when the r9-object flag says so, installs the
  {6, 0, null} record into the r9 object (skipped when its first
  byte is already 2; the post-move temporary free is dead because
  the move zeroes the temporary pointer);
- after the driver returns, the -0x82 out byte is the return
  value and the -0x81 out byte gates the same status install;
- the epilogue releases a non-null member through its +0x8
  virtual, destroys the timer record when its start value is
  nonzero, and returns the -0x82 byte.

The hash 0x61c34a0 is byte-identical to node #94's 0x5422e70, so
its transcription here is the #115 function itself, not a borrow:
eax = length * 0xc6a4a793 XOR seed; per 4-byte word: add the word,
multiply by 0xc6a4a793, xor with (value >> 16); tail bytes are
sign-extended (movsbl) and added with shifts 0/8/16, final multiply
by 0xc6a4a793, xor with (value >> 24). Empty input returns the seed.

Contract callees (the transform, the probe virtuals, the driver)
are injected as callables, so the tests exercise the pinned
control flow and arithmetic without claiming those callees'
internals. Perf counters are recorded as path events; the TLS
byte > 1 gate on the +0x120/+0x200/+0x208 counters is documented
in the packet README.
"""

SEED = 0xBC9F1D34
MASK_CONST = 0x9E3779B97F4A7C13
HASH_MULT = 0xC6A4A793
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
MISS_LITERAL = 0x00FFFFFFFFFFFFFF

def _exact(value, name, mask=MASK64):
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _is_null_pointer(value):
    # A pointer slot is a qword: None or an exact integer wrapping
    # to zero at 64 bits is the null pointer; opaque tokens and
    # nonzero values stay live.
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _bytes_like(value, name):
    # A native byte buffer: str/list spellings never alias, and a
    # multi-byte-format memoryview is measured in underlying bytes.
    # Exact buffers only: memoryview(value) alone accepts any
    # buffer-protocol object (an array, a __buffer__ spelling),
    # and tobytes() compacts a strided or multi-dimensional view
    # into a byte string that exists nowhere contiguous in the
    # buffer, so hash115 would hash gathered bytes the native
    # pointer/length pair never named.
    if type(value) in (bytes, bytearray):
        return bytes(value)
    if type(value) is memoryview and value.ndim == 1 \
            and value.c_contiguous:
        return value.tobytes()
    raise ValueError("%s must be a bytes-like buffer" % name)


def _pinned(name, expected):
    # HASH_MULT is the 0xc6a4a793 multiplier hash115 seeds and steps
    # with, MASK_CONST the golden-ratio constant probe_check derives its
    # two-bit mask from, SEED and MISS_LITERAL the recorded probe
    # seed/miss values, and MASK32/MASK64 the widths each step wraps at:
    # rebound or deleted, another multiplier or mask passed as the
    # recorded probe lookup.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('SEED', 0xbc9f1d34)
    _pinned('MASK_CONST', 0x9e3779b97f4a7c13)
    _pinned('HASH_MULT', 0xc6a4a793)
    _pinned('MASK64', 0xffffffffffffffff)
    _pinned('MASK32', 0xffffffff)
    _pinned('MISS_LITERAL', 0xffffffffffffff)

def ror64(value, bits):
    _pinned_constants()
    value = _exact(value, "value")
    bits = _exact(bits, "rotate count", 0xFF) & 63
    if bits == 0:
        return value
    return ((value >> bits) | (value << (64 - bits))) & MASK64


def hash115(data, seed):
    """Node #115 hash 0x61c34a0: (bytes, seed) -> 32-bit hash."""
    _pinned_constants()
    data = _bytes_like(data, "hash input")
    eax = ((len(data) * HASH_MULT) & MASK32) ^ _exact(
        seed, "hash seed", MASK32)
    nwords = len(data) // 4
    for i in range(nwords):
        word = int.from_bytes(data[i * 4:(i + 1) * 4], "little")
        eax = (eax + word) & MASK32
        eax = (eax * HASH_MULT) & MASK32
        eax ^= eax >> 16
    tail = data[nwords * 4:]
    # The body loads tail bytes with movsbl: each contributes its
    # signed value (a 0xff tail byte adds -1, not 255), as pinned
    # by the dedicated model tools/hash_entry_61c34a0_115.py.
    def s8(byte):
        return byte - 0x100 if byte >= 0x80 else byte
    if len(tail) >= 3:
        eax = (eax + (s8(tail[2]) << 16)) & MASK32
    if len(tail) >= 2:
        eax = (eax + (s8(tail[1]) << 8)) & MASK32
    if len(tail) >= 1:
        edx = (eax + s8(tail[0])) & MASK32
        edx = (edx * HASH_MULT) & MASK32
        eax = edx ^ (edx >> 24)
    return eax


def probe_check(words, count, rounds, hash32):
    """Return True on a probe hit, False on a miss.

    Mirrors the #115 window loop exactly: base = (count * hash32)
    >> 32, the two-bit mask of hash32 * MASK_CONST rotated right 12
    after each passing round, round 0 always tested even when
    rounds is 0.
    """
    # The probe table words are an exact list/tuple of qwords:
    # a dict would alias slots by key and a list subclass can
    # spell a different word on each round's read.
    _pinned_constants()
    if type(words) not in (list, tuple):
        raise ValueError("probe words must be an exact list/tuple")
    count = _exact(count, "probe count", MASK32)
    rounds = _exact(rounds, "probe rounds", MASK32)
    hash32 = _exact(hash32, "hash", MASK32)
    base = (count * hash32) >> 32
    prod = (hash32 * MASK_CONST) & MASK64
    k = 0
    while True:
        mask = (1 << (prod & 63)) | (1 << ((prod >> 6) & 63))
        index = base ^ k
        if index >= len(words):
            raise ValueError("probe word index out of range")
        word = _exact(words[index], "probe word")
        if k + 1 < rounds:
            if mask & (~word & MASK64):
                return False
            prod = ror64(prod, 12)
            k += 1
            continue
        return (mask & (~word & MASK64)) == 0


def probe_length(range_start, range_end, holder_adj):
    """Probe slice length: (end - start - 8) - holder +0x28."""
    return ((_exact(range_end, "range end")
             - _exact(range_start, "range start") - 8)
            - _exact(holder_adj, "holder +0x28")) & MASK64


def key_slice_length(range_start, range_end):
    """Key slice length: end - start - 8 (trailer stripped)."""
    return (_exact(range_end, "range end")
            - _exact(range_start, "range start") - 8) & MASK64


def pair_index(member90_ptr, table18_base):
    """Index into the 16-byte pair array from the +0x90 pointer."""
    return ((_exact(member90_ptr, "member +0x90 pointer")
             - _exact(table18_base, "table base")) & MASK64) // 8


def thunk_guard(options_35, host_a60):
    """The 0x5f0b050 guard: member only when both bytes are zero."""
    return (_exact(options_35, "options byte", 0xFF) == 0
            and _exact(host_a60, "host byte", 0xFF) == 0)


def move_record(dst, src):
    """Model of 0x5f05310: move a {6-byte header, pointer} record.

    dst and src are [header_bytes_6, pointer] lists. The source is
    zeroed, the destination's previous pointer is returned so the
    caller can free it (the window's caller then frees the moved
    temporary pointer, which is already null, so that free is dead).
    A source equal to the destination returns None unchanged.
    """
    if dst is src:
        return None
    # Records are [header, pointer] lists: a tuple record
    # crashes the stores with a raw TypeError, a dict record
    # reads by key, and a list subclass can spell its slots.
    if type(dst) is not list or len(dst) != 2:
        raise ValueError("record destination must be an exact "
                         "[header, pointer] list")
    if type(src) is not list or len(src) != 2:
        raise ValueError("record source must be an exact "
                         "[header, pointer] list")
    # The header is 6 raw bytes and the pointer a qword (or null):
    # validate both before either record changes.
    header = _bytes_like(src[0], "record header")
    if len(header) != 6:
        raise ValueError("record header must be 6 bytes")
    pointer = None if src[1] is None else _exact(src[1],
                                                  "record pointer")
    # The old pointer handed back is a qword too (or null), and
    # the header keeps the destination's buffer type.
    old_pointer = None if dst[1] is None else _exact(
        dst[1], "old record pointer")
    dst[0] = bytearray(header) if isinstance(dst[0], bytearray) \
        else header
    dst[1] = pointer
    src[0] = b"\x00" * 6
    src[1] = None
    return old_pointer


class LookupResult(object):
    def __init__(self):
        self.return_value = 0
        self.events = []
        self.counters = {"plus_0x120": 0, "plus_0x200": 0, "plus_0x208": 0}
        self.out_max = None
        self.out_string = None
        self.out_sentinel = None
        self.status = None


def scan(host_c18, member, range_start, range_end, holder_adj,
         out_max, out_string, pairs, table18_base, member90_ptr,
         transform_result, probe_table, raw_mode, r9_first_byte,
         predicate_result, transform_pair, hash_fn, driver,
         timer_start):
    """Run the pinned #115 lookup flow.

    Arguments mirror the merged #94 model's scan (PR #2009; removed
    from the tree by the 8fd8db68 migration, now in Git history),
    with the #115 miss literal: out_sentinel is
    0x00ffffffffffffff, not -1.
    """
    res = LookupResult()
    res.out_max = out_max
    res.out_string = out_string
    res.out_sentinel = None
    # host +0xc18 is a pointer slot: only the null spellings
    # (None, False, or an exact integer wrapping to zero) take
    # the early gate. Truthiness would also take it for a
    # falsy opaque token ("", [], 0.0) the slot never spelled.
    if host_c18 is False or _is_null_pointer(host_c18):
        res.return_value = 0
        res.events.append("early_gate")
        return res
    # Entry bytes are exact-read before any event/mutation; the
    # raw-mode byte only where this path reads it (a probe table
    # is present), so a refused spelling leaves outputs untouched.
    r9_first_byte = _exact(r9_first_byte, "r9 first byte", 0xFF)
    timer_start = _exact(timer_start, "timer start")
    if not _is_null_pointer(probe_table):
        raw_mode = _exact(raw_mode, "raw-mode byte", 0xFF)
        # The probe table is the modelled record: a subclass can
        # spell its words/count/rounds, and a foreign table
        # crashes the reads with a raw TypeError/KeyError.
        if type(probe_table) is not dict:
            raise ValueError("probe table must be an exact dict")
        for field in ("words", "count", "rounds"):
            if field not in probe_table:
                raise ValueError("probe table is missing %r" % field)
    out82 = 0
    out81 = 0
    member_resolved = not _is_null_pointer(member)
    if member_resolved:
        if transform_result is not None:
            # The transform result max-updates a qword output
            # slot: refuse a bool/float/str spelling instead of
            # storing it as the max or crashing the comparison.
            transform_result = _exact(transform_result,
                                      "transform result")
            if type(out_max) is not list or not out_max:
                raise ValueError("out max must be an exact "
                                 "one-element list")
            if transform_result > _exact(out_max[0], "out max"):
                replacement = None
                if out_string is not None:
                    # Validate the whole string replacement
                    # before the max store, so a refused
                    # spelling cannot leave the max updated
                    # with the string unreplaced.
                    if type(pairs) not in (list, tuple):
                        raise ValueError("pairs must be an exact "
                                         "list/tuple")
                    if type(out_string) is not list or not out_string:
                        raise ValueError("out string must be an "
                                         "exact one-element list")
                    # The max and string outs are distinct slots:
                    # one list spelling both would take the max
                    # store and then have it overwritten by the
                    # string replacement, losing the new max.
                    if out_string is out_max:
                        raise ValueError("out max and out string "
                                         "must be distinct slots")
                    idx = pair_index(member90_ptr, table18_base)
                    if idx >= len(pairs):
                        raise ValueError("pair index out of range")
                    replacement = pairs[idx]
                out_max[0] = transform_result
                if out_string is not None:
                    out_string[0] = replacement
                    res.events.append("string_replaced")
            else:
                res.events.append("max_unchanged")
    out81 = 1 if r9_first_byte == 6 else 0
    # The probe slice length is read only where the probe
    # hashes: a null probe table and the predicate-false arm
    # never touch the range fields, so a malformed range
    # cannot refuse those arms.
    probe_len = None
    hit = None
    driver_called = False
    if _is_null_pointer(probe_table):
        driver_called = True
    elif raw_mode:
        if not callable(hash_fn):
            raise ValueError("hash function is not callable")
        probe_len = probe_length(range_start, range_end, holder_adj)
        hash32 = hash_fn(range_start, probe_len, SEED)
        hit = probe_check(probe_table["words"], probe_table["count"],
                          probe_table["rounds"], hash32)
    else:
        # The virtual predicate result is a byte (a bool is the
        # pinned Python spelling of it): a truthy string/list
        # must not take the hash arm by truthiness.
        if type(predicate_result) is bool:
            predicate_byte = 1 if predicate_result else 0
        elif type(predicate_result) is int:
            predicate_byte = predicate_result & 0xFF
        else:
            raise ValueError("predicate result must be a bool or "
                             "exact integer byte")
        if not predicate_byte:
            driver_called = True
        else:
            # The transform returns a (pointer, length) pair:
            # unpacking alone would hash a dict by its keys or
            # a list by its elements.
            if type(transform_pair) is not tuple or \
                    len(transform_pair) != 2:
                raise ValueError("transform pair must be an exact "
                                 "(pointer, length) tuple")
            ptr, length = transform_pair
            if not callable(hash_fn):
                raise ValueError("hash function is not callable")
            hash32 = hash_fn(ptr, length, SEED)
            hit = probe_check(probe_table["words"], probe_table["count"],
                              probe_table["rounds"], hash32)
    if hit is False:
        res.counters["plus_0x208"] += 1
        res.events.append("probe_miss")
        res.out_sentinel = MISS_LITERAL
        if out81:
            install_status(res, r9_first_byte)
        driver_called = False
    if hit is True:
        res.counters["plus_0x200"] += 1
        res.events.append("probe_hit")
        driver_called = True
    if driver_called:
        if not callable(driver):
            raise ValueError("driver is not callable")
        res.events.append("driver_called")
        driver_result = driver()
        # The driver writes the -0x82/-0x81 out bytes: unpacking
        # alone would read a dict by its keys or a list by its
        # elements, and a wide/bool spelling is not the byte.
        if type(driver_result) is not tuple or len(driver_result) != 2:
            raise ValueError("driver must return an exact "
                             "(out82, out81) tuple")
        out82 = _exact(driver_result[0], "driver out82 byte", 0xFF)
        out81 = _exact(driver_result[1], "driver out81 byte", 0xFF)
        if out82:
            res.events.append("driver_done")
        elif out81:
            install_status(res, r9_first_byte)
    res.counters["plus_0x120"] += 1
    res.return_value = out82
    if member_resolved:
        res.events.append("member_released")
    if timer_start:
        res.events.append("timer_destroyed")
    return res


def install_status(res, r9_first_byte):
    """The status-6 install: skipped when the first byte is already 2."""
    if _exact(r9_first_byte, "r9 first byte", 0xFF) == 2:
        res.events.append("status_skip_byte2")
        return
    res.status = (b"\x06\x00\x00\x00\x00\x00", None)
    res.events.append("status6_installed")
