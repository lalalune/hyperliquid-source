"""Node #115 plain-table index builder model (RE-001).

Models the per-key record host 0x6198900 and the dump host 0x6198d40
of rocksdb/table/plain/plain_table_index.cc, together with their
callees: the chunked entry store (0x6198790), the run-length
HistogramImpl (0x606b130 via the thunk 0x606b1c0), the varint encoder
(0x61bd410), the serializer (0x6198370), the bucket-count computer
(0x6198230), the chain gather (0x6198290), rocksdb::Hash (0x61c34a0)
and the hex encoder (0x61c7e30).

Grounding: research/work-items/RE-001-plain-table-index-115/
(evidence packet: raw objdump excerpts, records.json, verify.py).
The hash is implemented from the binary disassembly; its
authoritative pin is dd12m54's open PR #3525
(RE-001-hash-entry-61c34a0-115) and is only referenced here.
The HistogramImpl family is re-shipped from open PR #3371 and the
hex encoder from open PR #3585 (originally #3561).

The owner struct is modelled with the fields the hosts actually
touch; the allocator behind (*owner)->vtable[0x18] is a
harness-supplied callback, and the +0x758 flag is an input (the
binary never sets it to 1 inside the pinned windows).
"""

import math
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()



HASH_SEED = 397
HASH_MIX = 0xC6A4A793
MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
EMPTY_BUCKET = 0x7FFFFFFF
MULTI_FLAG = 0x80000000
SOURCE_FILE = "table/plain/plain_table_index.cc"
TWO63 = 1 << 63
TWO64 = 1 << 64


class LengthError(Exception):
    """Raised where 0x606b6f0 throws std::length_error."""



_MISSING = object()


def _require_fields(obj, *names):
    # A field deleted after construction used to crash the read
    # path with AttributeError -- in several paths only after
    # earlier state had already moved -- instead of the
    # ValueError every other malformed state gets. Preflight
    # before any state moves.
    for name in names:
        if getattr(obj, name, _MISSING) is _MISSING:
            raise ValueError("state is missing field %r" % name)


def _u64(value):
    return value & MASK64


def _is_null_qword(value):
    # 0x6198504 / 0x6198531: test %rax,%rax checks 64-bit chain node pointers against 0.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _u32(value):
    return value & MASK32


def _sign_extend_byte(byte):
    return byte - 256 if byte >= 0x80 else byte


def rocksdb_hash(data, seed=HASH_SEED):
    """rocksdb::Hash(data, len, seed) at 0x61c34a0.

    h = (len * 0xc6a4a793) ^ seed; per 4-byte word w:
    h += w; h = (h * m) ^ ((h * m) >> 16). Tail of 1-3 bytes:
    h += sign_extend(data[k]) << (8 * k) for the remaining bytes,
    low byte first, then h = (h * m) ^ ((h * m) >> 24). A length
    that is a multiple of 4 returns h with no final mix, so
    Hash(b"", 397) == 397.
    """
    # The seed argument is the uint32_t in %edx: bits above bit 31
    # never reach the body, as the sibling model of this callee
    # (tools/hash_entry_61c34a0_115.py) already masks. Unmasked, a
    # seed of 2**32 + 397 widened h past 32 bits and the empty-input
    # return was 4294967693 instead of the dword result 397.
    if type(seed) is not int:
        raise ValueError("seed must be an exact integer")
    # The key slice is a byte string, like hex_encode below: a
    # list spelling hashed as the compact buffer, a bytes/bytearray
    # subclass can lie about its contents, and bytes() compacts a
    # strided view (or flattens a multi-dimensional one) into a
    # slice that exists nowhere contiguously in the caller's buffer.
    if type(data) not in (bytes, bytearray, memoryview) or (
            type(data) is memoryview and (data.ndim != 1
                                          or not data.c_contiguous)):
        raise ValueError("data must be an exact bytes-like slice")
    data = bytes(data)
    h = _u32(len(data) * HASH_MIX) ^ (seed & MASK32)
    pos = 0
    while pos + 4 <= len(data):
        word = int.from_bytes(data[pos:pos + 4], "little")
        h = _u32(h + word)
        mixed = _u32(h * HASH_MIX)
        h = mixed ^ (mixed >> 16)
        pos += 4
    tail = len(data) - pos
    if tail:
        for k in range(tail):
            h = _u32(h + (_sign_extend_byte(data[pos + k]) << (8 * k)))
        mixed = _u32(h * HASH_MIX)
        h = mixed ^ (mixed >> 24)
    return h


def hex_encode(data, flag):
    """Hex encoder 0x61c7e30: flag 0 raw-copies the slice; any other
    flag renders each byte as two UPPERCASE hex characters."""
    # The slice is a byte string and the flag an integer test:
    # a list/str spelling is not the slice (bytes([97, 98]) would
    # silently spell b"ab"), a bytes subclass can lie about its
    # contents, and True/0.0/"0" must not choose the arm by
    # equality with 0/1.
    if type(data) not in (bytes, bytearray, memoryview) or (
            type(data) is memoryview and (data.ndim != 1
                                          or not data.c_contiguous)):
        # bytes() compacts a strided view (or flattens a
        # multi-dimensional one) into a slice that exists
        # nowhere contiguously in the caller's buffer.
        raise ValueError("data must be an exact bytes-like slice")
    if type(flag) is not int:
        raise ValueError("flag must be an exact integer")
    data = bytes(data)
    # 0x61c7e5f: test %dl,%dl; je 0x61c7f48 inspects only the low byte.
    if (flag & 0xFF) == 0:
        return data
    return "".join("%02X" % b for b in data).encode("ascii")


def _u32_field(value, name):
    # The chunked-store entry fields are u32 values in the
    # 16-byte entry {u32 hash, u32 arg4, u64 next}: only an
    # exact int inside the u32 range spells one. An oversize
    # hash bucketed differently from the field it claims to
    # be (entry.hash % count on the unmasked value), a
    # negative or oversize arg4 crashed dump with a raw
    # OverflowError only after the record state had moved,
    # True aliased arg4 1, and a float/str spelling died
    # with a raw AttributeError/TypeError at dump instead of
    # refusing where the field is written.
    if type(value) is not int or not 0 <= value <= MASK32:
        raise ValueError("%s must be a u32 field value" % name)
    return value


def _varint_value(value):
    # The encoder argument is a uint32_t dword: only an exact int
    # spells it. True aliased 1, an int subclass masked through
    # its own __and__ (a face value of 127 encoded as 0), and a
    # float/str/None died with a raw TypeError instead of refusing.
    if type(value) is not int:
        raise ValueError("value must be an exact integer")
    return int.__and__(value, MASK32)


def varint_len(value):
    """Unsigned LEB128 length: 1 byte to 0x7f, 2 to 0x3fff, 3 to
    0x1fffff, 4 to 0xfffffff, else 5."""
    value = _varint_value(value)
    if value <= 0x7F:
        return 1
    if value <= 0x3FFF:
        return 2
    if value <= 0x1FFFFF:
        return 3
    if value <= 0xFFFFFFF:
        return 4
    return 5


def varint_encode(value):
    """Unsigned LEB128 encoding, as written by 0x61bd410."""
    value = _varint_value(value)
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def bucket_index(value, boundaries):
    """Bucket index 0x606afa0: std::lower_bound over the boundaries —
    the first index j with boundaries[j] >= value; value >= last
    boundary returns count - 1."""
    if value >= boundaries[-1]:
        return len(boundaries) - 1
    lo, hi = 0, len(boundaries)
    while lo < hi:
        mid = (lo + hi) // 2
        if boundaries[mid] < value:
            lo = mid + 1
        else:
            hi = mid
    return lo


def load_boundaries(path):
    """Read the 109 histogram boundaries from boundaries.tsv."""
    rows = []
    with open(path) as handle:
        header = handle.readline()
        assert _strip_strict(header) == "index\tboundary"
        for line in handle:
            index, value = line.split("\t")
            rows.append((int(index), int(value)))
    assert [index for index, _ in rows] == list(range(len(rows)))
    return [value for _, value in rows]


class Histogram:
    """HistogramImpl data subobject (0x606b130 and friends).

    min starts at the last boundary, max at 0, count/sum/sumsq at 0.
    """

    def __init__(self, boundaries):
        self.boundaries = list(boundaries)
        self.min = self.boundaries[-1]
        self.max = 0
        self.count = 0
        self.sum = 0
        self.sum_of_squares = 0
        self.buckets = [0] * len(self.boundaries)

    def record(self, value):
        _require_fields(self, "boundaries", "min", "max", "count", "sum", "sum_of_squares", "buckets")
        value = _u64(value)
        bucket = bucket_index(value, self.boundaries)
        self.buckets[bucket] = _u64(self.buckets[bucket] + 1)
        if value < self.min:
            self.min = value
        if value > self.max:
            self.max = value
        self.count = _u64(self.count + 1)
        self.sum = _u64(self.sum + value)
        self.sum_of_squares = _u64(self.sum_of_squares + value * value)

    def average(self):
        _require_fields(self, "count", "sum")
        if self.count == 0:
            return 0.0
        # 0x606b540: sum (+0x18) and count (+0x10) convert to double
        # separately (0x606b55e/0x606b56c) before the divsd at
        # 0x606b571; exact int/int division rounds the rational
        # instead and can land 1 ulp away for large qwords.
        return float(self.sum) / float(self.count)

    def stddev(self):
        _require_fields(self, "count", "sum", "sum_of_squares")
        if self.count == 0:
            return 0.0
        # 0x606b60b..0x606b640: count, sum, and sum_of_squares each convert
        # to double before mulsd/subsd/divsd; squaring self.sum as an exact
        # Python int diverges whenever self.sum exceeds 2**53.
        count = float(self.count)
        sum_f = float(self.sum)
        variance = (count * float(self.sum_of_squares) - sum_f * sum_f) / (count * count)
        if variance < 0.0:
            return 0.0
        return math.sqrt(variance)

    def percentile(self, pct):
        """Percentile 0x606b260, clamped to [min, max]; an empty
        bucket returns its lower boundary; past the last bucket
        returns (double)max; an empty histogram returns 0.0."""
        _require_fields(self, "boundaries", "min", "max", "count", "sum", "sum_of_squares", "buckets")
        threshold = float(self.count) * (float(pct) / 100.0)
        if len(self.buckets) == 0:
            return float(self.max)
        running = 0
        for index, bucket_count in enumerate(self.buckets):
            prev_running = running
            running = _u64(running + bucket_count)
            # 0x606b2a4..0x606b2ad / 0x606b2ee..0x606b2fb: cvtsi2sd converts
            # the running u64 total to double before comisd against threshold.
            if float(running) >= threshold:
                if index == 0:
                    lower = 0
                else:
                    lower = self.boundaries[index - 1]
                upper = self.boundaries[index]
                if bucket_count == 0:
                    value = float(lower)
                else:
                    value = (float(lower)
                             + ((threshold - float(prev_running)) / float(bucket_count))
                             * float(upper - lower))
                return min(max(value, float(self.min)), float(self.max))
        return float(self.max)

    def median(self):
        return self.percentile(50.0)

    def to_string(self):
        """Renderer 0x606b6f0: the exact ToString text form."""
        _require_fields(self, "boundaries", "min", "max", "count", "sum", "sum_of_squares", "buckets")
        lines = []
        lines.append("Count: %d Average: %.4f  StdDev: %.2f\n"
                     % (self.count, self.average(), self.stddev()))
        if self.count == 0:
            lines.append("Min: %d  Median: %.4f  Max: %d\n"
                         % (0, self.median(), 0))
        else:
            lines.append("Min: %d  Median: %.4f  Max: %d\n"
                         % (self.min, self.median(), self.max))
        lines.append("Percentiles: P50: %.2f P75: %.2f P99: %.2f "
                     "P99.9: %.2f P99.99: %.2f\n"
                     % (self.percentile(50.0), self.percentile(75.0),
                        self.percentile(99.0), self.percentile(99.9),
                        self.percentile(99.99)))
        lines.append("-" * 54 + "\n")
        if self.count:
            per_unit = 100.0 / float(self.count)
            running = 0
            for index, bucket_count in enumerate(self.buckets):
                if bucket_count == 0:
                    continue
                # 0x606b977: add %rax,%r15 wraps cumulative sum mod 2**64.
                running = _u64(running + bucket_count)
                if index == 0:
                    lower, bracket = 0, "["
                else:
                    lower, bracket = self.boundaries[index - 1], "("
                upper = self.boundaries[index]
                pct = float(bucket_count) * per_unit
                cum_pct = float(running) * per_unit
                lines.append("%c %7d, %7d ] %8d %7.3f%% %7.3f%% "
                             % (bracket, lower, upper, bucket_count, pct, cum_pct))
                # 0x606ba1f..0x606ba56 / 0x606bb30..0x606bb42: convert
                # pct / 5.0 + 0.5 to unsigned size_t via cvttsd2si (with
                # 2**63 subsd/cvttsd2si/btc fixup; values >= 2**64 produce
                # cvttsd2si indefinite 0x8000000000000000 whose btc $0x3f
                # yields 0) before _M_replace_aux's max_size guard.
                bar_f = pct / 5.0 + 0.5
                if bar_f >= float(TWO64):
                    bar = 0
                elif bar_f >= float(TWO63):
                    bar = (int(bar_f - float(TWO63)) ^ TWO63) & MASK64
                else:
                    bar = int(bar_f) & MASK64
                out_len = sum(len(part) for part in lines)
                if 0x3FFFFFFFFFFFFFFF - out_len < bar:
                    raise LengthError("basic_string::_M_replace_aux")
                lines.append("#" * bar + "\n")
        return "".join(lines)


class Entry:
    """One 16-byte chunked-store entry: {u32 hash, u32 arg4, u64 next}."""

    __slots__ = ("hash", "arg4", "next")

    def __init__(self, hash_value, arg4):
        self.hash = _u32_field(hash_value, "hash")
        self.arg4 = _u32_field(arg4, "arg4")
        self.next = None


class ChunkedStore:
    """The +0x728 chunked entry store (0x6198790 / 0x61985f0).

    entries_per_chunk is the chunk capacity; chunks grow by
    appending a fresh chunk when the current one fills.
    """

    def __init__(self, entries_per_chunk):
        self.entries_per_chunk = entries_per_chunk
        self.chunks = [[]]
        self.used_in_last = 0

    def append(self, hash_value, arg4):
        _require_fields(self, "entries_per_chunk", "chunks", "used_in_last")
        if self.used_in_last != self.entries_per_chunk:
            self.chunks[-1].append(Entry(hash_value, arg4))
            self.used_in_last += 1
        else:
            self.chunks.append([Entry(hash_value, arg4)])
            self.used_in_last = 1

    def entries(self):
        _require_fields(self, "chunks")
        out = []
        for chunk in self.chunks:
            out.extend(chunk)
        return out

    def total(self):
        _require_fields(self, "chunks")
        return sum(len(chunk) for chunk in self.chunks)


class PlainTableIndex:
    """The plain-table index builder owner (record host 0x6198900
    and dump host 0x6198d40).

    allocate(total) must return a writable bytearray of at least
    total bytes (the allocator behind (*owner)->vtable[0x18]).
    log_records collects (level, text) pairs the hosts log through
    0x5fceda0; nothing is printed.
    """

    def __init__(self, boundaries, entries_per_chunk=4, sample_interval=0,
                 bucket_gate=0, ratio=0.0, allocate=None):
        self.boundaries = list(boundaries)
        self.histogram = Histogram(boundaries)
        self.store = ChunkedStore(entries_per_chunk)
        self.last_key = b""
        self.stored_hash = 0
        self.total_keys = 0
        self.run_length = 0
        self.flag_758 = False
        self.flag_759 = False
        self.sample_interval = sample_interval
        self.bucket_gate = bucket_gate
        self.ratio = ratio
        self.bucket_count = 0
        self.suffix_size = 0
        self.allocate = allocate or (lambda total: bytearray(total))
        self.log_records = []

    def _log(self, level, text):
        _require_fields(self, "log_records")
        self.log_records.append((level, text))

    def _counter_path(self):
        # 0x6198a20..0x6198a4c: add $0x1,%eax (u32 run_length);
        # test %rcx,%rcx; je 0x6198a45 -> movb $0x1,0x759(%rbx).
        # When sample_interval (+0x768) is 0, flag_759 is set
        # unconditionally; otherwise it is set when run_length is
        # divisible by sample_interval.
        self.run_length = _u32(self.run_length + 1)
        interval = _u64(self.sample_interval)
        if interval == 0 or self.run_length % interval == 0:
            self.flag_759 = True
        self.flag_758 = False

    def _main_body(self, key, arg4):
        self.run_length = 0
        self.last_key = hex_encode(key, 0)
        self.stored_hash = rocksdb_hash(key, HASH_SEED)
        self.flag_759 = True
        self.store.append(self.stored_hash, arg4)
        self.flag_759 = False
        self._counter_path()

    def record_key(self, key, arg4):
        """Record host 0x6198900: track runs of identical keys,
        record the finished run length into the histogram on a key
        change, and append one (hash, arg4) entry per new (or
        re-sampled) key."""
        _require_fields(self, "boundaries", "histogram", "store", "last_key", "stored_hash",
                         "total_keys", "run_length", "flag_758", "flag_759",
                         "sample_interval", "bucket_gate", "ratio",
                         "bucket_count", "suffix_size", "allocate", "log_records")
        _require_fields(self.histogram, "boundaries", "min", "max", "count", "sum", "sum_of_squares", "buckets")
        _require_fields(self.store, "entries_per_chunk", "chunks", "used_in_last")
        # arg4 is stored as the entry's u32 field on the
        # flag_758, new-key and re-sample paths: refuse an
        # unspellable spelling before total_keys, the
        # histogram or last_key move. On the same-key
        # counter path arg4 is never stored and stays
        # unread, as before.
        if (self.flag_758 or self.flag_759
                or hex_encode(key, 0) != self.last_key):
            _u32_field(arg4, "arg4")
        if self.flag_758:
            self.total_keys = _u32(self.total_keys + 1)
            self._main_body(key, arg4)
            return
        if hex_encode(key, 0) != self.last_key:
            self.total_keys = _u32(self.total_keys + 1)
            self.histogram.record(self.run_length)
            self._main_body(key, arg4)
        else:
            if self.flag_759:
                self.store.append(self.stored_hash, arg4)
                self.flag_759 = False
            self._counter_path()

    def compute_bucket_count(self):
        """Bucket-count computer 0x6198230."""
        _require_fields(self, "bucket_gate", "ratio", "total_keys")
        if _u64(self.bucket_gate) == 0 or self.ratio <= 0.0:
            self.bucket_count = 1
            return 1
        prod = _u32(self.total_keys) * (1.0 / self.ratio)
        # 0x6198274 cvttsd2si %xmm1,%rax: NaN / inf / out-of-i64-range yields
        # 0x8000000000000000 whose low 32 bits (%eax) are 0; +1 -> 1.
        if (math.isnan(prod) or math.isinf(prod)
                or prod >= float(1 << 63) or prod < float(-(1 << 63))):
            truncated = 0
        else:
            truncated = int(prod)
        self.bucket_count = _u32(truncated + 1)
        return self.bucket_count

    def dump(self):
        """Dump host 0x6198d40: gather the chains, record the final
        run, render and log the histogram, serialize the index.
        Returns (buffer, size)."""
        _require_fields(self, "boundaries", "histogram", "store", "last_key", "stored_hash",
                         "total_keys", "run_length", "flag_758", "flag_759",
                         "sample_interval", "bucket_gate", "ratio",
                         "bucket_count", "suffix_size", "allocate", "log_records")
        _require_fields(self.histogram, "boundaries", "min", "max", "count", "sum", "sum_of_squares", "buckets")
        _require_fields(self.store, "entries_per_chunk", "chunks", "used_in_last")
        for entry in self.store.entries():
            _require_fields(entry, "hash", "arg4", "next")
        # The gather and serializer read each entry's hash
        # and arg4 as u32 fields: an entry field respelled
        # after append (slots stay assignable) must refuse
        # before bucket_count, the chains, the histogram
        # or the log move, not crash raw mid-serialize.
        for entry in self.store.entries():
            _u32_field(entry.hash, "hash")
            _u32_field(entry.arg4, "arg4")
        self.bucket_count = self.compute_bucket_count()
        count = self.bucket_count
        heads = [None] * count
        counts = [0] * count
        for entry in self.store.entries():
            bucket = entry.hash % count
            entry.next = heads[bucket]
            heads[bucket] = entry
            counts[bucket] += 1
        self.suffix_size = _u32(
            sum(c * 4 + varint_len(c) for c in counts if c > 1))
        self.histogram.record(self.run_length)
        text = self.histogram.to_string()
        self._log(1, "[%s:101] Number of Keys per prefix Histogram: %s"
                  % (SOURCE_FILE, text))
        buffer = self.serialize(heads, counts)
        return buffer

    def serialize(self, heads, counts):
        """Serializer 0x6198370: [varint bucket_count][varint
        key_count][bucket_count x u32 slots][suffix area]."""
        _require_fields(self, "bucket_count", "total_keys",
                        "suffix_size", "allocate", "log_records")
        for head in heads:
            node = head
            while not _is_null_qword(node):
                _require_fields(node, "arg4", "next")
                node = node.next
        count = _u32(self.bucket_count)
        total_keys = _u32(self.total_keys)
        suffix_size = _u32(self.suffix_size)
        # 0x6198409..0x6198428: total is computed at 32-bit width then
        # zero-extended (`mov %esi,%esi`) before calling allocate(total).
        total = _u32(varint_len(count) + varint_len(total_keys)
                     + suffix_size + count * 4)
        self._log(0, "[%s:156] Reserving %u bytes for plain table's sub_index"
                  % (SOURCE_FILE, suffix_size))
        buf = self.allocate(total)
        pos = 0
        for value in (count, total_keys):
            encoded = varint_encode(value)
            buf[pos:pos + len(encoded)] = encoded
            pos += len(encoded)
        slot_base = pos
        suffix_base = slot_base + count * 4
        suffix_off = 0
        for index in range(count):
            c = _u32(counts[index])
            if c == 0:
                slot = EMPTY_BUCKET
            elif c == 1:
                slot = _u32(heads[index].arg4)
            else:
                slot = _u32(suffix_off) | MULTI_FLAG
                write_at = suffix_base + suffix_off
                encoded = varint_encode(c)
                buf[write_at:write_at + len(encoded)] = encoded
                write_at += len(encoded)
                # 0x61984ee..0x619853f: `neg %edx; jns` skips the chain write
                # when (-c) is non-negative as int32 (c > 0x80000000);
                # otherwise walks at most `c` nodes placing node k at slot
                # `c - 1 - k` down to slot 0 (stopping early on null node).
                node = heads[index]
                if c <= 0x80000000 and not _is_null_qword(node):
                    slot_idx = c - 1
                    while not _is_null_qword(node) and slot_idx >= 0:
                        slot_pos = write_at + slot_idx * 4
                        buf[slot_pos:slot_pos + 4] = _u32(node.arg4).to_bytes(4, "little")
                        node = node.next
                        slot_idx -= 1
                suffix_off = _u32(suffix_off + len(encoded) + c * 4)
            buf[slot_base + index * 4: slot_base + index * 4 + 4] = \
                slot.to_bytes(4, "little")
        self._log(0, "[%s:202] hash table size: %u, suffix_map length %u"
                  % (SOURCE_FILE, count, suffix_size))
        return bytes(buf[:total])
