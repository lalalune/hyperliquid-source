"""Node #115 bisect leaf.

Maps RE-001 window 0x5f6bba0 (106 bytes) from the digest-verified
node #115 binary (work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Object layout (all offsets are from the object base):

  +0xad8  begin pointer of the record array.
  +0xae0  end pointer of the record array.

Each record is 16 bytes. The key of a record is reached through two
loads: the record's first qword is an element pointer, and the key is
the first qword at the address held in the element's first qword, i.e.
key = [[record]]. Only that first qword chain is read; no other
record or element field is touched.

Search rule, stated literally from the native loop:

  diff = (end - begin) as a wrapping 64-bit difference, read signed.
  If diff <= 0 (signed), return the begin index at once, without
  reading any record.
  Otherwise let count = diff >> 4 (arithmetic shift over a span
  the model has already required to be a whole number of
  16-byte records), and run:

    lo = begin index; remaining = count
    loop:
      half = remaining >> 1 (arithmetic; remaining > 0 at the loop head)
      mid = lo + half
      key = [[record[mid]]]
      if key >= target (unsigned):
          if half == 0: return lo
          remaining = half
      else:
          remaining = remaining - half - 1
          lo = mid + 1
          if remaining > 0: continue
          return lo

  The result is the index of the first record whose key is >= the
  target under unsigned comparison, or the index one past the last
  record examined when every examined key is below the target. For a
  well-formed array (byte span exactly 16 * record count) that is the
  usual lower bound, or the record count when the target exceeds all
  keys.

Notes on fidelity:

  * The comparison is unsigned (jae on the native cmp). A key with
    its high bit set is above every key without it, which a signed
    reading would reverse.
  * The loop is reproduced exactly, not replaced by an idealised
    lower bound. The array holds whole 16-byte records, so its
    byte span is a multiple of 16: a span that is not is refused
    with BisectLeafError instead of being floored by the shift
    (a span of 8 still probed the first record and aliased a
    16-byte span, spans of 24 and 40 aliased 16 and 32, and a
    span of -8 aliased the empty range). Whole-record spans,
    including zero and negative multiples, keep the native
    behaviour below.
  * The native code reads memory without checks. The model raises
    BisectLeafError instead when the loop would read past the
    supplied records or when a record entry is missing. A key or
    the target is read at unsigned 64-bit width, like the byte
    span: bits above bit 63 are not in the qword the unsigned
    compare reads, so a target of 2**64 is the target 0 and a
    key of -1 is the key 2**64 - 1. A non-integer key or target
    still raises.
"""


MASK64 = (1 << 64) - 1

def _pinned(name, expected):
    # MASK64 is the qword width of the key, target
    # and byte span: rebound, keys/targets/spans
    # truncated at a byte mask and the lower bound
    # spelled another record.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)



class BisectLeafError(Exception):
    """Raised for inputs the native code would read unchecked."""


def _u64(value):
    # Exact int only: bool and int subclasses are refused, since a
    # subclass can override __and__ and corrupt the qword mask below
    # (e.g. mask a target/key to 0), which no native qword can do.
    if type(value) is not int:
        raise BisectLeafError("value is not an integer: %r" % (value,))
    # Key ([[record]]) and target are qwords compared unsigned:
    # read them at 64-bit width, as the byte span already is.
    _pinned('MASK64', 18446744073709551615)
    return value & MASK64


def _s64(value):
    _pinned('MASK64', 18446744073709551615)
    value &= MASK64
    return value - (1 << 64) if value >> 63 else value


def bisect_leaf(records, target, byte_span=None):
    """Return the lower-bound index for target over records.

    records is the list of record keys in array order, i.e. the
    [[record]] qword of each 16-byte record. target is the unsigned
    64-bit key sought. byte_span overrides the native (end - begin)
    byte difference; it defaults to 16 * len(records).
    """
    if byte_span is None:
        if type(records) is not list:
            raise BisectLeafError("records is not a list: %r" % (records,))
        span = 16 * len(records)
    else:
        if type(byte_span) is not int:
            raise BisectLeafError("byte_span is not an integer: %r"
                                  % (byte_span,))
        _pinned('MASK64', 18446744073709551615)
        span = byte_span & MASK64
    diff = _s64(span)
    # The range holds whole 16-byte records (begin/end bracket
    # the record array and the loop steps record by record), so
    # its span is a multiple of 16: an 8-byte span still probed
    # the first record and aliased a one-record range, a 24-byte
    # span aliased one record and a 40-byte span two, and a
    # -8-byte span aliased the empty range -- counts no
    # whole-record range can spell. Refuse spans no whole-record
    # range can spell; zero and negative multiples keep the
    # native non-positive arm below, records and target unread.
    if diff % 16:
        raise BisectLeafError(
            "byte span is not a whole number of 16-byte records")
    if diff <= 0:
        # The native loop returns the begin index at once on a
        # non-positive span, without reading any record -- or the
        # target qword, which only the compare inside the loop reads.
        return 0
    # The loop is about to read records: only the exact list of
    # record keys models the array.  A bytes records would be
    # searched as its byte values, a dict as its integer keys,
    # and a list subclass spells the probed [[record]] qwords
    # through __getitem__/__len__ instead of holding them.
    if type(records) is not list:
        raise BisectLeafError("records is not a list: %r" % (records,))
    target = _u64(target)
    remaining = diff >> 4
    lo = 0
    while True:
        half = remaining >> 1
        mid = lo + half
        if mid < 0 or mid >= len(records):
            raise BisectLeafError(
                "loop would read past the supplied records (mid=%d, "
                "records=%d)" % (mid, len(records)))
        # The qword load at 0x5f6bbde only touches the selected record.
        key = _u64(records[mid])
        if key >= target:
            if half == 0:
                return lo
            remaining = half
        else:
            remaining = remaining - half - 1
            lo = mid + 1
            if remaining > 0:
                continue
            return lo
