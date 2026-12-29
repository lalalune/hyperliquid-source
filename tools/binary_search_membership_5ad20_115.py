"""Model of node #115 routine 0x5d5ad20: binary-search membership test
over a sorted array of 0x20-byte records.

Representation: a record is a pair (buffer, length), mirroring the
routine's record layout: data pointer at +0x00, length at +0x08.
Only the first ``length`` bytes of the buffer take part in a
comparison; the remaining 16 bytes of each 0x20-byte record are
never read by the routine and are not modelled. A range is a list
of records in the order the routine walks them; the search is a
lower-bound search, so it is meaningful on a range ordered by the
same record comparison (an assumption the routine itself does not
check).

Comparison, exactly as the routine pins it: compare the shorter
of the two effective byte strings first (the routine's memcmp
over min(len_a, len_b)); on a tie, compare lengths, with the
difference clamped to the int32 range the routine enforces
(loop: a difference at or above 2**31 counts as non-negative,
below -2**31 counts as negative; tail: a difference above
INT_MAX counts as positive, below INT_MIN counts as negative).

``present(records, key)`` returns True exactly when the range
holds a record equal to the key: the loop finds the first record
not less than the key, and the tail check returns True exactly
when the key is not less than that candidate.
"""

INT_MAX = 0x7FFFFFFF
INT_MIN = -0x80000000


def _byte_sign(a, b):
    """Sign of the byte-string comparison over the shared prefix."""
    n = min(len(a), len(b))
    x, y = a[:n], b[:n]
    if x < y:
        return -1
    if x > y:
        return 1
    return 0


def _effective(record):
    # A record is the documented (buffer, length) pair: a list
    # spelling unpacks the same way but is not that pair.
    if type(record) is not tuple or len(record) != 2:
        raise ValueError("record must be a (buffer, length) pair")
    buffer, length = record
    # The buffer is the record's data pointer target: only a
    # bytes-like buffer models it. bytes() alone would alias an
    # int buffer to that many NUL bytes (bytes(2) == b"\x00\x00",
    # a false exact match for a NUL key) and raise TypeError for
    # a str/None buffer instead of this refusal.
    if type(buffer) not in (bytes, bytearray, memoryview):
        raise ValueError("record buffer must be bytes-like")
    if type(buffer) is memoryview:
        try:
            itemsize = buffer.itemsize
        except ValueError:
            # A released view raises ValueError from itemsize
            # itself; refuse it with the same static refusal as
            # any other malformed buffer instead of leaking the
            # raw released-view error.
            raise ValueError("record buffer must be bytes-like") from None
        if itemsize != 1:
            raise ValueError("record buffer must be bytes-like")
    # A strided view is not the contiguous data-pointer target:
    # bytes() would compact every other byte into a record the
    # routine never held, spelling a false exact match. A
    # multi-dimensional (or 0-d) view is C-contiguous yet
    # flattens through bytes() the same way, spelling a record
    # nobody stored flat.
    if type(buffer) is memoryview and (buffer.ndim != 1
                                       or not buffer.c_contiguous):
        raise ValueError("record buffer must be contiguous")
    data = bytes(buffer)
    if type(length) is not int:
        raise ValueError("record length outside buffer")
    # The length at +0x08 is a qword.
    length &= (1 << 64) - 1
    if length > len(data):
        raise ValueError("record length outside buffer")
    return data[:length]


def record_less(elem, key):
    """True when elem < key under the routine's loop comparison."""
    a, b = _effective(elem), _effective(key)
    sign = _byte_sign(a, b)
    if sign != 0:
        return sign < 0
    diff = len(a) - len(b)
    if diff >= 0x80000000:
        return False
    return diff < 0


def key_less_candidate(key, cand):
    """True when key < cand under the routine's tail comparison."""
    a, b = _effective(key), _effective(cand)
    sign = _byte_sign(a, b)
    if sign != 0:
        return sign < 0
    # The tail clamp is the routine's int32 range: a rebound or
    # deleted module constant is not that range -- INT_MAX=-2
    # made a shorter key compare not-less than its candidate,
    # reporting a false exact match, and a deleted constant
    # crashed raw. Checked only on the equal-prefix arm that
    # reads the clamp; a differing prefix stays unread.
    if type(globals().get("INT_MAX")) is not int or \
            globals().get("INT_MAX") != 0x7FFFFFFF or \
            type(globals().get("INT_MIN")) is not int or \
            globals().get("INT_MIN") != -0x80000000:
        raise ValueError("length-clamp constants are not the int32 range")
    diff = len(a) - len(b)
    if diff > INT_MAX:
        return False
    if diff < INT_MIN:
        return True
    return diff < 0


def lower_bound(records, key):
    """Index of the first record not less than key (len if none)."""
    # The range is the documented list of records: a dict range
    # is searched by integer key and a tuple range is not the
    # walked array. Checked before the empty arm, which still
    # leaves the key itself unread.
    if type(records) is not list:
        raise ValueError("records must be an exact list")
    # 0x5d5ad4f skips the key loads for an empty interval.
    first, count = 0, len(records)
    while count > 0:
        step = count // 2
        mid = first + step
        if record_less(records[mid], key):
            first = mid + 1
            count = count - step - 1
        else:
            count = step
    return first


def present(records, key):
    """True when the range holds a record equal to key."""
    index = lower_bound(records, key)
    if index >= len(records):
        return False
    return not key_less_candidate(key, records[index])
