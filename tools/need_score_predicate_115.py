

def _exact_index(container, index):
    # rows[True] is rows[1] and rows[-1] is the last row, so
    # a bool or negative index reads as the row it does not
    # spell instead of refusing like any other out-of-range
    # index. Indexes are exact non-negative integers.
    if type(index) is not int or index < 0:
        raise ValueError('index is not an exact non-negative integer')
    return container[index]

"""Node #115 need-score predicate at 0x5dbd6d0 (RE-001).

Literal model of the whole predicate, extracted from the digest-verified
node #115 work binary (work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The predicate takes one object (rsi; rdi is never read) and returns 1 or 0.
It first checks five "need" sums, each of the shape
((first - second) >> 4 arithmetic on the wrapped 64-bit difference)
+ base, where first/second are the operands in native instruction
order (mov first, sub second), and returns 1 as soon as any sum is
nonzero. When all five sums are zero
it scans the double array at [obj+0xf38] under a bound recomputed on
every iteration by the level gate at 0x5f6b720 (already pinned by #2330):
the gate returns 0 when the flag byte at obj+0xa90 is set, else
signed32(obj+0x10) - 2 (wrapping 32-bit). The scan reads scores[i] for
i = 0, 1, ... while the bound is >= i (signed 32-bit compare) and
returns 1 as soon as a score is >= 1.0 (rodata double at 0x4592b0);
a NaN score does not satisfy the compare and the scan continues.
Otherwise it returns 0.

State is plain data so the model runs without the binary:

    obj = {
        "needs": [(first, second, base), ...],  # exactly five ranges,
            # in native instruction order: (0xc78, 0xc70, 0xbe0),
            # (0xd20, 0xd18, 0xc88), (0xe70, 0xe68, 0xdd8),
            # (0xbd0, 0xbc8, 0xb38), (0xf18, 0xf10, 0xe80) -- raw qwords
        "flag": 0 or 1,        # byte at obj+0xa90
        "count": int,          # signed 32-bit at obj+0x10
        "scores": [float, ...] # doubles at [obj+0xf38]
    }

need_sum() and level_gate() are the two pinned pieces; predicate(obj)
returns 1 or 0 and reads nothing else.

Assumptions, stated explicitly (see the work-item README):
- The caller guarantees scores has an entry for every index the scan
  reaches; the native code reads scores[i] without a length check, so
  running past the end of the list is a model guard error, not a
  native behavior.
- The bound is recomputed from the same object fields on every
  iteration; nothing in this function mutates the object, so the bound
  is constant across iterations for a fixed object.
"""

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

NEED_OFFSETS = (
    (0xC78, 0xC70, 0xBE0),
    (0xD20, 0xD18, 0xC88),
    (0xE70, 0xE68, 0xDD8),
    (0xBD0, 0xBC8, 0xB38),
    (0xF18, 0xF10, 0xE80),
)
SCORE_THRESHOLD = 1.0


def _s64(value):
    value = int.__and__(value, MASK64)
    return value - (1 << 64) if value >= (1 << 63) else value


def _s32(value):
    value = int.__and__(value, MASK32)
    return value - (1 << 32) if value >= (1 << 31) else value


def _exact(name, value):
    # Model boundary: native qword/byte/s32 fields are exact ints.
    # An int subclass (bool included) is not a native field spelling:
    # its overridden dunders must not decide the masked/compared
    # value, so refuse it like any other non-int object.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def need_sum(first, second, base):
    """One need sum: ((first - second) >> 4 arithmetic) + base, wrapping.

    The native block does mov first, sub second, so the difference is
    first minus second, not the reverse.
    """
    _exact("first", first)
    _exact("second", second)
    _exact("base", base)
    diff = _s64(int.__sub__(first, second))
    # 0x5dbd6e2 is a bare sar $0x4: no block tests the low four bits,
    # so a partial 16-byte span floors toward minus infinity.
    return int.__and__(int.__add__(diff >> 4, base), MASK64)


def _field(obj, key):
    try:
        return _exact_index(obj, key)
    except KeyError as exc:
        raise ValueError("missing object field: %s" % exc.args[0])


def level_gate(obj):
    """The 0x5f6b720 gate: 0 when flag set, else count - 2 (s32 wrap)."""
    # obj is the plain state dict from the module docstring: a
    # list/str/None crashes the field reads raw with TypeError
    # instead of refusing like the missing-field guards. Dict
    # subclasses stay readable: the gate re-reads flag/count on
    # every scan iteration, and the pinned tests trace those
    # reloads through a dict subclass.
    if not isinstance(obj, dict):
        raise ValueError("obj must be a dict")
    if int.__and__(_exact("flag", _field(obj, "flag")), 0xFF) != 0:
        return 0
    return _s32(int.__sub__(_exact("count", _field(obj, "count")), 2))


def predicate(obj):
    """The whole 0x5dbd6d0 predicate; returns 1 or 0."""
    if not isinstance(obj, dict):
        raise ValueError("obj must be a dict")
    try:
        needs = obj["needs"]
    except KeyError as exc:
        raise ValueError("missing object field: %s" % exc.args[0])
    # needs is the five need ranges in instruction order: a dict
    # would iterate its keys, a str/bytes its characters/byte
    # values, none of which are ranges.
    if type(needs) not in (list, tuple):
        raise ValueError("needs must be an exact list/tuple")
    if len(needs) != 5:
        raise ValueError("needs must hold exactly five ranges")
    for element in needs:
        # Each range is a (first, second, base) triple. Unpacking
        # alone is shape-blind: a three-byte bytes element reads
        # as its byte values, a three-key dict as its keys and a
        # list aliases the triple, any of which can spell a
        # nonzero need sum the object never held. Checked per
        # element in order, so ranges after an early nonzero
        # return stay unread.
        if type(element) is not tuple or len(element) != 3:
            raise ValueError(
                "need range is not an exact (first, second, base) tuple")
        first, second, base = element
        if need_sum(first, second, base) != 0:
            # The native predicate returns here without ever reading
            # the score array at obj+0xf38 (or the gate fields), so a
            # model object without "scores" must still answer 1.
            return 1
    index = 0
    while True:
        try:
            bound = level_gate(obj)
        except KeyError as exc:
            raise ValueError("missing object field: %s" % exc.args[0])
        if bound < _s32(index & MASK32):
            return 0
        # The signed branch at 0x5dbd794 returns to the base load
        # at 0x5dbd770 for every admitted index.
        try:
            scores = obj["scores"]
        except KeyError as exc:
            raise ValueError("missing object field: %s" % exc.args[0])
        # scores is the double array at [obj+0xf38]: bytes would
        # be scanned as byte values (b"\x01" meets the 1.0
        # threshold), a dict by integer key and a str by
        # character. Checked only once the gate admits an index,
        # so the nonzero-need and negative-bound arms above never
        # read it.
        if type(scores) not in (list, tuple):
            raise ValueError("scores must be an exact list/tuple")
        if index >= len(scores):
            raise ValueError("score scan ran past the scores list")
        score = scores[index]
        # Numeric subclasses are compared by face value through the
        # base-type descriptor, not through an overridden __ge__.
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            raise ValueError("score must be a number")
        index += 1
        if isinstance(score, int):
            # The threshold is exactly 1.0, so integer comparison with 1
            # is equivalent and avoids lossy float conversion.
            meets_threshold = int.__ge__(score, 1)
        else:
            meets_threshold = float.__ge__(score, SCORE_THRESHOLD)
        if meets_threshold:
            return 1
