"""Model of node #115 flag-gated range reverse and sum threshold,
routine 0x5d532e0 (RE-001).

The routine answers one boolean question about a range of 16-byte
elements: after normalizing the range's order, is the scaled sum of
the elements' second fields large enough?

Pinned layout (see
research/work-items/RE-001-reversed-sum-threshold-532e0-115/):

- The routine takes a single holder pointer in rsi (rdi is ignored;
  the binary never reads it). The holder's first qword points at a
  {begin, end} pair for the element range, and a flag byte lives at
  holder + 0x10. The holder's +0x08 qword is never read, so this
  model does not pin it.
- Each element is 16 bytes; the routine reads only the second qword
  (offset +0x08) of each element. The first qwords are never read,
  so the model carries them but never uses them in the decision.
- When the holder's range pointer is null, the routine substitutes
  the global pair at 0x6500780 (begin) and 0x6500788 (end) instead
  and ignores the flag byte entirely. Those slots sit in BSS, so
  they start as zero (an empty range, which answers false); other
  code writes them (a 16-byte store at 0x5d83fab), but the producer
  is not pinned here.

Pinned behavior, reproduced exactly:

- Flag set (non-null range only): the range is reversed in place,
  swapping 16-byte elements front-to-back until the cursors cross,
  and the flag byte is cleared to zero. Empty and single-element
  ranges reverse to themselves, but the flag is still cleared.
- Sum: the second qwords of all elements are added with 64-bit
  wrapping arithmetic (the binary sums with paddq/add, so the sum
  wraps mod 2**64). Ranges of at most two elements take a scalar
  tail path; longer ranges take a SIMD pair loop plus a one- or
  two-element tail; both paths sum exactly the same set of fields.
- Threshold: a sum of at most 0x7fff answers false immediately.
  Otherwise the sum is shifted right by 8 and the answer is
  (sum >> 8) >= element count.
- The binary also contains a second reversal block after the sum
  (0x5d533b8 loop, flag cleared at 0x5d533dd), but it is statically
  unreachable: every path that reaches the sum has either cleared
  the flag already (the entry-flag path) or has a null range pointer
  (the globals path), so its flag test always takes the compare
  branch. The model implements only the reachable behavior and
  records the dead block as an observation, not as semantics.

The single consumer (call site 0x5d61e1d in 0x5d60fa0..0x5d623e0)
tests the returned byte: nonzero jumps to its 0x60-byte allocation
path at 0x5d61f51, zero falls through to its range-walk append path
at 0x5d61e2a. The caller's body beyond that branch is not pinned
here; consumer_branch() reproduces only the branch.
"""

from decimal import Decimal
from fractions import Fraction

MASK64 = (1 << 64) - 1
THRESHOLD = 0x7FFF
SHIFT = 8


def _exact_int(value, name):
    # The flag is one byte and each second field is one qword:
    # genuine integers are read at that native width below, but a
    # bool or non-integer must not alias the native operand (True
    # reading as the byte/qword 1) or crash with TypeError.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _is_null_pair(value):
    # A bool/int-subclass or float/complex/Decimal/Fraction
    # spelling is not an opaque pointer token: False, 0.0 and
    # Decimal(0) hash/compare as the null qword yet read as a
    # live pointer (cf. sibling_driver_115._is_null_qword and
    # two_flag_lazy_init_115._is_null_ptr). Refuse them.
    if isinstance(value, (int, float, complex, Decimal, Fraction)) \
            and type(value) is not int:
        raise ValueError("pointer qword is not an exact integer: %r"
                         % (value,))
    # 0x5d532ea tests the full range-pointer qword (test %r9,%r9):
    # an exact integer whose low 64 bits are zero is null, as None.
    return value is None or (type(value) is int and not value & MASK64)


def _elements(value, name):
    # A range is an exact list/tuple of element pairs: list()
    # alone would alias a dict to its keys, a str to its
    # characters and a generator to a one-shot stream whose
    # length the threshold then cannot read.
    if type(value) not in (list, tuple):
        raise ValueError("%s must be an exact list/tuple" % name)
    return value


def _second_field(element):
    # An element is a (first, second) qword pair. Unpacking
    # alone is shape-blind: a two-byte bytes element reads as
    # its byte values, a two-key dict as its keys, and a list
    # aliases the tuple. The first qword is never read, so it
    # stays unvalidated; the second is the summed qword.
    if type(element) is not tuple or len(element) != 2:
        raise ValueError("element is not an exact (first, second) tuple")
    return _exact_int(element[1], "second field") & MASK64


class Holder:
    """The holder object the routine reads through rsi.

    range_pair is None or a zero qword (null range pointer) or a
    list of (first, second) element pairs; flag is the holder + 0x10 byte
    (any nonzero byte counts as set, so only its low 8 bits are
    read: 256 is the byte 0, and 257 is the byte 1).
    """

    def __init__(self, range_pair, flag=0):
        self.range_pair = None if _is_null_pair(range_pair) else list(
            _elements(range_pair, "range_pair"))
        self.flag = _exact_int(flag, "flag") & 0xFF


def reverse_in_place(elements):
    """Swap 16-byte elements front-to-back until cursors cross."""
    elements = list(_elements(elements, "elements"))
    # Each swapped element is a 16-byte (first, second) pair:
    # a bytes/list/dict element would swap as a shape the range
    # never holds. Only the pair shape is read here; the fields
    # themselves stay unread, as the reversal never reads them.
    for element in elements:
        if type(element) is not tuple or len(element) != 2:
            raise ValueError(
                "element is not an exact (first, second) tuple")
    lo, hi = 0, len(elements) - 1
    while lo < hi:
        elements[lo], elements[hi] = elements[hi], elements[lo]
        lo += 1
        hi -= 1
    return elements


def sum_second_fields(elements):
    """Sum of the second qwords, wrapping mod 2**64.

    Each second field is the qword at element +0x08, read at
    native width: bits above bit 63 never participate, so a
    raw 2**64 + 0x8000 contributes 0x8000 and a raw -1
    contributes 2**64 - 1.
    """
    total = 0
    for element in _elements(elements, "elements"):
        total = (total + _second_field(element)) & MASK64
    return total


def evaluate_range(elements):
    """The sum/threshold decision over an already-ordered range."""
    elements = _elements(elements, "elements")
    total = sum_second_fields(elements)
    if total <= THRESHOLD:
        return False
    return (total >> SHIFT) >= len(elements)


def check(holder, global_pair=()):
    """Run the routine over a holder.

    Returns (elements, flag_after, result), where elements is the
    range after any reversal (None when the global pair was used,
    since the routine then operates on the caller's global range,
    not on a holder-owned list) and flag_after is the holder's flag
    byte afterwards (untouched on the null-pair path).
    """
    # The holder is the modelled record: a subclass can spell
    # the flag/range through its own attributes, and a holder
    # rewritten after construction must be re-read exactly. A
    # slot deleted after construction refuses with ValueError
    # like the other malformed spellings, not a raw
    # AttributeError.
    if type(holder) is not Holder:
        raise ValueError("holder is not an exact Holder")
    # Only an exact str key in the instance dict is the stored
    # slot: getattr also spelled a deleted slot through a class
    # attribute, and found a str-subclass dict key through hash
    # equality, so check reversed/summed a range (or cleared a
    # flag) nobody stored.
    def slot(name):
        try:
            state = object.__getattribute__(holder, "__dict__")
        except AttributeError:
            state = None
        if type(state) is dict:
            for key in state:
                if type(key) is str and key == name:
                    return state[key]
        return missing

    missing = object()
    range_pair = slot("range_pair")
    if range_pair is missing:
        raise ValueError("holder is missing slot 'range_pair'")
    if _is_null_pair(range_pair):
        # Globals path: the flag byte is never read or written
        # (see the pinned behaviour above), so a flag slot that
        # was deleted or rewritten after construction must not
        # refuse or be masked here -- it is handed back exactly
        # as stored, untouched. Reading it before this branch
        # refused a run the binary completes.
        flag_after = slot("flag")
        return None, (None if flag_after is missing else flag_after), evaluate_range(
            _elements(global_pair, "global_pair"))
    flag_value = slot("flag")
    if flag_value is missing:
        raise ValueError("holder is missing slot 'flag'")
    flag = _exact_int(flag_value, "flag") & 0xFF
    elements = list(_elements(range_pair, "range_pair"))
    # Decide before mutating the holder: the sum is order-
    # independent, so a refused element cannot leave the range
    # reversed and the flag cleared behind it.
    result = evaluate_range(elements)
    flag_after = flag
    if flag:
        elements = reverse_in_place(elements)
        flag_after = 0
        # The reversal is in place and the flag byte is cleared
        # before the sum runs, so apply both to the holder: a
        # second check on the same holder must see the reversed
        # range with the flag already clear, not reverse again.
        holder.range_pair = elements
        holder.flag = 0
    return elements, flag_after, result


def consumer_branch(result):
    """The single consumer's branch on the returned byte."""
    # check() hands back a Python bool for the returned byte, so
    # bool stays accepted here; any other non-integer is refused
    # instead of crashing on the byte mask.
    if type(result) is not bool:
        result = _exact_int(result, "result")
    return "allocate" if result & 0xFF else "walk"
