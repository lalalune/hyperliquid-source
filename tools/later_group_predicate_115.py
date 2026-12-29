"""Model of node #115 later-group predicate 0x5f6d600 (RE-001).

The predicate decides, for one element of one group, whether any later
group decides against it: it returns 1 when a later group does (the
filter pass 0x5f6d700 then skips the element) and 0 otherwise.

Inputs mirror the native registers: obj is represented by its group
count (signed 32-bit value at obj+0x10) and its group-entry array
(pointer at obj+0xa98; entry i is a (begin, end) pair of unsigned
64-bit values, the third qword never read). The selector 0x5f6c2a0
and its dispatch callee are not modelled here: the caller supplies
selector results through a callable taking a later group index and
returning 0 or 1, exactly the oracle the native loop consults.
"""

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _s32(value):
    value &= MASK32
    return value - (1 << 32) if value >= (1 << 31) else value


def _s64(value):
    value &= MASK64
    return value - (1 << 64) if value >= (1 << 63) else value


def _field(obj, name):
    # A modelled field deleted after construction is a malformed
    # spelling like any other rewritten field: refuse with
    # ValueError instead of crashing raw with AttributeError.
    # Only fields the predicate actually reads go through here,
    # so an unread deleted field (elem_index off the group-0
    # arm, selector with no nonempty later group) stays unread.
    if name not in obj.__dict__:
        raise ValueError("predicate is missing field %r" % name)
    return obj.__dict__[name]


def _exact_int(value, name):
    # Stored fields are exact integers: bool is an int subclass, so
    # True/False would otherwise alias 1/0, and float/str/None crash
    # with TypeError in the masking below instead of refusing cleanly.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


class LaterGroupPredicate:
    def __init__(self, count, entries, group, elem_index, selector):
        """count: signed 32-bit group count; entries: list of (begin, end);
        group: the element's group index (ecx); elem_index: r8d, read only
        when group == 0; selector: callable(later_group_index) -> 0/1."""
        if type(group) is not int or group < 0:
            raise ValueError("group must be a non-negative index")
        self.count = _s32(_exact_int(count, "count"))
        # Entries are the group-entry array itself: an exact
        # list/tuple of pairs. list() alone would alias a dict to
        # its keys, bytes to its byte values and a str to its
        # characters, none of which is the entry array.
        # Identity, not membership: `type(entries) in (list, tuple)`
        # compares with ==, so a foreign class whose metaclass
        # __eq__ answers True passes for a container it is not.
        if type(entries) is not list and type(entries) is not tuple:
            raise ValueError("entries must be an exact list/tuple")
        self.entries = list(entries)
        self.group = group & MASK32
        # r8d is read only on the group == 0 arm, so carry elem_index
        # untouched here and mask it there; masking eagerly crashed on
        # a non-integer index the predicate never reads.
        self.elem_index = elem_index
        self.selector = selector

    def _snapshot_entries(self):
        entries = _field(self, "entries")
        if type(entries) is not list and type(entries) is not tuple:
            raise ValueError("entries must be an exact list/tuple")
        return list(entries)

    def _entry(self, index, entries=None):
        # The entries array is re-read on every entry read: a
        # predicate rewritten after construction (or by the
        # selector) must still hold the exact array shape.
        if entries is None:
            entries = _field(self, "entries")
            if type(entries) is not list and type(entries) is not tuple:
                raise ValueError("entries must be an exact list/tuple")
        if index < 0 or index >= len(entries):
            raise ValueError("entry index out of range: %d" % index)
        entry = entries[index]
        # An entry is a (begin, end) qword pair. Unpacking alone
        # is shape-blind: a two-byte bytes entry reads as its byte
        # values, a two-key dict as its keys, and a list aliases
        # the tuple -- all silently deciding emptiness. Only the
        # entry actually read is checked, so unread entries stay
        # unread.
        if type(entry) is not tuple or len(entry) != 2:
            raise ValueError("entry is not an exact (begin, end) tuple")
        begin, end = entry
        # Begin/end are qwords in the entry array: the native equality
        # test compares the stored 64-bit patterns, so bits above bit 63
        # in a Python representation cannot make an empty group nonempty.
        return (_exact_int(begin, "entry begin") & MASK64,
                _exact_int(end, "entry end") & MASK64)

    def run(self):
        # The predicate is the modelled record: a subclass can
        # spell entries through its own _entry, and fields
        # rewritten after construction must be re-read exactly
        # (a float count otherwise decides by comparison, a
        # bool group aliases group 1). Capture count/group
        # once so the selector cannot respell them mid-run.
        if type(self) is not LaterGroupPredicate:
            raise ValueError("predicate is not an exact "
                             "LaterGroupPredicate")
        count = _s32(_exact_int(_field(self, "count"), "count"))
        raw_group = _field(self, "group")
        if type(raw_group) is not int or raw_group < 0:
            raise ValueError("group must be a non-negative index")
        group = raw_group & MASK32
        if group == 0:
            entries = self._snapshot_entries()
            begin, end = self._entry(0, entries)
            diff = _s64(end - begin)
            # Entry 0 is the range of 8-byte element pointers the
            # last-index computation divides by 8: a whole-element
            # range spells only a non-negative byte length that is
            # a multiple of 8. A reversed span (end before begin)
            # or a byte length with a remainder floors/wraps to a
            # last index no element of any real range has, so the
            # model refuses instead of deciding from it. The
            # later-group arms only test begin == end, which a
            # reversed span still spells as nonempty, so they are
            # left as they are.
            if diff < 0 or diff & 7:
                raise ValueError(
                    "entry 0 span is not a whole-element range")
            last = ((_s64(diff >> 3) & MASK32) - 1) & MASK32
            if _exact_int(_field(self, "elem_index"), "elem_index") & MASK32 != last:
                return 1
            if count <= 1:
                return 0
            for index in range(1, count):
                begin, end = self._entry(index, entries)
                if begin != end:
                    return 1
            return 0
        # Snapshot the entry array before the selector runs:
        # count/group are already captured, but a selector that
        # replaced self.entries redirected the remaining
        # later-group reads to a foreign array (or shrank it
        # into a spurious out-of-range refusal).
        entries = self._snapshot_entries() if count > _s32(group + 1) else []
        nxt = _s32(group + 1)
        while count > nxt:
            begin, end = self._entry(nxt, entries)
            if begin != end:
                selector = _field(self, "selector")
                if not callable(selector):
                    raise ValueError("selector is not callable")
                verdict = selector(nxt)
                # The oracle contract is exactly 0 or 1: a truthy
                # string/list or a 2 must not silently decide
                # against the element, and a falsy []/None must
                # not silently clear it.
                if type(verdict) is not int or verdict not in (0, 1):
                    raise ValueError("selector must return exactly 0 or 1")
                if verdict:
                    return 1
            nxt = _s32(nxt + 1)
        return 0
