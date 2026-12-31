"""Model of node #115 pipeline step 0x5f801f0 (RE-001).

The step prepares one 16-byte record per group and then calls the
per-group callee 0x5f6a630 once per group, in index order.

State (all offsets relative to the object pointer):

* ``count`` -- signed 32-bit value at obj+0x14 (the group count).
* ``f30`` -- the qword at obj+0x30, the inline-record fill cursor.
* ``inline`` -- eight 16-byte slots at obj+0xb8 (slot i at +0xb8+i*16).
* ``heap`` -- the overflow records: the vector whose begin is at
  obj+0xc0 and end at obj+0xc8, one 16-byte slot per group beyond 8.
* ``groups`` -- the 24-byte group entries at obj+0xa98, one per group.

The per-group callee and the heap-grow helper are NOT modelled: the
callee is recorded as a call tuple ``(index, record, group_index)``
where ``record`` is the slot the native code passes, and heap slots
created by the grow helper are recorded as ``None`` (content unpinned
by this item -- the helper's zeroing behaviour is not claimed).

Native order, stated literally (see the work-item README):

1. When count, read unsigned, is greater than 8, the heap vector is
   resized to exactly count-8 slots: truncated when longer, extended
   by the helper 0x5da8490 when shorter, unchanged when equal. The
   inline slots are then zero-filled from the old cursor up to slot 7
   and the cursor is set to 8.
2. When count, read unsigned, is 8 or less, the heap vector is
   truncated to zero slots (its end is set to its begin when they
   differ). The inline slots are zero-filled from the old cursor up
   to count-1 when the cursor is below count, and the cursor is set
   to count when it is above count.
3. When count is positive (signed), the group loop runs index 0 up to
   count-1: slot index <= 7 is the inline slot, index >= 8 is heap
   slot index-8, and the callee is called as
   ``callee(record, group_entry, obj+0x1a0)``. The loop stops after
   the call whose index+1 reaches count (signed compare).

Guards (model contract, not native outcomes): count must be a
non-negative signed 32-bit value, the group list must hold at least
count entries, the cursor must be non-negative, and the inline list
must hold exactly 8 slots. A negative count is out of contract: the
native code reads count unsigned for the >8 branch, so a negative
count would take the heap-resize path with a wrapped size, which no
valid group count reaches.
"""


def _getattr_strict(value, name, *args):
    """getattr(value, name[, default]) refusing an empty computed name.

    A computed attribute name that silently collapsed to "" never
    identifies a real attribute: getattr(obj, "", default) returns
    the default, indistinguishable from a legitimately missing
    attribute, so a stripped field name or empty marker is masked
    as "absent" and surfaces far downstream. Reject an empty str
    name; every other call delegates unchanged, including the
    optional default.
    """
    if isinstance(name, str) and not name:
        raise ValueError("getattr name is empty; refusing silent default on %r" % (value,))
    return getattr(value, name, *args)


ZERO = b"\x00" * 16
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _signed_dword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    bits = value & MASK32
    return bits - (1 << 32) if bits >= (1 << 31) else bits


class PipelineGroupPass:
    """Mutable object state for the 0x5f801f0 step."""

    def __init__(self, count, f30, inline, heap, groups):
        self.count = count
        self.f30 = f30
        # The stored vectors are lists of slots/entries: list()
        # would walk a dict's keys or a string's characters (a
        # string heap later handed its characters out as heap
        # records) and silently consume a generator.
        for name, value in (("inline", inline), ("heap", heap),
                            ("groups", groups)):
            if type(value) not in (list, tuple):
                raise ValueError("%s must be a list" % name)
        self.inline = list(inline)
        self.heap = list(heap)
        self.groups = list(groups)

    def _check(self):
        # Re-check the stored vectors before anything mutates, so
        # a vector replaced after construction refuses instead of
        # walking keys/characters mid-run. Validate into locals
        # and store only once every check has passed, so a
        # refused run leaves count/cursor/slots untouched.
        missing = object()
        for name in ("inline", "heap", "groups"):
            if type(_getattr_strict(self, name, missing)) is not list:
                raise ValueError("%s must be a list" % name)
        if getattr(self, "count", missing) is missing \
                or getattr(self, "f30", missing) is missing:
            raise ValueError("count/f30 fields must be stored")
        count = _signed_dword(self.count, "count")
        if count < 0:
            raise ValueError("count must be a non-negative integer")
        if type(self.f30) is not int or self.f30 < 0:
            raise ValueError("f30 cursor must be a non-negative integer")
        # f30 is the qword at obj+0x30, so it cannot carry bits
        # above bit 63: 2**64 + 5 reads back as cursor 5, which
        # zero-fills from slot 5 instead of clamping down.
        f30 = self.f30 & MASK64
        if len(self.inline) != 8:
            raise ValueError("inline must hold exactly 8 slots")
        if len(self.groups) < count:
            raise ValueError("group list shorter than count")
        # The slots are 16-byte records: a str/int/list slot or
        # a short bytes slot otherwise rides through the pass
        # and is handed to the per-group callee as the record.
        # Heap slots past the surviving prefix are truncated
        # unread, and grown slots stay None (content unpinned).
        for slot in self.inline:
            if type(slot) is not bytes or len(slot) != 16:
                raise ValueError("inline slot must be exact 16 bytes")
        surviving = self.heap[:count - 8] if count > 8 else []
        for slot in surviving:
            if slot is not None and \
                    (type(slot) is not bytes or len(slot) != 16):
                raise ValueError("heap slot must be exact 16 bytes")
        self.count = count
        self.f30 = f30

    def run(self):
        """Run the step; return the per-group callee call list."""
        # Exact pass object only: a subclass can spell count,
        # cursor and the stored vectors through properties that
        # answer differently at the check and at the mutation, so
        # the zero-fill/call list need not be the stored state's.
        if type(self) is not PipelineGroupPass:
            raise ValueError("pass object must be exact")
        self._check()
        count = self.count
        if count > 8:
            need = count - 8
            if len(self.heap) < need:
                # Grow helper 0x5da8490: new slots' content unpinned.
                self.heap.extend([None] * (need - len(self.heap)))
            elif need < len(self.heap):
                self.heap = self.heap[:need]
            while self.f30 <= 7:
                self.inline[self.f30] = ZERO
                self.f30 += 1
            self.f30 = 8
        else:
            self.heap = []
            if self.f30 >= count:
                if self.f30 != count:
                    self.f30 = count
            else:
                while self.f30 < count:
                    self.inline[self.f30] = ZERO
                    self.f30 += 1
        calls = []
        for index in range(count):
            if index <= 7:
                record = self.inline[index]
            else:
                record = self.heap[index - 8]
            calls.append((index, record, index))
        return calls
