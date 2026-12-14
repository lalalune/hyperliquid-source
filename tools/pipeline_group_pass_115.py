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

ZERO = b"\x00" * 16
MASK32 = (1 << 32) - 1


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
        # The state shapes are plain lists: list() alone would alias
        # a str/dict as its characters/keys, so an 8-character
        # string would pose as the eight inline slots and a string
        # heap/groups would pose as slot/entry lists by length.
        for name, value in (("inline", inline), ("heap", heap),
                            ("groups", groups)):
            if type(value) is not list:
                raise ValueError("%s must be an exact list" % name)
        self.inline = list(inline)
        self.heap = list(heap)
        self.groups = list(groups)

    def _check(self):
        self.count = _signed_dword(self.count, "count")
        if self.count < 0:
            raise ValueError("count must be a non-negative integer")
        if type(self.f30) is not int or self.f30 < 0:
            raise ValueError("f30 cursor must be a non-negative integer")
        # Re-read the containers exactly before any mutation, so a
        # post-construction tuple/str/subclass spelling refuses
        # here instead of truncating the heap and then dying on
        # the inline zero-fill store.
        for name in ("inline", "heap", "groups"):
            if type(getattr(self, name)) is not list:
                raise ValueError("%s must be an exact list" % name)
        if len(self.inline) != 8:
            raise ValueError("inline must hold exactly 8 slots")
        if len(self.groups) < self.count:
            raise ValueError("group list shorter than count")
        # Slots passed to the callee are 16-byte records. Validate
        # the ones this run reads without overwriting first: the
        # zero-fill overwrites inline[f30:min(count, 8)] (or up to
        # slot 7 past 8), inline slots at/past count and heap slots
        # the resize truncates away stay unread, and heap slots the
        # grow helper created are recorded as None.
        overwritten = range(self.f30, min(self.count, 8)) \
            if self.f30 < min(self.count, 8) else range(0)
        for index in range(min(self.count, 8)):
            if index in overwritten:
                continue
            slot = self.inline[index]
            if type(slot) is not bytes or len(slot) != 16:
                raise ValueError(
                    "inline slot %d is not a 16-byte record" % index)
        if self.count > 8:
            for index, slot in enumerate(self.heap[:self.count - 8]):
                if slot is not None and (type(slot) is not bytes
                                         or len(slot) != 16):
                    raise ValueError(
                        "heap slot %d is not a 16-byte record" % index)

    def run(self):
        """Run the step; return the per-group callee call list."""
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
