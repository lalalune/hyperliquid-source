"""Model of node #115 routine 0x5d52cf0: threshold flag clear.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes two arguments: an owner pointer in rdi and a
threshold in rsi. End to end, in order:

1. Acquire: call 0x60d5390 with owner +0x9c8. That callee is a
   no-op stub (endbr64; ret, FDE 0x60d5390..0x60d5395): the call
   returns at once and changes nothing observable.
2. Scan: walk the owner's entry sequence, which is chunked in
   0x200-byte blocks of 0x20-byte entries. The walk state is
   read from the owner: cursor at +0xb30, current chunk end at
   +0xb40, end cursor at +0xb50, and the current chunk's map
   slot at +0xb48 (the next chunk is taken from the following
   slot, +8 at a time). For each entry, in order:
   - if the cursor equals the end cursor, stop;
   - if the entry's first qword (its key) is unsigned-greater
     than the threshold, stop at once -- later entries, in this
     and later chunks, are untouched. (AT&T `cmp (%rax),%rbx`
     computes rbx minus the key, so `jb` exits exactly when
     the threshold is unsigned-less than the key; keys equal
     to the threshold are cleared, not stopped on);
   - otherwise write 0 to the byte at entry +0x10 and advance
     the cursor by 0x20;
   - when the cursor reaches the current chunk end, take the
     next chunk base from the next map slot, set the chunk end
     to base + 0x200, and stop if that base equals the end
     cursor, else continue with the new chunk's first entry.
   The field at +0xb38 (between cursor and chunk end) is never
   read, and no entry byte other than +0x10 is written.
3. Broadcast: tail-jump to 0x60d57c0 with owner +0xb70. That
   callee's first action is pthread_cond_broadcast on its
   argument, so the +0xb70 member is broadcast on; the callee's
   internal error path (fprintf + abort on an unexpected
   broadcast result) is callee-internal and not modelled.

NOT modelled: what the owner, the entries, the keys, or the
+0x10 flag byte denote, or the order the entries are stored
in beyond the stop rule above. The deque-shaped reading of the
fields (cursor / chunk end / end cursor / map slot) is an
inference from the walk shape, recorded as such; the model
implements the literal transition rules. A null owner raises,
matching the binary's unconditional reads; a cursor or map
slot the model cannot resolve raises instead of reading past
the sequence unchecked, as the binary would.
"""

ENTRY_SIZE = 0x20
CHUNK_SIZE = 0x200
FLAG_OFFSET = 0x10
CURSOR_OFFSET = 0xB30
CHUNK_END_OFFSET = 0xB40
END_OFFSET = 0xB50
NODE_SLOT_OFFSET = 0xB48
LOCK_OFFSET = 0x9C8
COND_OFFSET = 0xB70
ACQUIRE_CALLEE = 0x60D5390
BROADCAST_CALLEE = 0x60D57C0
MASK64 = 0xFFFFFFFFFFFFFFFF


def _exact(name, value, mask):
    """Read a native field: exact integers only (bool refused),
    masked to the field width, so wide/negative inputs wrap as
    the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _owner_field(owner, name):
    # Only an exact str key is the stored owner field: a
    # str-subclass key hash-equals the documented name, so
    # owner[name] spelled cursor/chunk_end/end/slots/chunks
    # from a field nobody stored under that exact name.
    for key in owner:
        if type(key) is str and key == name:
            return owner[key]
    raise KeyError(name)


def _chunk_for(chunks, slot):
    # Chunk map keys are chunk-base qwords: only an exact int
    # key names a slot. Bool/float/int-subclass keys hash-equal
    # the slot (True/1.0 == 1) without being that qword, so
    # chunks.get(slot) resolved a chunk stored under no base.
    for key in chunks:
        if type(key) is int and key == slot:
            return chunks[key]
    return None


class Entry:
    """One 0x20-byte entry: a key qword and a flag byte at +0x10."""

    def __init__(self, key, flag=1):
        self.key = _exact("key", key, MASK64)
        self.flag = _exact("flag", flag, 0xFF)


class Chunk:
    """One 0x200-byte chunk: 16 entries, addressed by base."""

    def __init__(self, base, entries):
        self.base = _exact("base", base, MASK64)
        self.entries = entries

    def entry_at(self, address):
        # Exact Chunk/entries only: a subclass lying through the
        # entries list could spell an entry (or its key) the chunk
        # does not hold, and a lying Entry could swallow the flag
        # clear the walk reports.
        if type(self) is not Chunk or type(self.entries) is not list:
            raise ValueError("chunk must be an exact Chunk with an exact entries list")
        address = _exact("address", address, MASK64)
        index = (address - self.base) // ENTRY_SIZE
        if address < self.base or (address - self.base) % ENTRY_SIZE:
            raise ValueError("cursor %#x is not an entry start" % address)
        if index >= len(self.entries):
            raise ValueError("cursor %#x past chunk end" % address)
        entry = self.entries[index]
        if type(entry) is not Entry:
            raise ValueError("entry must be an exact Entry")
        return entry


def flag_clear(owner, threshold, events):
    """Run the pinned behaviour.

    owner: dict with "cursor" (int), "chunk_end" (int),
    "end" (int), "slots" (list of chunk bases, the map slots in
    order, with the current chunk's slot first), and "chunks"
    (dict base -> Chunk). threshold: int, compared unsigned.
    events: list the model appends observable steps to, in order.

    Returns "returned" on every normal path; the event list and
    the cleared flags are what distinguish the paths.
    """
    if owner is None:
        raise ValueError("null owner pointer")
    # Exact owner/slots only: a dict subclass lying through
    # __getitem__ could spell the cursor/end/slots the owner does
    # not hold, and a list subclass lying through __getitem__ /
    # __len__ could spell the next map slot the walk jumps to.
    if type(owner) is not dict:
        raise ValueError("owner must be an exact dict")
    threshold = _exact("threshold", threshold, MASK64)
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    cursor = _exact("cursor", _owner_field(owner, "cursor"), MASK64)
    chunk_end = _exact("chunk_end", _owner_field(owner, "chunk_end"), MASK64)
    end = _exact("end", _owner_field(owner, "end"), MASK64)
    slots = _owner_field(owner, "slots")
    if type(slots) is not list:
        raise ValueError("slots must be an exact list")
    chunks = _owner_field(owner, "chunks")
    # Plan the whole walk before clearing anything: a malformed
    # later chunk/slot/key used to raise after earlier flags were
    # already cleared and with no broadcast, leaving a partial
    # clear behind a refused walk. The plan records the entries
    # to clear and the stop event, in walk order.
    plan = []
    stop_event = None
    slot_index = 0
    while True:
        if cursor == end:
            break
        # An empty walk exits at 0x5d52d33 without dereferencing the
        # map slot, so the slot list is required only past that test.
        if not slots:
            raise ValueError("empty map slot list")
        slot = _exact("slot", slots[slot_index], MASK64)
        # Exact chunks mapping, checked only once the walk reads
        # it: a dict subclass lying through get() could spell a
        # chunk for a slot that holds none.
        if type(chunks) is not dict:
            raise ValueError("chunks must be an exact dict")
        chunk = _chunk_for(chunks, slot)
        if chunk is None:
            raise ValueError("no chunk for slot %#x" % slot)
        # The map slot holds the chunk base itself: a Chunk
        # whose own base differs from the slot it was stored
        # under was walked from the slot offset into its
        # entries, clearing flags in a chunk that does not
        # start where the map says it does.
        _base = chunk.__dict__.get("base") \
            if type(chunk) is Chunk else None
        if type(_base) is not int or _base & MASK64 != slot:
            raise ValueError(
                "chunk base does not match map slot %#x" % slot)
        entry = chunk.entry_at(cursor)
        key = _exact("key", entry.key, MASK64)
        if key > threshold:
            stop_event = ("stop: key %#x above threshold %#x"
                          % (key, threshold))
            break
        plan.append((entry, cursor))
        cursor = (cursor + ENTRY_SIZE) & MASK64
        if cursor != chunk_end:
            continue
        slot_index += 1
        if slot_index >= len(slots):
            raise ValueError("map slot list exhausted at chunk end")
        cursor = _exact("slot", slots[slot_index], MASK64)
        chunk_end = (cursor + CHUNK_SIZE) & MASK64
        if cursor == end:
            break
    events.append("acquire stub called (0x60d5390, owner +0x9c8, no-op)")
    for entry, at in plan:
        entry.flag = 0
        events.append("cleared flag at %#x (key %#x)"
                      % (at, _exact("key", entry.key, MASK64)))
    if stop_event is not None:
        events.append(stop_event)
    events.append("broadcast called (0x60d57c0, owner +0xb70)")
    return "returned"
