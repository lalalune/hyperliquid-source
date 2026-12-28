"""Node #115 shard allocation (window 0x5f117a0) — literal model.

The window is the fourth virtual of the outer class whose destructor
pair 0x5f10180/0x5f10d00 was mapped by the destructor-pair packet.
Arguments, as read: rdi = outer object, rsi = size, rdx = quantum,
rcx = logger (the logger is only passed through to AllocateAligned).

Entry rounding: rounded = ((size - 1) | 7) + 1 in 64-bit arithmetic,
so size 0 rounds to 0 (the sub wraps, the or fills, the add wraps).

Entry route: the TLS-shard path runs only when (field +0x40) >> 2 is
at least the rounded size AND the quantum is zero; every other case
takes the global-lock path (byte at this + 0x950, PAUSE spin with
sched_yield once the pause counter passes 100, LOCK CMPXCHG of 1).

Global-lock path: AllocateAligned(member at this + 0x60, rounded,
quantum, logger) via 0x605d7b0; then three snapshot fields are
copied (this + 0x958 <- this + 0x930, this + 0x960 <- this + 0x940,
this + 0x968 <- this + 0x918); the global lock byte is cleared and
the AllocateAligned result is returned.

TLS-shard path: the TLS slot at fs:0 - 0x408 holds a cpuid value;
a nonzero GOT slot 0x64ed7e8 gates a call to the TLS getter
(0x63f13b0) first, otherwise the slot is read directly. When the
cpuid value is zero, the shard-0 remaining field (array + 0x38) is
checked instead: zero takes the fallback path below. The shard
index is cpuid masked to the low (byte at this + 0x50) bits — the
shift count is the x86 CL value, so shift >= 64 uses shift & 63 —
and the shard entry is the array pointer at this + 0x48 plus
index * 64. Each entry is 64 bytes: lock byte at + 0x28, cursor at
+ 0x30, remaining at + 0x38.

A shard whose lock byte is already set is refreshed by the callee
0x605e170(this) (by contract: its internals are not modelled here
and its return becomes the shard entry); the entry lock is then
spun on the same way. A failed LOCK CMPXCHG on an entry lock
re-runs the refresh callee.

Shard bump: when the entry remaining is at least the rounded size,
the result is the old cursor, the cursor advances by the size and
the remaining shrinks by the size, the shard lock is cleared, and
the function returns.

Shard refill (remaining short): the global lock is acquired, then
- snapshot remaining (this + 0x958) at least the size AND the
  member field pair (this + 0x888, this + 0x8a8) equal AND the
  second member field pair (this + 0x8d8, this + 0x8f8) equal: the
  direct path — AllocateAligned(member, rounded, 0, logger), then
  the callee 0x5f07200(this) (by contract), the global lock cleared,
  the shard lock cleared, and the AllocateAligned result returned
  with the shard cursor/remaining untouched;
- otherwise the grow path — grow size g from field + 0x40 (F) and
  snapshot remaining (S): g = F when S < F >> 1, g = S when
  F >> 1 <= S < 2 * F, g = F otherwise (cmovb at 0x5f11a46 keeps F); a fresh block is taken
  with AllocateAligned(member, g, 0, 0) and stored as the shard
  cursor; the three snapshot fields are refreshed from the member
  fields; the global lock is cleared; the bump then runs from the
  fresh block (cursor = block + size, remaining = g - size in
  64-bit arithmetic — the window performs no grow >= size check,
  so a grow smaller than the size wraps the remaining literally),
  the shard lock is cleared, and the block start is returned.

Fallback path (cpuid zero and shard-0 remaining zero): when the
global-lock slot is null the window throws system_error code 1;
when the global-lock flag is already set it throws system_error
code 0x23 (35); otherwise it tries the global lock — success takes
the global-lock path, a lost race retries the shard selection.

Cleanup: three landing pads route to a shared cleanup that clears
the global lock byte and conditionally calls the guard-release
callee 0x5f0b5e0 on the shard-lock slot and/or the global-lock
slot (by contract), then resumes unwinding. The LSDA call-site
table at 0x414bf8 routes both refill AllocateAligned calls
(0x5f11a55, 0x5f11b63) to 0x5f11c24, which releases both locks. The
post-direct call at 0x5f11b70 has no call-site entry, so an
exception leaving that callee terminates instead of unwinding.
"""

MASK64 = (1 << 64) - 1

def _exact(value, name, mask=0xFFFFFFFFFFFFFFFF):
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def round_up8(size):
    """Rounded size exactly as the window computes it (64-bit)."""
    size = _exact(size, "size")
    return ((((size - 1) & MASK64) | 7) + 1) & MASK64


def entry_route(field40, rounded, quantum):
    """'tls' or 'global' from the entry gate, stated literally."""
    field40 = _exact(field40, "field +0x40")
    rounded = _exact(rounded, "rounded size")
    quantum = _exact(quantum, "quantum")
    if (field40 >> 2) >= rounded and quantum == 0:
        return "tls"
    return "global"


def shard_index(cpuid, shift):
    """Shard index: cpuid masked to the low (shift & 63) bits."""
    # The shift count is the byte at this +0x50, read as CL.
    s = _exact(shift, "shift byte", 0xFF) & 63
    cpuid = _exact(cpuid, "cpuid")
    if s == 0:
        return 0
    return cpuid & ((1 << s) - 1)


def grow_size(field40, snapshot_remaining):
    """Grow size g from field +0x40 (F) and snapshot remaining (S)."""
    field40 = _exact(field40, "field +0x40")
    snapshot_remaining = _exact(snapshot_remaining,
                                "snapshot remaining")
    if snapshot_remaining < (field40 >> 1):
        return field40
    if snapshot_remaining < ((2 * field40) & MASK64):
        return snapshot_remaining
    return field40


def bump_allocate(cursor, remaining, size):
    """Shard bump: None when short, else (result, cursor, remaining)."""
    cursor = _exact(cursor, "cursor")
    remaining = _exact(remaining, "remaining")
    size = _exact(size, "size")
    if remaining < size:
        return None
    return (cursor, (cursor + size) & MASK64,
            (remaining - size) & MASK64)


def fallback_decision(lock_slot_null, global_flag_set):
    """Fallback error code, or None when it attempts the lock."""
    # Both inputs are single native conditions (a null slot, a
    # set lock byte): truthiness spellings such as 1, "set" or
    # [] must not throw either system_error.  The flag stays
    # unread on the null-slot arm, which throws first.
    if type(lock_slot_null) is not bool:
        raise ValueError("lock_slot_null must be an exact bool")
    if lock_slot_null:
        return 1
    if type(global_flag_set) is not bool:
        raise ValueError("global_flag_set must be an exact bool")
    if global_flag_set:
        return 0x23
    return None


def _callee(value, name):
    if not callable(value):
        raise ValueError("%s must be callable" % name)
    return value



def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: attribute lookup also finds a str-subclass key
    # hash/eq-matching the field name (and a class attribute
    # spelling a deleted slot), so the model read a value nobody
    # stored under the documented name. A respelled or deleted
    # field refuses like every other malformed spelling; fields
    # on arms that never read them stay unread.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("missing field %r" % (name,))


class Terminate(BaseException):
    """An exception reached a call without a call-site entry."""


class Shard:
    """One 64-byte shard entry: lock byte, cursor, remaining."""

    def __init__(self, cursor=0, remaining=0, locked=False):
        self.cursor = cursor
        self.remaining = remaining
        self.locked = locked

    def bump(self, size):
        """Bump path; returns the allocated pointer or None."""
        if type(_field(self, "locked")) is not bool:
            raise ValueError("shard lock byte must be an exact bool")
        out = bump_allocate(_field(self, "cursor"), _field(self, "remaining"), size)
        if out is None:
            return None
        result, self.cursor, self.remaining = out
        self.locked = False
        return result


class ShardAllocator:
    """Outer-object state for the window, with injected callees.

    arena_allocate(member_offset, size, quantum, logger) models
    0x605d7b0; refresh_shard(obj) models 0x605e170; post_direct(obj)
    models 0x5f07200 and defaults to its body, the snapshot refresh
    (0x5f07204..0x5f07227). Snapshot/member fields are plain integers.
    """

    def __init__(self, field40=0, shards=None, arena_allocate=None,
                 refresh_shard=None, post_direct=None):
        self.field40 = field40
        self.shards = shards if shards is not None else []
        # Only None selects a default callee: `or` also replaced
        # a falsy callable and silently defaulted a non-callable
        # 0, while a truthy non-callable crashed raw at the call.
        self.arena_allocate = arena_allocate if arena_allocate \
            is not None else (lambda *a: 0)
        self.refresh_shard = refresh_shard if refresh_shard \
            is not None else (lambda obj: 0)
        self.post_direct = post_direct if post_direct \
            is not None else ShardAllocator._refresh_snapshots
        # Member-arena fields (this + 0x930 / + 0x940 / + 0x918).
        self.member_remaining = 0
        self.member_940 = 0
        self.member_counter = 0
        # Snapshot fields (this + 0x958 / + 0x960 / + 0x968).
        self.snap_remaining = 0
        self.snap_940 = 0
        self.snap_counter = 0
        # Member gate pairs (this + 0x888/+0x8a8 and +0x8d8/+0x8f8).
        self.gate_a = 0
        self.gate_b = 0
        self.gate_c = 0
        self.gate_d = 0
        self.global_locked = False
        self.calls = []

    def _snapshot_values(self):
        # The snapshot copies are qword-to-qword (this +0x958 <-
        # +0x930, +0x960 <- +0x940, +0x968 <- +0x918): a bool,
        # float, string or int-subclass member spelling is not
        # the stored word, and a wide value reads at qword width.
        # Read all three before any assignment, so a bad spelling
        # leaves every snapshot field as it was.
        return (_exact(_field(self, "member_remaining"), "member remaining"),
                _exact(_field(self, "member_940"), "member field +0x940"),
                _exact(_field(self, "member_counter"), "member counter"))

    def _refresh_snapshots(self):
        (self.snap_remaining, self.snap_940,
         self.snap_counter) = self._snapshot_values()

    def allocate_global(self, rounded, quantum, logger):
        """Global-lock path: allocate, snapshot, unlock, return."""
        rounded = _exact(rounded, "rounded size")
        quantum = _exact(quantum, "quantum")
        # Refuse a bad member spelling before the lock/allocation,
        # not after it; the refresh below re-reads in case the
        # callee itself rewrote a member field.
        self._snapshot_values()
        self.global_locked = True
        try:
            # Same callee, same qword result as the shard refill:
            # exact-read before recording a completed allocation.
            result = _exact(
                _callee(_field(self, "arena_allocate"), "arena_allocate")(
                    0x60, rounded, quantum, logger),
                "allocated block")
            _field(self, "calls").append(("arena", 0x60, rounded, quantum, logger))
            self._refresh_snapshots()
        except Terminate:
            raise
        except BaseException:
            # The global-lock cleanup pad runs on every unwind,
            # not only Exception subclasses: a KeyboardInterrupt
            # or SystemExit from the arena callee left the global
            # lock held for good. Terminate still bypasses it.
            self.global_locked = False
            raise
        self.global_locked = False
        return result

    def allocate_shard(self, shard, size, logger):
        """Shard path for one locked entry; returns the pointer.

        Bump when the entry holds enough; otherwise the refill:
        direct when the snapshot covers the size and the gate pair
        is equal, else grow-and-bump from a fresh block. The
        cleanup at 0x5f11ba0 releases the shard lock when either
        arena allocation raises (the refill arm already clears the
        global lock). A raising post-direct callee terminates.
        """
        # The entry is one modelled 64-byte shard entry with its
        # lock byte held: a duck entry or a truthy lock spelling
        # must not run the bump/refill or be cleared as if held.
        if type(shard) is not Shard or type(_field(shard, "locked")) is not bool:
            raise ValueError("shard must be an exact Shard with "
                             "an exact bool lock byte")
        if not _field(shard, "locked"):
            raise ValueError("shard lock must be held on entry")
        try:
            return self._allocate_shard_locked(shard, size, logger)
        except Terminate:
            # 0x5f11b70 has no call-site entry: no cleanup runs,
            # so both locks stay exactly as the terminate left
            # them (pinned by the post-direct test below).
            raise
        except BaseException:
            shard.locked = False
            raise

    def _allocate_shard_locked(self, shard, size, logger):
        size = _exact(size, "size")
        bumped = shard.bump(size)
        if bumped is not None:
            return bumped
        # Snapshot/gate fields are qwords, read in binary order on
        # the refill arm (0x5f11a10..0x5f11a2a, 0x5f11b41..0x5f11b4f):
        # snap_remaining < size jumps straight to grow without
        # reading either gate pair; gate_a != gate_b falls through
        # to grow without reading gate_c/gate_d.
        snap_remaining = _exact(_field(self, "snap_remaining"),
                                "snapshot remaining")
        direct = False
        if snap_remaining >= size:
            gate_a = _exact(_field(self, "gate_a"), "gate field +0x888")
            gate_b = _exact(_field(self, "gate_b"), "gate field +0x8a8")
            if gate_a == gate_b:
                gate_c = _exact(_field(self, "gate_c"), "gate field +0x8d8")
                gate_d = _exact(_field(self, "gate_d"), "gate field +0x8f8")
                direct = gate_c == gate_d
        if not direct:
            # Grow arm computes grow_size(field40, snap_remaining)
            # and refreshes snapshots: refuse bad spellings before
            # taking the global lock or calling the allocator.
            grow = grow_size(_field(self, "field40"), snap_remaining)
            self._snapshot_values()
        self.global_locked = True
        try:
            if direct:
                # Refuse a non-callable post-direct callee before
                # the allocation is recorded, not after it.
                _callee(_field(self, "post_direct"), "post_direct")
                result = _exact(
                    _callee(_field(self, "arena_allocate"), "arena_allocate")(
                        0x60, size, 0, logger),
                    "allocated block")
                _field(self, "calls").append(("arena", 0x60, size, 0, logger))
                # The window never stores the gate fields; the arena
                # callee does (+0x8a8 at 0x605d40f), so its values stay.
                # Nor does this arm store +0x958 (0x5f11b55..0x5f11b81):
                # only the post-direct callee writes it.
                try:
                    _field(self, "post_direct")(self)
                except BaseException as error:
                    # No call-site entry at 0x5f11b70: an exception
                    # leaving this callee terminates instead of
                    # unwinding, BaseException included, so the
                    # cleanup pads below never run for it.
                    raise Terminate("0x5f11b70") from error
                _field(self, "calls").append(("post_direct",))
                self.global_locked = False
                shard.locked = False
                return result
            block = _exact(
                _callee(_field(self, "arena_allocate"), "arena_allocate")(
                    0x60, grow, 0, 0),
                "allocated block")
            _field(self, "calls").append(("arena", 0x60, grow, 0, 0))
            # Re-read before mutating the shard: a callee that
            # rewrote a member field to a bad spelling refuses
            # with the shard and snapshots untouched.
            self._refresh_snapshots()
        except Terminate:
            raise
        except BaseException:
            self.global_locked = False
            raise
        shard.cursor = block
        shard.remaining = grow
        self.global_locked = False
        # Bump from the fresh block, literally (wrap if grow < size).
        result = _field(shard, "cursor")
        shard.cursor = (block + size) & MASK64
        shard.remaining = (grow - size) & MASK64
        shard.locked = False
        return result
