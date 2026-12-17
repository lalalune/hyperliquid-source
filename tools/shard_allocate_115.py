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
  member field pair (this + 0x888, this + 0x8a8) equal: the direct
  path — AllocateAligned(member, rounded, 0, logger), then the
  callee 0x5f07200(this) (by contract), the global lock cleared,
  the shard lock cleared, and the AllocateAligned result returned
  with the shard cursor/remaining untouched;
- otherwise the grow path — grow size g from field + 0x40 (F) and
  snapshot remaining (S): g = F when S < F >> 1, g = S when
  F >> 1 <= S < 2 * F, g = 2 * F otherwise; a fresh block is taken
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
    return (2 * field40) & MASK64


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
    if lock_slot_null:
        return 1
    if global_flag_set:
        return 0x23
    return None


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
        out = bump_allocate(self.cursor, self.remaining, size)
        if out is None:
            return None
        result, self.cursor, self.remaining = out
        self.locked = False
        return result


class ShardAllocator:
    """Outer-object state for the window, with injected callees.

    arena_allocate(member_offset, size, quantum, logger) models
    0x605d7b0; refresh_shard(obj) models 0x605e170; post_direct(obj)
    models 0x5f07200. Snapshot/member fields are plain integers.
    """

    def __init__(self, field40=0, shards=None, arena_allocate=None,
                 refresh_shard=None, post_direct=None):
        self.field40 = field40
        self.shards = shards if shards is not None else []
        self.arena_allocate = arena_allocate or (lambda *a: 0)
        self.refresh_shard = refresh_shard or (lambda obj: 0)
        self.post_direct = post_direct or (lambda obj: None)
        # Member-arena fields (this + 0x930 / + 0x940 / + 0x918).
        self.member_remaining = 0
        self.member_940 = 0
        self.member_counter = 0
        # Snapshot fields (this + 0x958 / + 0x960 / + 0x968).
        self.snap_remaining = 0
        self.snap_940 = 0
        self.snap_counter = 0
        # Member gate pair (this + 0x888, this + 0x8a8).
        self.gate_a = 0
        self.gate_b = 0
        self.global_locked = False
        self.calls = []

    def _snapshot_values(self):
        # The snapshot copy (this + 0x958/0x960/0x968 <-
        # this + 0x930/0x940/0x918) moves qwords: exact-read all
        # three member fields before assigning any snapshot, so a
        # bool/float spelling refuses and a wide value wraps,
        # exactly as the refill arm exact-reads the snapshot and
        # gate fields it consumes.
        return (_exact(self.member_remaining, "member remaining"),
                _exact(self.member_940, "member field +0x940"),
                _exact(self.member_counter, "member counter"))

    def _apply_snapshots(self, values):
        (self.snap_remaining, self.snap_940,
         self.snap_counter) = values

    def allocate_global(self, rounded, quantum, logger):
        """Global-lock path: allocate, snapshot, unlock, return."""
        rounded = _exact(rounded, "rounded size")
        quantum = _exact(quantum, "quantum")
        # Refuse a malformed member field before the callee runs:
        # the snapshot copy after it must not be the first place
        # a bool/float spelling is noticed.
        self._snapshot_values()
        self.global_locked = True
        try:
            # Same callee, same qword result as the shard refill:
            # exact-read before recording a completed allocation.
            result = _exact(
                self.arena_allocate(0x60, rounded, quantum, logger),
                "allocated block")
        except Exception:
            self.global_locked = False
            raise
        self.calls.append(("arena", 0x60, rounded, quantum, logger))
        try:
            # Re-read after the callee, as the window copies the
            # member fields only once AllocateAligned returns.
            self._apply_snapshots(self._snapshot_values())
        finally:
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
        if not shard.locked:
            raise ValueError("shard lock must be held on entry")
        try:
            return self._allocate_shard_locked(shard, size, logger)
        except Exception:
            shard.locked = False
            raise

    def _allocate_shard_locked(self, shard, size, logger):
        size = _exact(size, "size")
        bumped = shard.bump(size)
        if bumped is not None:
            return bumped
        # Snapshot/gate fields are qwords, read only on the refill
        # arm: read into locals before the lock, write back only
        # on success, so a raising allocator leaves them as spelled.
        snap_remaining = _exact(self.snap_remaining,
                                "snapshot remaining")
        gate_a = _exact(self.gate_a, "gate field +0x888")
        gate_b = _exact(self.gate_b, "gate field +0x8a8")
        self.global_locked = True
        try:
            if snap_remaining >= size and gate_a == gate_b:
                result = _exact(
                    self.arena_allocate(0x60, size, 0, logger),
                    "allocated block")
                self.calls.append(("arena", 0x60, size, 0, logger))
                self.snap_remaining = snap_remaining
                self.gate_a = gate_a
                self.gate_b = gate_b
                try:
                    self.post_direct(self)
                except Exception as error:
                    raise Terminate("0x5f11b70") from error
                self.calls.append(("post_direct",))
                self.global_locked = False
                shard.locked = False
                return result
            grow = grow_size(self.field40, snap_remaining)
            # Same member-qword gate as the global path, before
            # the callee: this arm refreshes the snapshots from
            # the member fields once the fresh block lands.
            self._snapshot_values()
            block = _exact(self.arena_allocate(0x60, grow, 0, 0),
                           "allocated block")
            # Re-read after the callee, before any state moves,
            # so a member field the callee left malformed still
            # refuses with the shard and snapshots untouched.
            snapshot = self._snapshot_values()
        except Exception:
            self.global_locked = False
            raise
        self.gate_a = gate_a
        self.gate_b = gate_b
        self.calls.append(("arena", 0x60, grow, 0, 0))
        shard.cursor = block
        shard.remaining = grow
        self._apply_snapshots(snapshot)
        self.global_locked = False
        # Bump from the fresh block, literally (wrap if grow < size).
        result = shard.cursor
        shard.cursor = (block + size) & MASK64
        shard.remaining = (grow - size) & MASK64
        shard.locked = False
        return result
