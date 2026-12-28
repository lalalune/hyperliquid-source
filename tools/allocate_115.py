"""Node #115 outer allocation (window 0x5f11c40) — literal model.

The window is the third virtual of the outer class whose destructor
pair 0x5f10180/0x5f10d00 was mapped by the destructor-pair packet
(vtable 0x64cc5d8 holds 0x5f10180, 0x5f10d00, 0x5f11c40, 0x5f117a0,
0x5f04da0). It takes a single argument: rdi = outer object,
rsi = size. Unlike its sibling 0x5f117a0 (AllocateAligned, which
rounds the size and takes a quantum and a logger), this window uses
the raw size and no quantum: it is the plain Allocate entry.

Entry route: the TLS-shard path runs only when (field +0x40) >> 2
is at least the size; every other case takes the global-lock path
(byte at this + 0x950, PAUSE spin with sched_yield once the pause
counter passes 100, LOCK CMPXCHG of 1).

Global-lock path: the shared current block is carved from the TOP:
when its remaining (this + 0x930) covers the size, the result is
cursor (this + 0x920) minus the size, and both the cursor and the
remaining shrink by the size; the three snapshot fields are then
refreshed (this + 0x958 <- this + 0x930, this + 0x960 <-
this + 0x940, this + 0x968 <- this + 0x918), the global lock byte
is cleared, and the result is returned. When the current remaining
is short, the slow callee 0x605d6c0 (member at this + 0x60, size,
consume 0, mapped by the arena packet) runs instead, and its result
is returned after the same snapshot refresh.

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

Shard bump (dual-ended — the behaviour that distinguishes this
window from AllocateAligned): when the entry remaining covers the
size, the remaining shrinks by the size in both arms, but the
result and the cursor differ. When the size is a multiple of 8 the
result is the old cursor and the cursor advances by the size (a
front carve, keeping the cursor 8-aligned). When the size is not a
multiple of 8 the result is cursor + new remaining — the tail of
the free region — and the cursor is left untouched (a back carve,
so an unaligned size never misaligns the front cursor). Either
way the shard lock byte is cleared and the result is returned.

Shard refill: under the global lock, when the snapshot remaining
(this + 0x958) covers the size AND the member gate pair
(this + 0x888) == (this + 0x8a8) AND the second gate pair
(this + 0x8d8) == (this + 0x8f8), the direct path runs: when the
current remaining (this + 0x930) covers the size it is top-carved
exactly like the global path, the callee 0x5f07200(this) (by
contract) runs, the global lock byte is cleared, the shard lock
byte is cleared, and the carved pointer is returned with the shard
cursor and remaining untouched; when the current remaining is
short the slow callee 0x605d6c0 runs first and its result goes
through the same post-direct step. Otherwise the grow path runs:
a fresh block of grow_size(F, S) bytes comes from AllocateAligned
(member at this + 0x60, grow, 0, 0) via 0x605d7b0, is stored as the
shard cursor, the three snapshot fields are refreshed from the
member fields, the global lock byte is cleared, and the bump above
runs from the fresh block (its available amount is the grow size,
so a grow smaller than the size wraps the remaining literally —
the window performs no grow >= size check).

Grow size, stated literally from the instruction shape (mov F;
shr; cmp; cmovb — the same shape as the sibling window 0x5f117a0):
with F = field + 0x40 and S = snapshot remaining, g = F when
S < F >> 1, g = S when F >> 1 <= S < 2 * F, and g = F again when
S >= 2 * F (the cmovb only replaces F with S while S < 2 * F, so
the register still holds F on the third arm).

Fallback path (cpuid zero and shard-0 remaining zero): a null
global-lock slot throws system_error code 1; an already-set
global-lock flag throws system_error code 0x23 (35) — that arm is
unreachable from this entry, since the flag is zero on this route,
and it is recorded literally; otherwise the global lock is tried:
success takes the global-lock path body, and a lost race retries
the shard selection.

Cleanup: three landing pads route to a shared cleanup that clears
the global lock byte on one route, calls the guard-release callee
0x5f0b5e0 (by contract) on the shard-lock slot and/or the
global-lock slot per the held flags, checks the stack canary, and
resumes unwinding. The LSDA call-site table is not decoded in the
packet.
"""

MASK64 = (1 << 64) - 1


def _exact(value, name, mask=MASK64):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def shard_index(cpuid, shift_byte):
    """Shard index from a cpuid value and the shift byte at +0x50."""
    k = _exact(shift_byte, "shift byte", 0xFF) & 63
    return _exact(cpuid, "cpuid") & ((1 << k) - 1)


def entry_route(field40, size):
    """'tls' when (field40 >> 2) >= size, else 'global'.

    Both operands are qwords: the window shr's the field +0x40 load
    and cmp/jb's it unsigned against the size register, so values
    are read at 64-bit width like grow_size already does.
    """
    return "tls" if ((_exact(field40, "field +0x40")) >> 2) >= _exact(size, "size") else "global"


def grow_size(field40, snapshot_remaining):
    """Grow size g from field +0x40 (F) and snapshot remaining (S)."""
    f = _exact(field40, "field +0x40")
    s = _exact(snapshot_remaining, "snapshot remaining")
    if s < (f >> 1):
        return f
    if s < ((2 * f) & MASK64):
        return s
    return f


def shard_bump(cursor, remaining, size):
    """Shard bump: None when short, else (result, cursor, remaining).

    Aligned sizes carve from the front (cursor advances); unaligned
    sizes carve from the back (cursor untouched, result is the tail).
    """
    cursor = _exact(cursor, "cursor")
    remaining = _exact(remaining, "remaining")
    size = _exact(size, "size")
    if remaining < size:
        return None
    new_remaining = (remaining - size) & MASK64
    if size & 7 == 0:
        return (cursor, (cursor + size) & MASK64, new_remaining)
    return ((cursor + new_remaining) & MASK64, cursor, new_remaining)


def current_carve(end, remaining, size):
    """Current-block top carve: None when short, else (result, end, remaining)."""
    end = _exact(end, "end")
    remaining = _exact(remaining, "remaining")
    size = _exact(size, "size")
    if remaining < size:
        return None
    new_end = (end - size) & MASK64
    return (new_end, new_end, (remaining - size) & MASK64)


def refill_route(snapshot_remaining, size, gate888, gate8a8,
                 gate8d8, gate8f8, current_remaining):
    """Refill route: 'direct', 'slow' (slow + post-direct) or 'grow'."""
    snapshot_remaining = _exact(snapshot_remaining, "snapshot remaining")
    size = _exact(size, "size")
    gate888 = _exact(gate888, "gate +0x888")
    gate8a8 = _exact(gate8a8, "gate +0x8a8")
    gate8d8 = _exact(gate8d8, "gate +0x8d8")
    gate8f8 = _exact(gate8f8, "gate +0x8f8")
    current_remaining = _exact(current_remaining, "current remaining")
    if snapshot_remaining < size:
        return "grow"
    if gate888 != gate8a8:
        return "grow"
    if gate8d8 != gate8f8:
        return "grow"
    if current_remaining < size:
        return "slow"
    return "direct"


def _slot(obj, name):
    # Only an exact str key in the instance dict is the stored
    # slot: attribute lookup also finds a str-subclass key
    # hash/eq-matching the slot name (and a class attribute
    # spelling a deleted slot), so allocate read field40/shift/
    # shards/cursor/remaining nobody stored under that name.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("missing %s slot" % name)


def fallback_decision(lock_slot_null, lock_flag_set):
    """Fallback throws: 1 for a null slot, 0x23 for a set flag, else None."""
    # The null test is a pointer comparison and the flag a byte:
    # only exact bools spell them. The flag is read only on the
    # non-null arm, so it is validated only there.
    if type(lock_slot_null) is not bool:
        raise ValueError("lock slot null must be an exact bool")
    if lock_slot_null:
        return 1
    if type(lock_flag_set) is not bool:
        raise ValueError("lock flag set must be an exact bool")
    if lock_flag_set:
        return 0x23
    return None


class Shard:
    """One 64-byte shard entry: lock byte, cursor, remaining."""

    def __init__(self, cursor=0, remaining=0):
        self.cursor = _exact(cursor, "cursor")
        self.remaining = _exact(remaining, "remaining")
        self.locked = False


class Allocator:
    """Outer object state plus stub callees, for end-to-end tests."""

    def __init__(self, field40=0, shift=0, shards=None):
        self.field40 = field40
        self.shift = shift
        if shards is not None:
            if type(shards) is not list or any(type(s) is not Shard for s in shards):
                raise ValueError("shards must be an exact list of Shard entries")
        self.shards = shards if shards is not None else []
        self.cur_end = 0
        self.cur_remaining = 0
        self.snap_remaining = 0
        self.snap_940 = 0
        self.snap_counter = 0
        self.member_940 = 0
        self.member_counter = 0
        self.gate888 = 0
        self.gate8a8 = 0
        self.gate8d8 = 0
        self.gate8f8 = 0
        self.global_locked = False
        self.calls = []
        self.next_block = 0x10000

    def _calls(self):
        calls = _slot(self, "calls")
        if type(calls) is not list:
            raise ValueError("calls must be the exact list")
        return calls

    def arena_allocate(self, size):
        """Stub for AllocateAligned(member, size, 0, 0): fresh block."""
        # Validate the stub state before advancing the block
        # cursor, so a malformed slot refuses without a write.
        size = _exact(size, "size")
        block = _exact(_slot(self, "next_block"), "next block")
        calls = self._calls()
        self.next_block = (block + max(size, 8)) & MASK64
        calls.append(("arena", size))
        return block

    def slow_allocate(self, size):
        """Stub for the slow callee 0x605d6c0(member, size, 0)."""
        size = _exact(size, "size")
        _exact(_slot(self, "next_block"), "next block")
        self._calls().append(("slow", size))
        return self.arena_allocate(size)

    def post_direct(self):
        """Post-direct callee 0x5f07200(this): snapshot refresh."""
        # 0x5f07204..0x5f07227: +0x958 <- +0x930, +0x960 <- +0x940,
        # +0x968 <- +0x918, read after the carve / slow callee.
        snap_remaining = _exact(_slot(self, "cur_remaining"),
                                "cur remaining")
        snap_940 = _exact(_slot(self, "member_940"), "member +0x940")
        snap_counter = _exact(_slot(self, "member_counter"),
                              "member counter")
        self._calls().append(("post_direct",))
        self.snap_remaining = snap_remaining
        self.snap_940 = snap_940
        self.snap_counter = snap_counter

    def allocate(self, size, cpuid=0):
        """Allocate(size) following the window's routes.

        Lock spins are abstracted (locks are taken as free, so the
        cpuid-zero fallback trylock always succeeds); the
        callee stubs stand in for the mapped arena pair and the
        by-contract refresh/post-direct callees.
        """
        size = _exact(size, "size")
        cpuid = _exact(cpuid, "cpuid")
        field40 = _slot(self, "field40")
        take_global = entry_route(field40, size) == "global"
        if not take_global:
            index = shard_index(cpuid, _slot(self, "shift"))
            shards = _slot(self, "shards")
            if type(shards) is not list:
                raise ValueError("shards must be the exact list")
            if index >= len(shards):
                raise ValueError("shard index out of range")
            shard = shards[index]
            if type(shard) is not Shard:
                raise ValueError("shard entry must be an exact Shard")
            # 0x5f11cb0..0x5f11cbc: cpuid zero (so shard 0) with a zero
            # shard-0 remaining jumps to the fallback at 0x5f11fe8, whose
            # successful trylock (0x5f120a5/0x5f120aa) enters the
            # global-lock body at 0x5f11d8c; the shard is not touched.
            take_global = cpuid == 0 and _exact(
                _slot(shard, "remaining"), "remaining") == 0
        if take_global:
            # Validate the touched stored fields before taking the
            # lock, and always release it on refusal.
            cur_end = _exact(_slot(self, "cur_end"), "cur end")
            cur_remaining = _exact(_slot(self, "cur_remaining"), "cur remaining")
            member_940 = _exact(_slot(self, "member_940"), "member +0x940")
            member_counter = _exact(_slot(self, "member_counter"), "member counter")
            self.global_locked = True
            try:
                carved = current_carve(cur_end, cur_remaining, size)
                if carved is None:
                    # The slow callee's installed post-state belongs
                    # to the arena packet's model; this stub leaves
                    # the fields untouched and the snapshot below
                    # copies them as-is.
                    result = self.slow_allocate(size)
                else:
                    result, self.cur_end, self.cur_remaining = carved
                # 0x5f11e3e / 0x5f11dbc..0x5f11dd8: reload +0x930/+0x940/+0x918
                # AFTER slow_allocate / top-carve completes.
                snap_remaining = _exact(_slot(self, "cur_remaining"),
                                        "cur remaining")
                snap_940 = _exact(_slot(self, "member_940"), "member +0x940")
                snap_counter = _exact(_slot(self, "member_counter"),
                                      "member counter")
                self.snap_remaining = snap_remaining
                self.snap_940 = snap_940
                self.snap_counter = snap_counter
            finally:
                self.global_locked = False
            return result
        bumped = shard_bump(_slot(shard, "cursor"), _slot(shard, "remaining"), size)
        if bumped is not None:
            result, shard.cursor, shard.remaining = bumped
            return result
        # Route (and its field validation) before taking the lock.
        # Snapshot every field the refill will use exactly once:
        # the route is decided from these values, so the locked
        # refill must carve/grow/refresh from the same values, not
        # re-read the object -- a field that changes between the
        # route read and the refill read (cur_remaining 100 for
        # the route, 0 for the carve) made current_carve return
        # None on the direct arm and its unpack raise a raw
        # TypeError after the lock was taken.
        snapshot = {
            "field40": field40,
            "snap_remaining": _slot(self, "snap_remaining"),
            "cur_end": _slot(self, "cur_end"),
            "cur_remaining": _slot(self, "cur_remaining"),
            "member_940": _slot(self, "member_940"),
            "member_counter": _slot(self, "member_counter"),
        }
        route = refill_route(snapshot["snap_remaining"], size,
                             _slot(self, "gate888"), _slot(self, "gate8a8"),
                             _slot(self, "gate8d8"), _slot(self, "gate8f8"),
                             snapshot["cur_remaining"])
        _exact(snapshot["cur_end"], "cur end")
        _exact(snapshot["member_940"], "member +0x940")
        _exact(snapshot["member_counter"], "member counter")
        self.global_locked = True
        try:
            result = self._refill_locked(route, size, shard, snapshot)
        finally:
            self.global_locked = False
        return result

    def _refill_locked(self, route, size, shard, snapshot):
        if route == "direct":
            result, self.cur_end, self.cur_remaining = current_carve(
                snapshot["cur_end"], snapshot["cur_remaining"], size)
            self.post_direct()
        elif route == "slow":
            result = self.slow_allocate(size)
            self.post_direct()
        else:
            grow = grow_size(snapshot["field40"],
                             snapshot["snap_remaining"])
            block = self.arena_allocate(grow)
            # 0x5f11f17..0x5f11f3a: reload +0x930/+0x940/+0x918 AFTER
            # 0x605d7b0 AllocateAligned returns.
            snap_remaining = _exact(_slot(self, "cur_remaining"),
                                    "cur remaining")
            snap_940 = _exact(_slot(self, "member_940"), "member +0x940")
            snap_counter = _exact(_slot(self, "member_counter"),
                                  "member counter")
            shard.cursor = block
            self.snap_remaining = snap_remaining
            self.snap_940 = snap_940
            self.snap_counter = snap_counter
            # 0x5f11f4d..0x5f11f63 / 0x5f11fc0: grow-refill bump has no
            # grow >= size guard; remaining wraps mod 2**64, aligned sizes
            # carve from front and unaligned sizes carve from cursor + remaining.
            new_remaining = (grow - size) & MASK64
            shard.remaining = new_remaining
            if size & 7 == 0:
                result = block
                shard.cursor = (block + size) & MASK64
            else:
                result = (block + new_remaining) & MASK64
                shard.cursor = block
        return result
