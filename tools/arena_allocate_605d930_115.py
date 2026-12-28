"""Node #115 arena allocate (window 0x605d930) — literal model.

The window is the third virtual (slot 0x64d1fc8) of the member
class whose vtable 0x64d1fb8 also holds the member destroy
0x605cc30, the virtual 0x605cf80 and AllocateAligned 0x605d7b0
(fourth virtual, slot 0x64d1fd0), mapped by the arena and
destructor-pair packets. The member is the arena embedded at
+ 0x60 in the outer object of the two allocate packets.
Arguments, as read: rdi = arena (this), rsi = size. The third
argument register is not read on the fast path and is forced to
zero on the slow path.

Fast path (the only path that touches memory): the remaining
field at this + 0x8d0 is compared against the size as an unsigned
64-bit value. When remaining >= size, both the remaining field
and the end field at this + 0x8c0 shrink by the size (64-bit
arithmetic, no saturation and no second check), and the window
returns the post-decrement end field. The carve therefore comes
off the end of the current block: the returned range is
[new end, new end + size), the exact complement of the main
window's cursor bump, and the cursor field at this + 0x8c8 is
never read or written here.

Slow path: when remaining < size the window tail-jumps to the
slow window 0x605d6c0 (the arena packet's slow window) with rdi
and rsi unchanged and rdx forced to 0, so the slow window's
return value becomes this window's return value and neither
field is written on this path.

The window reads and writes no other field, calls nothing else,
reads no GOT slot and has no landing pad: its FDE (offset
0x3676f4, CIE 0) carries no augmentation data.
"""

MASK64 = (1 << 64) - 1

END_OFF = 0x8C0
REMAINING_OFF = 0x8D0

WINDOW_START = 0x605D930
WINDOW_END = 0x605D967
SLOW_WINDOW = 0x605D6C0
VTABLE_SLOT = 0x64D1FC8


def _exact_qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value & MASK64


def _field(obj, name, what):
    # A modelled field deleted after construction is a malformed
    # spelling like any other: refuse with ValueError instead of
    # crashing raw with AttributeError.
    # Only an exact str key in the instance dict is the stored
    # field: membership plus subscript also found a str-subclass
    # key hash-equal to remaining/end, so the remaining-vs-size
    # comparison selecting the fast carve vs the slow tail-jump,
    # and the carve itself, were read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r" % (what, name))


class Arena:
    """The two arena fields the window touches, as unsigned u64."""

    def __init__(self, end=0, remaining=0):
        self.end = _exact_qword(end, "end")
        self.remaining = _exact_qword(remaining, "remaining")


def arena_allocate(arena, size, slow):
    """Run the window against ``arena``.

    ``slow`` stands in for the tail-jumped slow window: it is
    called as slow(size, 0) only when the remaining field is
    short, and its return value is passed through untouched.
    On the fast path the arena is updated in place and the new
    end field is returned.
    """
    size = _exact_qword(size, "size")
    # Exact Arena only: a subclass can spell remaining/end through
    # properties and swallow both field stores, so the carve would
    # report the new end while the arena fields never moved.
    if type(arena) is not Arena:
        raise ValueError("arena must be an exact Arena")
    # Both fields are qword storage (mov 0x8d0(%rdi),%rax at
    # 0x605d934, cmp %rsi,%rax / jb at 0x605d93b; mov
    # 0x8c0(%rdi),%rdx at 0x605d940), so mask on read: a value
    # stored after construction reads back mod 2**64, and the
    # slow path writes neither field.
    remaining = _exact_qword(_field(arena, "remaining", "arena"),
                              "remaining")
    if remaining >= size:
        # The end field is loaded only on the fast arm
        # (mov 0x8c0(%rdi),%rdx at 0x605d940, after the
        # cmp/jb): the slow tail-jump never reads it, so a
        # malformed end spelling stays unread there.
        end = _exact_qword(_field(arena, "end", "arena"), "end")
        if end < size:
            # The carve comes off the end of the current block:
            # [new end, new end + size). An end field below the
            # size (with remaining still covering it) wrapped
            # the new end to near 2**64, returning a range
            # outside any block while remaining drained to
            # cover it. The end of a block that still holds
            # `remaining` bytes cannot sit below the carve;
            # refuse before either field moves.
            raise ValueError("arena end is below the allocation size")
        arena.remaining = (remaining - size) & MASK64
        arena.end = (end - size) & MASK64
        return arena.end
    # The slow window is read only on this arm; on the fast arm it
    # stays unread, callable or not.
    if not callable(slow):
        raise ValueError("slow window must be callable")
    return slow(size, 0)
