

def _exact_int_value(value):
    # int(1.9) truncates to 1 and int(True) is 1, so an
    # inexact or bool field reads as the integer it does
    # not spell instead of refusing like any other
    # malformed numeric field.
    if type(value) in (bool, float):
        raise TypeError('numeric field is not an exact integer')
    if type(value) is str:
        text = value[1:] if value[:1] in ('+', '-') else value
        if not text or any(c not in '0123456789' for c in text):
            raise ValueError('numeric text is not an exact decimal spelling')
    return int(value)

"""Python model of the RE-001 flag-gated drain-and-wait routine 0x5d51ab0 (node #115).

Models only the established control flow from
research/work-items/RE-001-flag-drain-wait-51ab0-115/: the routine takes
one argument, a holder pointer in rdi, and returns nothing. Its
observable outcome is the sequence of lock, teardown, wait and unlock
operations it performs, driven by two flag bytes and one watched field
that other threads write. The drain cycle runs at most once: after it,
0x5d51bbc jumps to the wait-flag test at 0x5d51aeb, not back to the
drain-flag test at 0x5d51ade. Both flags are read as single bytes
(cmpb $0x0 at 0x5d51ade and 0x5d51aeb), and the mutex-lock result is
read as a signed 32-bit value (test %eax,%eax at 0x5d51b40, passed on
as %edi at 0x5d51bf6). The hooks (teardown, wait, lock) are the
points where other threads act: a hook may clear a flag or the watched
field, exactly as another thread would between the routine's own steps.

What is NOT modeled: the internals of the teardown callee 0x5fcbe20
(called with H+0xd40, return ignored), of the lock-shaped callees, or
of the condition-variable wait; the unwind landing pads other
than the wait landing at 0x5d51bc1, which unlocks the
H+0x14e0 mutex when the wait frame owns it and resumes
unwinding, so a throwing wait unlocks and propagates; the
stack canary check, which passes on every normal return.
"""

ADDRESS = 0x5D51AB0
SIZE_BYTES = 357

LOCK_SLOT = 0x700
FLAG_DRAIN = 0x489
FLAG_WAIT = 0x48A
TEARDOWN_ARG = 0xD40
CONDVAR_OFFSET = 0x14B0
MUTEX_OFFSET = 0x14E0
WATCHED_OFFSET = 0x1508


def _field(obj, name, error=ValueError):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    # Only an exact str key in the instance dict is the stored
    # field: subscript also found a str-subclass key
    # hash-equal to trace/the hooks/flag_drain/flag_wait/
    # watched, so the trace, the hook calls, and both
    # flag tests were read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise error("%s is missing field %r" % (type(obj).__name__, name))


def _flag_byte(value):
    """The single byte the binary's cmpb reads; bools are 0/1.

    A float/str spelling never aliases the byte, and a wide
    spelling reads at byte width (0x100 is the clear byte).
    """
    if type(value) is bool:
        return _exact_int_value(value)
    if type(value) is not int:
        raise ValueError("flag must be an exact byte")
    return value & 0xFF


def _watched_is_null(value):
    # The watched field at H+0x1508 is a qword pointer: the wait
    # test is against the null qword, so an integer spelling of
    # that qword (0, or 2**64 wrapping to it, or False as in
    # _flag_byte) is the cleared field, not a live pointer to
    # wait on forever. Opaque non-integer tokens stay live.
    if value is None:
        return True
    if type(value) is bool:
        return not value
    return type(value) is int and value & 0xFFFFFFFFFFFFFFFF == 0


def _signed32(value):
    """The signed 32-bit value held in %eax / passed in %edi."""
    if type(value) is not int:
        raise ValueError("errno must be an exact dword")
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


class Holder:
    """The holder's fields the routine reads; other threads write them."""

    def __init__(self, flag_drain=False, flag_wait=False, watched=None):
        self.flag_drain = flag_drain
        self.flag_wait = flag_wait
        self.watched = watched


class DrainWait:
    """The routine's control flow, with hooks for the outside world.

    Hooks, all optional:
      on_teardown() -- called for each drain iteration (the 0x5fcbe20 call)
      on_wait() -- called for each condition-variable wait
      on_mutex_lock() -- returns an errno (0 means the lock was acquired)
      on_mutex_unlock(), on_lock_700(), on_unlock_700() -- lock operations
    Every observable step is also appended to `trace` in order.
    """

    def __init__(self, on_teardown=None, on_wait=None, on_mutex_lock=None,
                 on_mutex_unlock=None, on_lock_700=None, on_unlock_700=None):
        # Only None selects a default hook: `or` also swallowed a
        # falsy callable (its teardown/wait/lock never ran, and a
        # falsy on_mutex_lock's errno read as lock success) and a
        # falsy non-callable (0/False/""/[] silently became a
        # no-op instead of refusing in run() before the entry).
        self.on_teardown = (lambda: None) if on_teardown is None \
            else on_teardown
        self.on_wait = (lambda: None) if on_wait is None else on_wait
        self.on_mutex_lock = (lambda: 0) if on_mutex_lock is None \
            else on_mutex_lock
        self.on_mutex_unlock = (lambda: None) \
            if on_mutex_unlock is None else on_mutex_unlock
        self.on_lock_700 = (lambda: None) if on_lock_700 is None \
            else on_lock_700
        self.on_unlock_700 = (lambda: None) if on_unlock_700 is None \
            else on_unlock_700
        self.trace = []

    def run(self, holder):
        """Run the routine to its normal return; returns None."""
        # Exact DrainWait/Holder/trace only, hooks callable,
        # all refused before the entry trace: a Holder subclass
        # can spell both flag bytes or the watched field through
        # properties (returning while work is still pending, or
        # waiting on a field that already cleared), a trace list
        # subclass can swallow the lock/teardown/wait sequence,
        # and a non-callable hook would otherwise fail only
        # after earlier steps already ran.
        if type(self) is not DrainWait:
            raise TypeError("routine must be an exact DrainWait")
        if type(holder) is not Holder:
            raise TypeError("holder must be an exact Holder")
        if type(_field(self, "trace", TypeError)) is not list:
            raise TypeError("trace must be an exact list")
        for hook in (_field(self, "on_teardown"),
                     _field(self, "on_wait"),
                     _field(self, "on_mutex_lock"),
                     _field(self, "on_mutex_unlock"),
                     _field(self, "on_lock_700"),
                     _field(self, "on_unlock_700")):
            if not callable(hook):
                raise ValueError("hooks must be callable")
        # Entry: call the five-byte no-op stub 0x60d5390 on H+0x700.
        _field(self, "trace").append(("entry_noop", LOCK_SLOT))
        # Drain path: if the drain flag byte reads nonzero, release
        # the H+0x700 lock, run the teardown on H+0xd40, re-acquire
        # the lock, then test the wait flag (0x5d51bbc jumps to
        # 0x5d51aeb): the cycle runs at most once, even when the
        # drain flag stays set.
        if _flag_byte(_field(holder, "flag_drain")):
            _field(self, "trace").append(("unlock", LOCK_SLOT))
            _field(self, "on_unlock_700")()
            _field(self, "trace").append(("teardown", TEARDOWN_ARG))
            _field(self, "on_teardown")()
            _field(self, "trace").append(("lock", LOCK_SLOT))
            _field(self, "on_lock_700")()
        # Wait path: tested whether or not the drain cycle ran.
        if not _flag_byte(_field(holder, "flag_wait")):
            return None
        if _watched_is_null(_field(holder, "watched")):
            return None
        errno = _signed32(_field(self, "on_mutex_lock")())
        _field(self, "trace").append(("mutex_lock", MUTEX_OFFSET, errno))
        if errno != 0:
            # Landing at 0x5d51be6: the system-error thrower; no
            # normal return, no wait, no unlock.
            _field(self, "trace").append(("throw_system_error", errno))
            raise SystemError(errno)
        try:
            while not _watched_is_null(_field(holder, "watched")):
                _field(self, "trace").append(("condvar_wait", CONDVAR_OFFSET))
                _field(self, "on_wait")()
        except BaseException:
            # The wait landing pad unlocks the H+0x14e0 mutex
            # and resumes unwinding for every unwind out of
            # the wait, not only Exception subclasses: a
            # KeyboardInterrupt/SystemExit from the wait hook
            # skipped the unlock, leaving the mutex held.
            _field(self, "trace").append(("mutex_unlock", MUTEX_OFFSET))
            _field(self, "on_mutex_unlock")()
            raise
        _field(self, "trace").append(("mutex_unlock", MUTEX_OFFSET))
        _field(self, "on_mutex_unlock")()
        return None
